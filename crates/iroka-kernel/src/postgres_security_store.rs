//! Shared PostgreSQL adapter for durable security and approval state.
//!
//! Mutating operations take the same transaction-scoped advisory lock. This
//! gives independent processes a single serialization order for trust updates,
//! signed revocations and approval consumption without relying on a Rust mutex.

use std::sync::Mutex;

use postgres::{Client, NoTls};

use crate::identity_crypto::{RevocationChecker, RevocationError};
use crate::persistence::SecurityStore;
use crate::security_store::{
    ApprovalConsumptionError, ApprovalReceipt, RevocationTarget, SecurityStoreError,
};

const SECURITY_WRITE_LOCK: i64 = 0x0049_524f_4b41_534b;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS trust_bundle_history (
    version BIGINT PRIMARY KEY, digest BYTEA NOT NULL, issued_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL, installed_at BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS security_command_replays (
    command_id TEXT PRIMARY KEY, digest BYTEA NOT NULL, owner_subject TEXT NOT NULL,
    signer_key_id TEXT NOT NULL, consumed_at BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS security_command_log (
    command_id TEXT PRIMARY KEY, digest BYTEA NOT NULL, owner_subject TEXT NOT NULL,
    signer_key_id TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL,
    reason TEXT NOT NULL, occurred_at BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS approval_receipts (
    approval_id TEXT PRIMARY KEY, payload_digest BYTEA NOT NULL, owner_subject TEXT NOT NULL,
    signer_key_id TEXT NOT NULL, request_subject TEXT NOT NULL, capability TEXT NOT NULL,
    resource TEXT NOT NULL, policy_version TEXT NOT NULL, issued_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL, consumed_at BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS trust_bundle_state (
    singleton SMALLINT PRIMARY KEY CHECK (singleton = 1),
    version BIGINT NOT NULL, digest BYTEA NOT NULL, issued_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS revoked_credentials (
    issuer TEXT NOT NULL, credential_id TEXT NOT NULL, revoked_at BIGINT NOT NULL,
    reason TEXT NOT NULL, PRIMARY KEY (issuer, credential_id)
);
CREATE TABLE IF NOT EXISTS revoked_keys (
    issuer TEXT NOT NULL, key_id TEXT NOT NULL, revoked_at BIGINT NOT NULL,
    reason TEXT NOT NULL, PRIMARY KEY (issuer, key_id)
);
CREATE TABLE IF NOT EXISTS revoked_approvals (
    approval_id TEXT PRIMARY KEY, revoked_at BIGINT NOT NULL, reason TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS approval_consumptions (
    approval_id TEXT PRIMARY KEY, scope_digest BYTEA NOT NULL, consumed_at BIGINT NOT NULL
);";

/// PostgreSQL-backed implementation of the SecurityStore contract.
///
/// Each instance owns a database connection. Multiple instances/processes may
/// safely share the same database; write serialization is enforced by a
/// transaction-scoped PostgreSQL advisory lock, not by this instance's mutex.
pub struct PostgresSecurityStore {
    client: Mutex<Client>,
}

impl PostgresSecurityStore {
    /// Connect to PostgreSQL and initialize tables in the public schema.
    pub fn connect(database_url: &str) -> Result<Self, SecurityStoreError> {
        Self::connect_with_schema(database_url, "public")
    }

    /// Connect and initialize tables in a validated schema.
    ///
    /// The schema is created if absent. Restricting identifiers to a simple
    /// ASCII form prevents SQL identifier injection in SET search_path.
    pub fn connect_with_schema(
        database_url: &str,
        schema: &str,
    ) -> Result<Self, SecurityStoreError> {
        if !valid_schema_name(schema) {
            return Err(SecurityStoreError::Unavailable);
        }
        let mut client =
            Client::connect(database_url, NoTls).map_err(|_| SecurityStoreError::Unavailable)?;
        client
            .batch_execute(&format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\""))
            .map_err(|_| SecurityStoreError::Unavailable)?;
        client
            .batch_execute(&format!("SET search_path TO \"{schema}\""))
            .map_err(|_| SecurityStoreError::Unavailable)?;
        client
            .batch_execute(SCHEMA)
            .map_err(|_| SecurityStoreError::Unavailable)?;
        Ok(Self {
            client: Mutex::new(client),
        })
    }

    fn lock_client(&self) -> Result<std::sync::MutexGuard<'_, Client>, SecurityStoreError> {
        self.client
            .lock()
            .map_err(|_| SecurityStoreError::Unavailable)
    }
}

fn valid_schema_name(schema: &str) -> bool {
    let mut chars = schema.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
        && schema.len() <= 63
}

fn as_i64(value: u64) -> Result<i64, SecurityStoreError> {
    i64::try_from(value).map_err(|_| SecurityStoreError::InvalidVersion)
}

fn lock_writes(tx: &mut postgres::Transaction<'_>) -> Result<(), postgres::Error> {
    tx.query_one("SELECT pg_advisory_xact_lock($1)", &[&SECURITY_WRITE_LOCK])?;
    Ok(())
}

impl SecurityStore for PostgresSecurityStore {
    fn install_trust_bundle(
        &self,
        version: u64,
        digest: &[u8],
        issued_at: u64,
        expires_at: u64,
        installed_at: u64,
    ) -> Result<(), SecurityStoreError> {
        if version == 0 || issued_at >= expires_at || digest.len() != 32 {
            return Err(SecurityStoreError::InvalidVersion);
        }
        let version = as_i64(version)?;
        let issued_at = as_i64(issued_at)?;
        let expires_at = as_i64(expires_at)?;
        let installed_at = as_i64(installed_at)?;
        let mut client = self.lock_client()?;
        let mut tx = client
            .transaction()
            .map_err(|_| SecurityStoreError::Unavailable)?;
        lock_writes(&mut tx).map_err(|_| SecurityStoreError::Unavailable)?;

        let current = tx
            .query_opt(
                "SELECT version, digest FROM trust_bundle_state WHERE singleton = 1",
                &[],
            )
            .map_err(|_| SecurityStoreError::Unavailable)?;
        if let Some(row) = current {
            let current_version: i64 = row.get(0);
            let current_digest: Vec<u8> = row.get(1);
            if version < current_version {
                return Err(SecurityStoreError::Rollback);
            }
            if version == current_version {
                if current_digest != digest {
                    return Err(SecurityStoreError::ConflictingVersion);
                }
                tx.commit().map_err(|_| SecurityStoreError::Unavailable)?;
                return Ok(());
            }
        }

        tx.execute(
            "INSERT INTO trust_bundle_state(singleton, version, digest, issued_at, expires_at)
             VALUES(1, $1, $2, $3, $4)
             ON CONFLICT(singleton) DO UPDATE SET version=EXCLUDED.version,
               digest=EXCLUDED.digest, issued_at=EXCLUDED.issued_at,
               expires_at=EXCLUDED.expires_at",
            &[&version, &digest, &issued_at, &expires_at],
        )
        .map_err(|_| SecurityStoreError::Unavailable)?;
        tx.execute(
            "INSERT INTO trust_bundle_history(version, digest, issued_at, expires_at, installed_at)
             VALUES($1, $2, $3, $4, $5)",
            &[&version, &digest, &issued_at, &expires_at, &installed_at],
        )
        .map_err(|_| SecurityStoreError::Unavailable)?;
        tx.commit().map_err(|_| SecurityStoreError::Unavailable)
    }

    fn highest_trust_bundle_version(&self) -> Result<Option<u64>, SecurityStoreError> {
        let mut client = self.lock_client()?;
        let version: Option<i64> = client
            .query_one(
                "SELECT (SELECT version FROM trust_bundle_state WHERE singleton = 1)",
                &[],
            )
            .map_err(|_| SecurityStoreError::Unavailable)?
            .get(0);
        version
            .map(|v| u64::try_from(v).map_err(|_| SecurityStoreError::Unavailable))
            .transpose()
    }

    fn approval_is_revoked(&self, approval_id: &str) -> Result<bool, SecurityStoreError> {
        let mut client = self.lock_client()?;
        client
            .query_one(
                "SELECT EXISTS(SELECT 1 FROM revoked_approvals WHERE approval_id = $1)",
                &[&approval_id],
            )
            .map(|row| row.get(0))
            .map_err(|_| SecurityStoreError::Unavailable)
    }

    fn consume_approval(
        &self,
        receipt: ApprovalReceipt<'_>,
    ) -> Result<bool, ApprovalConsumptionError> {
        if receipt.approval_id.trim().is_empty()
            || receipt.payload_digest.len() != 32
            || receipt.owner_subject.trim().is_empty()
            || receipt.signer_issuer.trim().is_empty()
            || receipt.signer_key_id.trim().is_empty()
            || receipt.request_subject.trim().is_empty()
            || receipt.capability.trim().is_empty()
            || receipt.resource.trim().is_empty()
            || receipt.policy_version.trim().is_empty()
            || receipt.issued_at >= receipt.expires_at
            || receipt.consumed_at < receipt.issued_at
            || receipt.consumed_at >= receipt.expires_at
            || receipt.expires_at - receipt.issued_at > 900
        {
            return Err(ApprovalConsumptionError::Store(
                SecurityStoreError::InvalidVersion,
            ));
        }
        let consumed_at = as_i64(receipt.consumed_at).map_err(ApprovalConsumptionError::Store)?;
        let issued_at = as_i64(receipt.issued_at).map_err(ApprovalConsumptionError::Store)?;
        let expires_at = as_i64(receipt.expires_at).map_err(ApprovalConsumptionError::Store)?;
        let mut client = self
            .client
            .lock()
            .map_err(|_| ApprovalConsumptionError::Store(SecurityStoreError::Unavailable))?;
        let mut tx = client
            .transaction()
            .map_err(|_| ApprovalConsumptionError::Store(SecurityStoreError::Unavailable))?;
        lock_writes(&mut tx)
            .map_err(|_| ApprovalConsumptionError::Store(SecurityStoreError::Unavailable))?;

        let signer_revoked: bool = tx
            .query_one(
                "SELECT EXISTS(SELECT 1 FROM revoked_keys WHERE issuer = $1 AND key_id = $2)",
                &[&receipt.signer_issuer, &receipt.signer_key_id],
            )
            .map_err(|_| ApprovalConsumptionError::Store(SecurityStoreError::Unavailable))?
            .get(0);
        if signer_revoked {
            return Err(ApprovalConsumptionError::SigningKeyRevoked);
        }
        let approval_revoked: bool = tx
            .query_one(
                "SELECT EXISTS(SELECT 1 FROM revoked_approvals WHERE approval_id = $1)",
                &[&receipt.approval_id],
            )
            .map_err(|_| ApprovalConsumptionError::Store(SecurityStoreError::Unavailable))?
            .get(0);
        if approval_revoked {
            return Err(ApprovalConsumptionError::ApprovalRevoked);
        }

        let inserted = tx
            .execute(
                "INSERT INTO approval_consumptions(approval_id, scope_digest, consumed_at)
             VALUES($1, $2, $3) ON CONFLICT(approval_id) DO NOTHING",
                &[&receipt.approval_id, &receipt.payload_digest, &consumed_at],
            )
            .map_err(|_| ApprovalConsumptionError::Store(SecurityStoreError::Unavailable))?;
        if inserted == 0 {
            return Ok(false);
        }
        tx.execute(
            "INSERT INTO approval_receipts(
                approval_id, payload_digest, owner_subject, signer_key_id,
                request_subject, capability, resource, policy_version,
                issued_at, expires_at, consumed_at
             ) VALUES($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
            &[
                &receipt.approval_id,
                &receipt.payload_digest,
                &receipt.owner_subject,
                &receipt.signer_key_id,
                &receipt.request_subject,
                &receipt.capability,
                &receipt.resource,
                &receipt.policy_version,
                &issued_at,
                &expires_at,
                &consumed_at,
            ],
        )
        .map_err(|_| ApprovalConsumptionError::Store(SecurityStoreError::Unavailable))?;
        tx.commit()
            .map_err(|_| ApprovalConsumptionError::Store(SecurityStoreError::Unavailable))?;
        Ok(true)
    }

    fn apply_signed_revocation(
        &self,
        command_id: &str,
        owner_subject: &str,
        signer_key_id: &str,
        digest: &[u8],
        at: u64,
        target: RevocationTarget,
    ) -> Result<bool, SecurityStoreError> {
        if command_id.trim().is_empty() || digest.len() != 32 {
            return Err(SecurityStoreError::InvalidVersion);
        }
        let at = as_i64(at)?;
        let mut client = self.lock_client()?;
        let mut tx = client
            .transaction()
            .map_err(|_| SecurityStoreError::Unavailable)?;
        lock_writes(&mut tx).map_err(|_| SecurityStoreError::Unavailable)?;

        let signer_revoked: bool = tx
            .query_one(
                "SELECT EXISTS(SELECT 1 FROM revoked_keys WHERE issuer = $1 AND key_id = $2)",
                &[&"iroka:owner-authority", &signer_key_id],
            )
            .map_err(|_| SecurityStoreError::Unavailable)?
            .get(0);
        if signer_revoked {
            return Err(SecurityStoreError::SignerRevoked);
        }

        if let Some(row) = tx
            .query_opt(
                "SELECT digest FROM security_command_replays WHERE command_id = $1",
                &[&command_id],
            )
            .map_err(|_| SecurityStoreError::Unavailable)?
        {
            let existing_digest: Vec<u8> = row.get(0);
            return if existing_digest == digest {
                Ok(false)
            } else {
                Err(SecurityStoreError::CommandConflict)
            };
        }
        tx.execute(
            "INSERT INTO security_command_replays(command_id, digest, owner_subject, signer_key_id, consumed_at)
             VALUES($1, $2, $3, $4, $5)",
            &[&command_id, &digest, &owner_subject, &signer_key_id, &at],
        )
        .map_err(|_| SecurityStoreError::Unavailable)?;

        let (action, target_name, reason) = match &target {
            RevocationTarget::Credential {
                issuer,
                credential_id,
                reason,
            } => (
                "revoke_credential",
                format!("{issuer}:{credential_id}"),
                reason.clone(),
            ),
            RevocationTarget::Key {
                issuer,
                key_id,
                reason,
            } => (
                "revoke_signing_key",
                format!("{issuer}:{key_id}"),
                reason.clone(),
            ),
            RevocationTarget::Approval {
                approval_id,
                reason,
            } => ("revoke_approval", approval_id.clone(), reason.clone()),
        };
        match target {
            RevocationTarget::Credential {
                issuer,
                credential_id,
                reason,
            } => {
                tx.execute(
                    "INSERT INTO revoked_credentials(issuer, credential_id, revoked_at, reason)
                     VALUES($1, $2, $3, $4) ON CONFLICT(issuer, credential_id) DO NOTHING",
                    &[&issuer, &credential_id, &at, &reason],
                )
                .map_err(|_| SecurityStoreError::Unavailable)?;
            }
            RevocationTarget::Key {
                issuer,
                key_id,
                reason,
            } => {
                tx.execute(
                    "INSERT INTO revoked_keys(issuer, key_id, revoked_at, reason)
                     VALUES($1, $2, $3, $4) ON CONFLICT(issuer, key_id) DO NOTHING",
                    &[&issuer, &key_id, &at, &reason],
                )
                .map_err(|_| SecurityStoreError::Unavailable)?;
            }
            RevocationTarget::Approval {
                approval_id,
                reason,
            } => {
                tx.execute(
                    "INSERT INTO revoked_approvals(approval_id, revoked_at, reason)
                     VALUES($1, $2, $3) ON CONFLICT(approval_id) DO NOTHING",
                    &[&approval_id, &at, &reason],
                )
                .map_err(|_| SecurityStoreError::Unavailable)?;
            }
        }
        tx.execute(
            "INSERT INTO security_command_log(
                command_id, digest, owner_subject, signer_key_id, action,
                target, reason, occurred_at
             ) VALUES($1, $2, $3, $4, $5, $6, $7, $8)",
            &[
                &command_id,
                &digest,
                &owner_subject,
                &signer_key_id,
                &action,
                &target_name,
                &reason,
                &at,
            ],
        )
        .map_err(|_| SecurityStoreError::Unavailable)?;
        tx.commit().map_err(|_| SecurityStoreError::Unavailable)?;
        Ok(true)
    }
}

impl RevocationChecker for PostgresSecurityStore {
    fn credential_revoked(
        &self,
        issuer: &str,
        credential_id: &str,
    ) -> Result<bool, RevocationError> {
        let mut client = self
            .client
            .lock()
            .map_err(|_| RevocationError::Unavailable)?;
        client
            .query_one(
                "SELECT EXISTS(SELECT 1 FROM revoked_credentials
             WHERE issuer = $1 AND credential_id = $2)",
                &[&issuer, &credential_id],
            )
            .map(|row| row.get(0))
            .map_err(|_| RevocationError::Unavailable)
    }

    fn key_revoked(&self, issuer: &str, key_id: &str) -> Result<bool, RevocationError> {
        let mut client = self
            .client
            .lock()
            .map_err(|_| RevocationError::Unavailable)?;
        client
            .query_one(
                "SELECT EXISTS(SELECT 1 FROM revoked_keys WHERE issuer = $1 AND key_id = $2)",
                &[&issuer, &key_id],
            )
            .map(|row| row.get(0))
            .map_err(|_| RevocationError::Unavailable)
    }
}
