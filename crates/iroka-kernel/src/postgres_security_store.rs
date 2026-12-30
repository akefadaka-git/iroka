//! Shared PostgreSQL adapter for durable security and approval state.
//!
//! Mutating operations take the same transaction-scoped advisory lock. This
//! gives independent processes a single serialization order for trust updates,
//! signed revocations and approval consumption without relying on a Rust mutex.

use std::path::Path;
use std::str::FromStr;
use std::sync::Mutex;

use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode, SslVersion};
use postgres::config::SslMode;
use postgres::{Client, Config};
use postgres_openssl::MakeTlsConnector;

use crate::identity_crypto::{RevocationChecker, RevocationError};
use crate::persistence::SecurityStore;
use crate::security_store::{
    tenant_membership_record_digest, ApprovalConsumptionError, ApprovalReceipt,
    AuthorityCheckpointStore, RevocationTarget, SecurityStoreError, TenantMembershipRecord,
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
);
CREATE TABLE IF NOT EXISTS reviewer_proof_consumptions (
    issuer TEXT NOT NULL, credential_id TEXT NOT NULL, proof_id TEXT NOT NULL,
    digest BYTEA NOT NULL CHECK (octet_length(digest) = 32), consumed_at BIGINT NOT NULL,
    PRIMARY KEY (issuer, credential_id, proof_id)
);
CREATE TABLE IF NOT EXISTS tenant_memberships (
    subject TEXT NOT NULL, tenant_id TEXT NOT NULL,
    active BOOLEAN NOT NULL, version BIGINT NOT NULL CHECK (version > 0),
    updated_at BIGINT NOT NULL, command_id TEXT NOT NULL,
    record_digest BYTEA NOT NULL CHECK (octet_length(record_digest) = 32),
    PRIMARY KEY (subject, tenant_id)
);
CREATE TABLE IF NOT EXISTS authority_registry_checkpoints (
    registry TEXT PRIMARY KEY, revision BIGINT NOT NULL CHECK (revision > 0),
    digest BYTEA NOT NULL CHECK (octet_length(digest) = 32)
);";

/// PostgreSQL-backed implementation of the SecurityStore contract.
pub struct PostgresSecurityStore {
    client: Mutex<Client>,
}

impl PostgresSecurityStore {
    /// Provision the schema using a migration/owner connection. This is the only
    /// adapter entry point that creates schemas or tables.
    pub fn initialize_schema(
        database_url: &str,
        schema: &str,
        ca_certificate: &Path,
    ) -> Result<(), SecurityStoreError> {
        if !valid_schema_name(schema) || !ca_certificate.is_file() {
            return Err(SecurityStoreError::Unavailable);
        }
        let mut client = connect_tls(database_url, ca_certificate)?;
        client
            .batch_execute(&format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\""))
            .map_err(|_| SecurityStoreError::Unavailable)?;
        let mut tx = client
            .transaction()
            .map_err(|_| SecurityStoreError::Unavailable)?;
        tx.batch_execute(&format!("SET LOCAL search_path TO \"{schema}\""))
            .map_err(|_| SecurityStoreError::Unavailable)?;
        tx.batch_execute(SCHEMA)
            .map_err(|_| SecurityStoreError::Unavailable)?;
        tx.batch_execute(
            "ALTER TABLE tenant_memberships ADD COLUMN IF NOT EXISTS record_digest BYTEA;",
        )
        .map_err(|_| SecurityStoreError::Unavailable)?;
        let legacy = tx.query(
            "SELECT subject,tenant_id,active,version FROM tenant_memberships WHERE record_digest IS NULL",
            &[],
        ).map_err(|_| SecurityStoreError::Unavailable)?;
        for row in legacy {
            let subject: String = row.get(0);
            let tenant_id: String = row.get(1);
            let active: bool = row.get(2);
            let version_i: i64 = row.get(3);
            let version = u64::try_from(version_i).map_err(|_| SecurityStoreError::Unavailable)?;
            let digest = tenant_membership_record_digest(&subject, &tenant_id, active, version);
            tx.execute(
                "UPDATE tenant_memberships SET record_digest=$1 WHERE subject=$2 AND tenant_id=$3 AND record_digest IS NULL",
                &[&&digest[..], &subject, &tenant_id],
            ).map_err(|_| SecurityStoreError::Unavailable)?;
        }
        tx.batch_execute("ALTER TABLE tenant_memberships ALTER COLUMN record_digest SET NOT NULL;")
            .map_err(|_| SecurityStoreError::Unavailable)?;
        tx.commit().map_err(|_| SecurityStoreError::Unavailable)
    }

    /// Connect with verified TLS to a pre-provisioned schema using a least-privilege
    /// runtime role. This method performs no DDL and rejects CREATE/TEMP privileges.
    pub fn connect_with_schema(
        database_url: &str,
        schema: &str,
        ca_certificate: &Path,
    ) -> Result<Self, SecurityStoreError> {
        if !valid_schema_name(schema) || !ca_certificate.is_file() {
            return Err(SecurityStoreError::Unavailable);
        }
        let mut client = connect_tls(database_url, ca_certificate)?;
        client
            .batch_execute(&format!("SET search_path TO \"{schema}\""))
            .map_err(|_| SecurityStoreError::Unavailable)?;
        let privileges = client
            .query_one(
                "SELECT has_schema_privilege(current_user, $1, 'USAGE'),
                        has_schema_privilege(current_user, $1, 'CREATE'),
                        has_database_privilege(current_user, current_database(), 'CREATE'),
                        has_database_privilege(current_user, current_database(), 'TEMP')",
                &[&schema],
            )
            .map_err(|_| SecurityStoreError::Unavailable)?;
        let can_use: bool = privileges.get(0);
        let can_create: bool = privileges.get(1);
        let can_create_schema: bool = privileges.get(2);
        let can_temp: bool = privileges.get(3);
        if !can_use || can_create || can_create_schema || can_temp {
            return Err(SecurityStoreError::Unavailable);
        }
        let required_tables = [
            "trust_bundle_history",
            "security_command_replays",
            "security_command_log",
            "approval_receipts",
            "trust_bundle_state",
            "revoked_credentials",
            "revoked_keys",
            "revoked_approvals",
            "approval_consumptions",
            "reviewer_proof_consumptions",
            "tenant_memberships",
            "authority_registry_checkpoints",
        ];
        for table in required_tables {
            let exists: bool = client
                .query_one("SELECT to_regclass($1) IS NOT NULL", &[&table])
                .map_err(|_| SecurityStoreError::Unavailable)?
                .get(0);
            if !exists {
                return Err(SecurityStoreError::Unavailable);
            }
        }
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

fn connect_tls(database_url: &str, ca_certificate: &Path) -> Result<Client, SecurityStoreError> {
    if !ca_certificate.is_file() {
        return Err(SecurityStoreError::Unavailable);
    }
    let mut builder =
        SslConnector::builder(SslMethod::tls()).map_err(|_| SecurityStoreError::Unavailable)?;
    builder
        .set_ca_file(ca_certificate)
        .map_err(|_| SecurityStoreError::Unavailable)?;
    builder.set_verify(SslVerifyMode::PEER);
    builder
        .set_min_proto_version(Some(SslVersion::TLS1_2))
        .map_err(|_| SecurityStoreError::Unavailable)?;
    let mut tls = MakeTlsConnector::new(builder.build());
    tls.set_callback(|configuration, _domain| {
        configuration.set_verify(SslVerifyMode::PEER);
        configuration.set_verify_hostname(true);
        configuration.set_use_server_name_indication(true);
        Ok(())
    });
    let mut config = Config::from_str(database_url).map_err(|_| SecurityStoreError::Unavailable)?;
    config.ssl_mode(SslMode::Require);
    config
        .connect(tls)
        .map_err(|_| SecurityStoreError::Unavailable)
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
            || receipt
                .expires_at
                .checked_sub(receipt.issued_at)
                .map_or(true, |lifetime| lifetime > 900)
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
            RevocationTarget::TenantMembership {
                subject,
                tenant_id,
                active,
                version,
                reason,
            } => (
                "set_tenant_membership",
                format!("{subject}:{tenant_id}:v{version}:active={active}"),
                reason.clone(),
            ),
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
            RevocationTarget::TenantMembership {
                subject,
                tenant_id,
                active,
                version,
                reason: _,
            } => {
                if subject.trim().is_empty() || tenant_id.trim().is_empty() || version == 0 {
                    return Err(SecurityStoreError::InvalidVersion);
                }
                let version = as_i64(version)?;
                let record_digest =
                    tenant_membership_record_digest(&subject, &tenant_id, active, version as u64);
                let current = tx.query_opt(
                    "SELECT version,record_digest FROM tenant_memberships WHERE subject = $1 AND tenant_id = $2 FOR UPDATE",
                    &[&subject, &tenant_id],
                ).map_err(|_| SecurityStoreError::Unavailable)?;
                if let Some(row) = current {
                    let current_version: i64 = row.get(0);
                    let current_digest: Vec<u8> = row.get(1);
                    if version < current_version {
                        return Err(SecurityStoreError::Rollback);
                    }
                    if version == current_version {
                        if current_digest.as_slice() != &record_digest[..] {
                            return Err(SecurityStoreError::ConflictingVersion);
                        }
                    } else {
                        let changed = tx.execute(
                            "UPDATE tenant_memberships SET active=$1,version=$2,updated_at=$3,command_id=$4,record_digest=$5 WHERE subject=$6 AND tenant_id=$7 AND version=$8",
                            &[&active,&version,&at,&command_id,&&record_digest[..],&subject,&tenant_id,&current_version],
                        ).map_err(|_| SecurityStoreError::Unavailable)?;
                        if changed != 1 {
                            return Err(SecurityStoreError::Unavailable);
                        }
                    }
                } else {
                    let changed = tx.execute(
                        "INSERT INTO tenant_memberships(subject,tenant_id,active,version,updated_at,command_id,record_digest) VALUES($1,$2,$3,$4,$5,$6,$7)",
                        &[&subject,&tenant_id,&active,&version,&at,&command_id,&&record_digest[..]],
                    ).map_err(|_| SecurityStoreError::Unavailable)?;
                    if changed != 1 {
                        return Err(SecurityStoreError::Unavailable);
                    }
                }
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
    fn consume_reviewer_proof(
        &self,
        issuer: &str,
        credential_id: &str,
        proof_id: &str,
        digest: &[u8],
        now: u64,
    ) -> Result<(), SecurityStoreError> {
        if issuer.trim().is_empty()
            || credential_id.trim().is_empty()
            || proof_id.trim().is_empty()
            || digest.len() != 32
        {
            return Err(SecurityStoreError::InvalidVersion);
        }
        let now = as_i64(now)?;
        let mut client = self.lock_client()?;
        let mut tx = client
            .transaction()
            .map_err(|_| SecurityStoreError::Unavailable)?;
        lock_writes(&mut tx).map_err(|_| SecurityStoreError::Unavailable)?;
        tx.execute(
            "INSERT INTO reviewer_proof_consumptions(issuer, credential_id, proof_id, digest, consumed_at)
             VALUES($1, $2, $3, $4, $5)",
            &[&issuer, &credential_id, &proof_id, &digest, &now],
        )
        .map_err(|error| {
            if error.code() == Some(&postgres::error::SqlState::UNIQUE_VIOLATION) {
                SecurityStoreError::ConflictingVersion
            } else {
                SecurityStoreError::Unavailable
            }
        })?;
        tx.commit().map_err(|_| SecurityStoreError::Unavailable)
    }

    fn tenant_membership(
        &self,
        subject: &str,
        tenant_id: &str,
    ) -> Result<Option<TenantMembershipRecord>, SecurityStoreError> {
        if subject.trim().is_empty() || tenant_id.trim().is_empty() {
            return Err(SecurityStoreError::InvalidVersion);
        }
        let mut client = self.lock_client()?;
        let row = client.query_opt(
            "SELECT active, version, updated_at, record_digest FROM tenant_memberships WHERE subject = $1 AND tenant_id = $2",
            &[&subject, &tenant_id],
        ).map_err(|_| SecurityStoreError::Unavailable)?;
        row.map(|row| {
            let active: bool = row.get(0);
            let version: i64 = row.get(1);
            let updated_at: i64 = row.get(2);
            let digest: Vec<u8> = row.get(3);
            let version = u64::try_from(version).map_err(|_| SecurityStoreError::Unavailable)?;
            let expected = tenant_membership_record_digest(subject, tenant_id, active, version);
            if digest.as_slice() != &expected[..] {
                return Err(SecurityStoreError::Unavailable);
            }
            let digest: [u8; 32] = digest
                .try_into()
                .map_err(|_| SecurityStoreError::Unavailable)?;
            Ok((
                active,
                version,
                u64::try_from(updated_at).map_err(|_| SecurityStoreError::Unavailable)?,
                digest,
            ))
        })
        .transpose()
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

impl AuthorityCheckpointStore for PostgresSecurityStore {
    fn advance_checkpoint(
        &self,
        registry: &str,
        revision: u64,
        digest: &[u8],
    ) -> Result<(), SecurityStoreError> {
        if !matches!(
            registry,
            "identity_roots" | "identity_succession" | "compatibility"
        ) || revision == 0
            || digest.len() != 32
        {
            return Err(SecurityStoreError::InvalidVersion);
        }
        let revision = as_i64(revision)?;
        let mut client = self.lock_client()?;
        let mut tx = client
            .transaction()
            .map_err(|_| SecurityStoreError::Unavailable)?;
        lock_writes(&mut tx).map_err(|_| SecurityStoreError::Unavailable)?;
        let current = tx
            .query_opt(
                "SELECT revision, digest FROM authority_registry_checkpoints WHERE registry = $1",
                &[&registry],
            )
            .map_err(|_| SecurityStoreError::Unavailable)?;
        if let Some(row) = current {
            let old_revision: i64 = row.get(0);
            let old_digest: Vec<u8> = row.get(1);
            if revision < old_revision {
                return Err(SecurityStoreError::AuthorityCheckpointRollback);
            }
            if revision == old_revision {
                if old_digest.as_slice() != digest {
                    return Err(SecurityStoreError::AuthorityCheckpointConflict);
                }
                tx.commit().map_err(|_| SecurityStoreError::Unavailable)?;
                return Ok(());
            }
        }
        tx.execute(
            "INSERT INTO authority_registry_checkpoints(registry, revision, digest)
             VALUES($1, $2, $3)
             ON CONFLICT(registry) DO UPDATE SET revision = EXCLUDED.revision, digest = EXCLUDED.digest",
            &[&registry, &revision, &digest],
        ).map_err(|_| SecurityStoreError::Unavailable)?;
        tx.commit().map_err(|_| SecurityStoreError::Unavailable)
    }

    fn verify_checkpoint(
        &self,
        registry: &str,
        revision: u64,
        digest: &[u8],
    ) -> Result<(), SecurityStoreError> {
        if !matches!(
            registry,
            "identity_roots" | "identity_succession" | "compatibility"
        ) || revision == 0
            || digest.len() != 32
        {
            return Err(SecurityStoreError::InvalidVersion);
        }
        let revision = as_i64(revision)?;
        let mut client = self.lock_client()?;
        let row = client
            .query_opt(
                "SELECT revision, digest FROM authority_registry_checkpoints WHERE registry = $1",
                &[&registry],
            )
            .map_err(|_| SecurityStoreError::Unavailable)?;
        match row {
            Some(row) => {
                let stored_revision: i64 = row.get(0);
                let stored_digest: Vec<u8> = row.get(1);
                if stored_revision > revision {
                    Err(SecurityStoreError::AuthorityCheckpointRollback)
                } else if stored_revision != revision || stored_digest.as_slice() != digest {
                    Err(SecurityStoreError::AuthorityCheckpointConflict)
                } else {
                    Ok(())
                }
            }
            None => Err(SecurityStoreError::Unavailable),
        }
    }
}
