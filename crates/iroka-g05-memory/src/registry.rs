//! G05-owned episodic-consent persistence only.
//!
//! Organization reviewer designation, delegation, revocation and approval
//! authority are deliberately absent from this registry. Those decisions are
//! resolved by G02; cryptographic reviewer proof is verified by G01.
use crate::{EpisodicConsentAuthority, G05Error, Purpose};
use native_tls::TlsConnector;
use postgres::Client;
use postgres_native_tls::MakeTlsConnector;
use rusqlite::{params, Connection, OptionalExtension};
use std::path::Path;
use std::sync::{Arc, Mutex};

#[derive(Clone)]
pub struct SqliteG05AuthorityRegistry {
    pub(crate) connection: Arc<Mutex<Connection>>,
}

impl SqliteG05AuthorityRegistry {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, G05Error> {
        let connection = Connection::open(path).map_err(|_| G05Error::AuthorityUnavailable)?;
        Self::from_connection(connection)
    }

    pub fn open_in_memory() -> Result<Self, G05Error> {
        let connection =
            Connection::open_in_memory().map_err(|_| G05Error::AuthorityUnavailable)?;
        Self::from_connection(connection)
    }

    fn from_connection(connection: Connection) -> Result<Self, G05Error> {
        connection
            .busy_timeout(std::time::Duration::from_secs(5))
            .map_err(|_| G05Error::AuthorityUnavailable)?;
        connection
            .execute_batch(
                "PRAGMA foreign_keys=ON;
                 PRAGMA journal_mode=WAL;
                 PRAGMA synchronous=FULL;
                 CREATE TABLE IF NOT EXISTS g05_episodic_consents(
                   consent_ref TEXT PRIMARY KEY,
                   tenant_ref TEXT NOT NULL,
                   subject_ref TEXT NOT NULL,
                   purpose TEXT NOT NULL,
                   grant_issuer TEXT NOT NULL,
                   grant_credential_id TEXT NOT NULL,
                   granted_at INTEGER NOT NULL,
                   expires_at INTEGER NOT NULL,
                   revoked_at INTEGER,
                   version INTEGER NOT NULL CHECK(version>0),
                   action_ref TEXT NOT NULL
                 );
                 CREATE INDEX IF NOT EXISTS g05_consent_scope
                   ON g05_episodic_consents(tenant_ref,subject_ref,purpose);",
            )
            .map_err(|_| G05Error::AuthorityUnavailable)?;

        // Preserve historical rows for forensic review, but remove the legacy
        // authority table names so no G05 code can treat them as canonical.
        let legacy_designations: bool = connection
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='g05_reviewer_designations')",
                [],
                |row| row.get(0),
            )
            .map_err(|_| G05Error::AuthorityUnavailable)?;
        if legacy_designations {
            connection
                .execute_batch(
                    "DROP INDEX IF EXISTS g05_reviewer_scope;
                     ALTER TABLE g05_reviewer_designations
                     RENAME TO g05_legacy_reviewer_designations_non_authoritative;",
                )
                .map_err(|_| G05Error::AuthorityUnavailable)?;
        }
        let legacy_consumptions: bool = connection
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='g05_consumed_reviewer_approvals')",
                [],
                |row| row.get(0),
            )
            .map_err(|_| G05Error::AuthorityUnavailable)?;
        if legacy_consumptions {
            connection
                .execute_batch(
                    "ALTER TABLE g05_consumed_reviewer_approvals
                     RENAME TO g05_legacy_reviewer_consumptions_non_authoritative;",
                )
                .map_err(|_| G05Error::AuthorityUnavailable)?;
        }

        Ok(Self {
            connection: Arc::new(Mutex::new(connection)),
        })
    }

    /// Store only G05-owned episodic opt-in. This API cannot create or alter
    /// organization roles, reviewer designations or delegations.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn grant_episodic_consent(
        &self,
        consent_ref: &str,
        tenant_ref: &str,
        subject_ref: &str,
        purpose: Purpose,
        issuer: &str,
        credential_id: &str,
        granted_at: u64,
        expires_at: u64,
        action_ref: &str,
    ) -> Result<(), G05Error> {
        if [
            consent_ref,
            tenant_ref,
            subject_ref,
            issuer,
            credential_id,
            action_ref,
        ]
        .iter()
        .any(|v| v.trim().is_empty() || v.len() > 512)
            || granted_at >= expires_at
        {
            return Err(G05Error::MalformedRecord);
        }
        let c = self
            .connection
            .lock()
            .map_err(|_| G05Error::AuthorityUnavailable)?;
        c.execute(
            "INSERT INTO g05_episodic_consents
             (consent_ref,tenant_ref,subject_ref,purpose,grant_issuer,grant_credential_id,
              granted_at,expires_at,revoked_at,version,action_ref)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,NULL,1,?9)",
            params![
                consent_ref,
                tenant_ref,
                subject_ref,
                purpose_key(purpose),
                issuer,
                credential_id,
                to_i64(granted_at)?,
                to_i64(expires_at)?,
                action_ref
            ],
        )
        .map_err(|_| G05Error::DuplicateRecord)?;
        Ok(())
    }

    /// Verify opt-in and run the protected capture while holding the consent
    /// registry lock, so a concurrent withdrawal cannot race the capture.
    pub(crate) fn with_active_opt_in<T>(
        &self,
        reference: &str,
        tenant: &str,
        subject: &str,
        purpose: Purpose,
        now: u64,
        effect: impl FnOnce() -> Result<T, G05Error>,
    ) -> Result<T, G05Error> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| G05Error::AuthorityUnavailable)?;
        let row: Option<(String, String, String, i64, i64, Option<i64>)> = connection
            .query_row(
                "SELECT tenant_ref,subject_ref,purpose,granted_at,expires_at,revoked_at
                 FROM g05_episodic_consents WHERE consent_ref=?1",
                [reference],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                },
            )
            .optional()
            .map_err(|_| G05Error::AuthorityUnavailable)?;
        let (stored_tenant, stored_subject, stored_purpose, granted, expires, revoked) =
            row.ok_or(G05Error::EpisodicOptInRequired)?;
        if stored_tenant != tenant
            || stored_subject != subject
            || stored_purpose != purpose_key(purpose)
        {
            return Err(G05Error::ConsentScopeMismatch);
        }
        if revoked.is_some() || now < from_i64(granted)? || now >= from_i64(expires)? {
            return Err(G05Error::EpisodicOptInRequired);
        }
        // Keep the lock through the repository write; withdrawal serializes after it.
        effect()
    }

    pub(crate) fn revoke_episodic_consent(
        &self,
        consent_ref: &str,
        tenant_ref: &str,
        subject_ref: &str,
        now: u64,
    ) -> Result<(), G05Error> {
        let c = self
            .connection
            .lock()
            .map_err(|_| G05Error::AuthorityUnavailable)?;
        let changed = c
            .execute(
                "UPDATE g05_episodic_consents SET revoked_at=?1,version=version+1
                 WHERE consent_ref=?2 AND tenant_ref=?3 AND subject_ref=?4 AND revoked_at IS NULL",
                params![to_i64(now)?, consent_ref, tenant_ref, subject_ref],
            )
            .map_err(|_| G05Error::AuthorityUnavailable)?;
        if changed != 1 {
            return Err(G05Error::EpisodicOptInRequired);
        }
        Ok(())
    }
}

impl EpisodicConsentAuthority for SqliteG05AuthorityRegistry {
    fn verify_active_opt_in(
        &self,
        reference: &str,
        tenant: &str,
        subject: &str,
        purpose: Purpose,
        now: u64,
    ) -> Result<(), G05Error> {
        let c = self
            .connection
            .lock()
            .map_err(|_| G05Error::AuthorityUnavailable)?;
        let row: Option<(String, String, String, i64, i64, Option<i64>)> = c
            .query_row(
                "SELECT tenant_ref,subject_ref,purpose,granted_at,expires_at,revoked_at
                 FROM g05_episodic_consents WHERE consent_ref=?1",
                [reference],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                },
            )
            .optional()
            .map_err(|_| G05Error::AuthorityUnavailable)?;
        let (t, s, p, g, e, revoked) = row.ok_or(G05Error::EpisodicOptInRequired)?;
        if t != tenant || s != subject || p != purpose_key(purpose) {
            return Err(G05Error::ConsentScopeMismatch);
        }
        if revoked.is_some() || now < from_i64(g)? || now >= from_i64(e)? {
            return Err(G05Error::EpisodicOptInRequired);
        }
        Ok(())
    }
}

fn purpose_key(p: Purpose) -> &'static str {
    match p {
        Purpose::TaskContinuity => "TASK_CONTINUITY",
        Purpose::UserPreference => "USER_PREFERENCE",
        Purpose::ProjectContext => "PROJECT_CONTEXT",
        Purpose::OrganizationalContext => "ORGANIZATIONAL_CONTEXT",
        Purpose::OperationalHistory => "OPERATIONAL_HISTORY",
        Purpose::AuthorizedSystemAssurance => "AUTHORIZED_SYSTEM_ASSURANCE",
    }
}
fn to_i64(v: u64) -> Result<i64, G05Error> {
    i64::try_from(v).map_err(|_| G05Error::MalformedRecord)
}
fn from_i64(v: i64) -> Result<u64, G05Error> {
    u64::try_from(v).map_err(|_| G05Error::AuthorityUnavailable)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn g05_registry_does_not_create_local_reviewer_authority() {
        let registry = SqliteG05AuthorityRegistry::open_in_memory().unwrap();
        let connection = registry.connection.lock().unwrap();
        let count: i64 = connection.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='g05_reviewer_designations'",
            [],
            |row| row.get(0),
        ).unwrap();
        assert_eq!(count, 0);
    }
}

#[cfg(test)]
mod migration_tests {
    use super::*;

    #[test]
    fn legacy_reviewer_tables_are_quarantined_not_authoritative() {
        let connection = Connection::open_in_memory().unwrap();
        connection
            .execute_batch(
                "CREATE TABLE g05_reviewer_designations (designation_ref TEXT PRIMARY KEY);
                 CREATE INDEX g05_reviewer_scope ON g05_reviewer_designations(designation_ref);
                 CREATE TABLE g05_consumed_reviewer_approvals (approval_ref TEXT PRIMARY KEY);",
            )
            .unwrap();
        let _registry = SqliteG05AuthorityRegistry::from_connection(connection).unwrap();
        let c = _registry.connection.lock().unwrap();
        let active_count: i64 = c.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='g05_reviewer_designations'",
            [],
            |row| row.get(0),
        ).unwrap();
        let legacy_count: i64 = c.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='g05_legacy_reviewer_designations_non_authoritative'",
            [],
            |row| row.get(0),
        ).unwrap();
        let consumed_legacy_count: i64 = c.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='g05_legacy_reviewer_consumptions_non_authoritative'",
            [],
            |row| row.get(0),
        ).unwrap();
        assert_eq!(active_count, 0);
        assert_eq!(legacy_count, 1);
        assert_eq!(consumed_legacy_count, 1);
    }
}

/// Shared PostgreSQL persistence for episodic opt-in. The row lock is held
/// through the protected capture callback so withdrawal serializes after it.
#[derive(Clone)]
pub struct PostgresG05AuthorityRegistry {
    client: Arc<Mutex<Client>>,
}
impl PostgresG05AuthorityRegistry {
    pub fn connect(connection_string: &str) -> Result<Self, G05Error> {
        if !connection_string.contains("sslmode=verify-full") {
            return Err(G05Error::AuthorityUnavailable);
        }
        let tls = TlsConnector::builder()
            .build()
            .map_err(|_| G05Error::AuthorityUnavailable)?;
        let mut client = Client::connect(connection_string, MakeTlsConnector::new(tls))
            .map_err(|_| G05Error::AuthorityUnavailable)?;
        client
            .batch_execute("SET ROLE iroka_g05_runtime")
            .map_err(|_| G05Error::AuthorityUnavailable)?;
        Ok(Self {
            client: Arc::new(Mutex::new(client)),
        })
    }
    #[cfg(test)]
    pub(crate) fn from_client(client: Client) -> Self {
        Self {
            client: Arc::new(Mutex::new(client)),
        }
    }
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn grant_episodic_consent(
        &self,
        consent_ref: &str,
        tenant_ref: &str,
        subject_ref: &str,
        purpose: Purpose,
        issuer: &str,
        credential_id: &str,
        granted_at: u64,
        expires_at: u64,
        action_ref: &str,
    ) -> Result<(), G05Error> {
        if [
            consent_ref,
            tenant_ref,
            subject_ref,
            issuer,
            credential_id,
            action_ref,
        ]
        .iter()
        .any(|v| v.trim().is_empty() || v.len() > 512)
            || granted_at >= expires_at
        {
            return Err(G05Error::MalformedRecord);
        }
        let mut client = self
            .client
            .lock()
            .map_err(|_| G05Error::AuthorityUnavailable)?;
        client
            .execute(
                "INSERT INTO g05_episodic_consents
             (consent_ref,tenant_ref,subject_ref,purpose,grant_issuer,grant_credential_id,
              granted_at,expires_at,revoked_at,version,action_ref)
             VALUES($1,$2,$3,$4,$5,$6,$7,$8,NULL,1,$9)",
                &[
                    &consent_ref,
                    &tenant_ref,
                    &subject_ref,
                    &purpose_key(purpose),
                    &issuer,
                    &credential_id,
                    &to_i64(granted_at)?,
                    &to_i64(expires_at)?,
                    &action_ref,
                ],
            )
            .map_err(|error| {
                if error
                    .as_db_error()
                    .is_some_and(|db| db.code().code() == "23505")
                {
                    G05Error::DuplicateRecord
                } else {
                    G05Error::AuthorityUnavailable
                }
            })?;
        Ok(())
    }
    pub(crate) fn with_active_opt_in<T>(
        &self,
        reference: &str,
        tenant: &str,
        subject: &str,
        purpose: Purpose,
        now: u64,
        effect: impl FnOnce() -> Result<T, G05Error>,
    ) -> Result<T, G05Error> {
        let mut client = self
            .client
            .lock()
            .map_err(|_| G05Error::AuthorityUnavailable)?;
        let mut tx = client
            .transaction()
            .map_err(|_| G05Error::AuthorityUnavailable)?;
        let row = tx
            .query_opt(
                "SELECT tenant_ref,subject_ref,purpose,granted_at,expires_at,revoked_at
             FROM g05_episodic_consents WHERE consent_ref=$1 FOR UPDATE",
                &[&reference],
            )
            .map_err(|_| G05Error::AuthorityUnavailable)?
            .ok_or(G05Error::EpisodicOptInRequired)?;
        let stored_tenant: String = row.get(0);
        let stored_subject: String = row.get(1);
        let stored_purpose: String = row.get(2);
        let granted: i64 = row.get(3);
        let expires: i64 = row.get(4);
        let revoked: Option<i64> = row.get(5);
        if stored_tenant != tenant
            || stored_subject != subject
            || stored_purpose != purpose_key(purpose)
        {
            return Err(G05Error::ConsentScopeMismatch);
        }
        if revoked.is_some() || now < from_i64(granted)? || now >= from_i64(expires)? {
            return Err(G05Error::EpisodicOptInRequired);
        }
        let result = effect()?;
        tx.commit().map_err(|_| G05Error::AuthorityUnavailable)?;
        Ok(result)
    }
    pub(crate) fn revoke_episodic_consent(
        &self,
        consent_ref: &str,
        tenant_ref: &str,
        subject_ref: &str,
        now: u64,
    ) -> Result<(), G05Error> {
        let mut client = self
            .client
            .lock()
            .map_err(|_| G05Error::AuthorityUnavailable)?;
        let changed = client
            .execute(
                "UPDATE g05_episodic_consents SET revoked_at=$1,version=version+1
             WHERE consent_ref=$2 AND tenant_ref=$3 AND subject_ref=$4 AND revoked_at IS NULL",
                &[&to_i64(now)?, &consent_ref, &tenant_ref, &subject_ref],
            )
            .map_err(|_| G05Error::AuthorityUnavailable)?;
        if changed != 1 {
            return Err(G05Error::EpisodicOptInRequired);
        }
        Ok(())
    }
}
impl EpisodicConsentAuthority for PostgresG05AuthorityRegistry {
    fn verify_active_opt_in(
        &self,
        reference: &str,
        tenant: &str,
        subject: &str,
        purpose: Purpose,
        now: u64,
    ) -> Result<(), G05Error> {
        let mut client = self
            .client
            .lock()
            .map_err(|_| G05Error::AuthorityUnavailable)?;
        let row = client
            .query_opt(
                "SELECT tenant_ref,subject_ref,purpose,granted_at,expires_at,revoked_at
             FROM g05_episodic_consents WHERE consent_ref=$1",
                &[&reference],
            )
            .map_err(|_| G05Error::AuthorityUnavailable)?
            .ok_or(G05Error::EpisodicOptInRequired)?;
        let t: String = row.get(0);
        let s: String = row.get(1);
        let p: String = row.get(2);
        let granted: i64 = row.get(3);
        let expires: i64 = row.get(4);
        let revoked: Option<i64> = row.get(5);
        if t != tenant || s != subject || p != purpose_key(purpose) {
            return Err(G05Error::ConsentScopeMismatch);
        }
        if revoked.is_some() || now < from_i64(granted)? || now >= from_i64(expires)? {
            return Err(G05Error::EpisodicOptInRequired);
        }
        Ok(())
    }
}
