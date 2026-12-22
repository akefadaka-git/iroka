//! Durable SQLite consent ledger.
//!
//! Consent registration is an issuance-time operation. Verification claims a
//! nonce only while the registered consent is active. Revocation checks and
//! nonce claims execute in one IMMEDIATE transaction.

use std::path::Path;
use std::sync::Mutex;

use rusqlite::{params, Connection, ErrorCode, OptionalExtension, TransactionBehavior};

use crate::consent::{ConsentLedger, ConsentLedgerError};

pub struct SqliteConsentLedger {
    connection: Mutex<Connection>,
}

impl SqliteConsentLedger {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, ConsentLedgerError> {
        let path = path.as_ref();
        #[cfg(unix)]
        {
            use std::fs::{symlink_metadata, OpenOptions};
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            match symlink_metadata(path) {
                Ok(metadata) => {
                    if metadata.file_type().is_symlink()
                        || metadata.permissions().mode() & 0o077 != 0
                    {
                        return Err(ConsentLedgerError::Unavailable);
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .mode(0o600)
                        .open(path)
                        .map_err(|_| ConsentLedgerError::Unavailable)?;
                }
                Err(_) => return Err(ConsentLedgerError::Unavailable),
            }
        }
        let connection = Connection::open(path).map_err(|_| ConsentLedgerError::Unavailable)?;
        Self::initialize(connection)
    }

    pub fn open_in_memory() -> Result<Self, ConsentLedgerError> {
        let connection =
            Connection::open_in_memory().map_err(|_| ConsentLedgerError::Unavailable)?;
        Self::initialize(connection)
    }

    fn initialize(connection: Connection) -> Result<Self, ConsentLedgerError> {
        connection
            .busy_timeout(std::time::Duration::from_secs(5))
            .map_err(|_| ConsentLedgerError::Unavailable)?;
        connection
            .execute_batch(
                "PRAGMA foreign_keys = ON;
                 PRAGMA journal_mode = WAL;
                 PRAGMA synchronous = FULL;
                 CREATE TABLE IF NOT EXISTS provider_consents (
                     consent_id TEXT PRIMARY KEY NOT NULL,
                     expires_at INTEGER NOT NULL CHECK (expires_at > 0),
                     registered_at INTEGER NOT NULL CHECK (registered_at >= 0)
                 );
                 CREATE TABLE IF NOT EXISTS provider_consent_revocations (
                     consent_id TEXT PRIMARY KEY NOT NULL
                         REFERENCES provider_consents(consent_id),
                     revoked_at INTEGER NOT NULL CHECK (revoked_at >= 0)
                 );
                 CREATE TABLE IF NOT EXISTS provider_consent_claims (
                     consent_id TEXT NOT NULL
                         REFERENCES provider_consents(consent_id),
                     nonce TEXT NOT NULL,
                     request_id TEXT NOT NULL UNIQUE,
                     claimed_at INTEGER NOT NULL CHECK (claimed_at >= 0),
                     PRIMARY KEY (consent_id, nonce)
                 );",
            )
            .map_err(|_| ConsentLedgerError::Unavailable)?;
        Ok(Self {
            connection: Mutex::new(connection),
        })
    }

    /// Persist a consent when the trusted issuer creates it. Duplicate IDs are
    /// rejected; issuance must never silently overwrite an existing grant.
    ///
    /// This crate-internal issuance hook remains staged until trusted issuer
    /// composition is wired into the runtime; it must not become public API.
    #[allow(dead_code)]
    pub(crate) fn register_issued_consent(
        &self,
        consent_id: &str,
        expires_at: u64,
        registered_at: u64,
    ) -> Result<(), ConsentLedgerError> {
        if !valid_identifier(consent_id) || expires_at <= registered_at {
            return Err(ConsentLedgerError::Unavailable);
        }
        let expires_at = i64::try_from(expires_at).map_err(|_| ConsentLedgerError::Unavailable)?;
        let registered_at =
            i64::try_from(registered_at).map_err(|_| ConsentLedgerError::Unavailable)?;
        let connection = self
            .connection
            .lock()
            .map_err(|_| ConsentLedgerError::Unavailable)?;
        connection
            .execute(
                "INSERT INTO provider_consents (consent_id, expires_at, registered_at)
                 VALUES (?1, ?2, ?3)",
                params![consent_id, expires_at, registered_at],
            )
            .map_err(map_insert_error)?;
        Ok(())
    }

    /// Revocation is durable and idempotent. A missing consent is not silently
    /// created by a revoke operation.
    ///
    /// This crate-internal revocation hook remains staged until trusted issuer
    /// composition is wired into the runtime; it must not become public API.
    #[allow(dead_code)]
    pub(crate) fn revoke_consent(
        &self,
        consent_id: &str,
        revoked_at: u64,
    ) -> Result<(), ConsentLedgerError> {
        let revoked_at = i64::try_from(revoked_at).map_err(|_| ConsentLedgerError::Unavailable)?;
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| ConsentLedgerError::Unavailable)?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| ConsentLedgerError::Unavailable)?;
        let exists: bool = transaction
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM provider_consents WHERE consent_id = ?1)",
                [consent_id],
                |row| row.get(0),
            )
            .map_err(|_| ConsentLedgerError::Unavailable)?;
        if !exists {
            return Err(ConsentLedgerError::UnknownConsent);
        }
        transaction
            .execute(
                "INSERT INTO provider_consent_revocations (consent_id, revoked_at)
                 VALUES (?1, ?2)
                 ON CONFLICT(consent_id) DO NOTHING",
                params![consent_id, revoked_at],
            )
            .map_err(|_| ConsentLedgerError::Unavailable)?;
        transaction
            .commit()
            .map_err(|_| ConsentLedgerError::Unavailable)
    }
}

impl ConsentLedger for SqliteConsentLedger {
    fn claim_if_active_once(
        &self,
        consent_id: &str,
        nonce: &str,
        request_id: &str,
        now: u64,
    ) -> Result<(), ConsentLedgerError> {
        if !valid_identifier(consent_id)
            || !valid_identifier(nonce)
            || !valid_identifier(request_id)
        {
            return Err(ConsentLedgerError::Unavailable);
        }
        let now = i64::try_from(now).map_err(|_| ConsentLedgerError::Unavailable)?;
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| ConsentLedgerError::Unavailable)?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| ConsentLedgerError::Unavailable)?;

        let expires_at: Option<i64> = transaction
            .query_row(
                "SELECT expires_at FROM provider_consents WHERE consent_id = ?1",
                [consent_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| ConsentLedgerError::Unavailable)?;
        let expires_at = expires_at.ok_or(ConsentLedgerError::UnknownConsent)?;
        if expires_at <= now {
            return Err(ConsentLedgerError::Expired);
        }

        let revoked: bool = transaction
            .query_row(
                "SELECT EXISTS(
                    SELECT 1 FROM provider_consent_revocations WHERE consent_id = ?1
                 )",
                [consent_id],
                |row| row.get(0),
            )
            .map_err(|_| ConsentLedgerError::Unavailable)?;
        if revoked {
            return Err(ConsentLedgerError::Revoked);
        }

        transaction
            .execute(
                "INSERT INTO provider_consent_claims
                    (consent_id, nonce, request_id, claimed_at)
                 VALUES (?1, ?2, ?3, ?4)",
                params![consent_id, nonce, request_id, now],
            )
            .map_err(map_insert_error)?;
        transaction
            .commit()
            .map_err(|_| ConsentLedgerError::Unavailable)
    }
}

fn valid_identifier(value: &str) -> bool {
    !value.trim().is_empty() && value.len() <= 512 && !value.chars().any(char::is_control)
}

fn map_insert_error(error: rusqlite::Error) -> ConsentLedgerError {
    match error {
        rusqlite::Error::SqliteFailure(ref failure, _)
            if failure.code == ErrorCode::ConstraintViolation =>
        {
            ConsentLedgerError::Replay
        }
        _ => ConsentLedgerError::Unavailable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_FILE: AtomicU64 = AtomicU64::new(1);

    fn temporary_database_path() -> std::path::PathBuf {
        let sequence = NEXT_FILE.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "iroka-consent-ledger-{}-{sequence}.sqlite",
            std::process::id()
        ))
    }

    #[test]
    fn persists_registration_revocation_and_nonce_replay_across_reopen() {
        let path = temporary_database_path();
        {
            let ledger = SqliteConsentLedger::open(&path).unwrap();
            ledger
                .register_issued_consent("consent:durable", 2_000, 1_000)
                .unwrap();
            ledger
                .claim_if_active_once("consent:durable", "nonce:one", "request:one", 1_200)
                .unwrap();
        }
        {
            let ledger = SqliteConsentLedger::open(&path).unwrap();
            assert_eq!(
                ledger.claim_if_active_once("consent:durable", "nonce:one", "request:two", 1_300),
                Err(ConsentLedgerError::Replay)
            );
            ledger.revoke_consent("consent:durable", 1_400).unwrap();
        }
        {
            let ledger = SqliteConsentLedger::open(&path).unwrap();
            assert_eq!(
                ledger.claim_if_active_once("consent:durable", "nonce:two", "request:three", 1_500),
                Err(ConsentLedgerError::Revoked)
            );
        }
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("sqlite-wal"));
        let _ = std::fs::remove_file(path.with_extension("sqlite-shm"));
    }

    #[test]
    fn rejects_unknown_and_expired_consents_and_duplicate_registration() {
        let ledger = SqliteConsentLedger::open_in_memory().unwrap();
        assert_eq!(
            ledger.claim_if_active_once("missing", "nonce", "request", 1),
            Err(ConsentLedgerError::UnknownConsent)
        );
        ledger
            .register_issued_consent("consent:expired", 100, 1)
            .unwrap();
        assert_eq!(
            ledger.register_issued_consent("consent:expired", 200, 2),
            Err(ConsentLedgerError::Replay)
        );
        assert_eq!(
            ledger.claim_if_active_once("consent:expired", "nonce", "request", 100),
            Err(ConsentLedgerError::Expired)
        );
    }

    #[test]
    fn concurrent_connections_allow_only_one_claim_for_a_nonce() {
        use std::sync::{Arc, Barrier};
        use std::thread;

        let path = temporary_database_path();
        let first = Arc::new(SqliteConsentLedger::open(&path).unwrap());
        first
            .register_issued_consent("consent:race", 2_000, 1_000)
            .unwrap();
        let second = Arc::new(SqliteConsentLedger::open(&path).unwrap());
        let barrier = Arc::new(Barrier::new(2));

        let left = {
            let ledger = Arc::clone(&first);
            let barrier = Arc::clone(&barrier);
            thread::spawn(move || {
                barrier.wait();
                ledger.claim_if_active_once("consent:race", "nonce:race", "request:left", 1_200)
            })
        };
        let right = {
            let ledger = Arc::clone(&second);
            let barrier = Arc::clone(&barrier);
            thread::spawn(move || {
                barrier.wait();
                ledger.claim_if_active_once("consent:race", "nonce:race", "request:right", 1_200)
            })
        };

        let results = [left.join().unwrap(), right.join().unwrap()];
        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        assert_eq!(
            results
                .iter()
                .filter(|result| **result == Err(ConsentLedgerError::Replay))
                .count(),
            1
        );

        drop(second);
        drop(first);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("sqlite-wal"));
        let _ = std::fs::remove_file(path.with_extension("sqlite-shm"));
    }

    #[test]
    fn revocation_of_unknown_consent_fails_closed() {
        let ledger = SqliteConsentLedger::open_in_memory().unwrap();
        assert_eq!(
            ledger.revoke_consent("missing", 100),
            Err(ConsentLedgerError::UnknownConsent)
        );
    }
}
