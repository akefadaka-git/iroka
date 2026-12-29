//! G05-governed durable runtime memory lifecycle.
//!
//! This store is deliberately separate from the provider-consent ledger:
//! provider consent authorizes a provider dispatch, while G05 consent governs
//! memory purpose, scope, retention, access and deletion. Callers MUST derive
//! MemoryScope from an authenticated principal and trusted tenant/application
//! context; never accept it as an untrusted HTTP field.
//!
//! All memory and local derivative mutations are transactional. External
//! derivative systems are represented by a durable deletion outbox; their
//! workers must delete idempotently and acknowledge only after confirmed
//! deletion. No vector retrieval or ranking is implemented here.

use std::sync::Mutex;

use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};
use sha2::{Digest, Sha256};

const MAX_ID_BYTES: usize = 512;
const MAX_CONTENT_BYTES: usize = 256 * 1024;
const MAX_PROVENANCE_BYTES: usize = 8 * 1024;
const MAX_PURPOSE_BYTES: usize = 512;
const MAX_DERIVATIVE_REF_BYTES: usize = 2048;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryScope {
    pub subject: String,
    pub tenant_id: String,
    pub application_id: String,
    pub purpose: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryClassification {
    Public,
    Internal,
    Confidential,
    Restricted,
}

impl MemoryClassification {
    fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Internal => "internal",
            Self::Confidential => "confidential",
            Self::Restricted => "restricted",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryEntry {
    pub memory_id: String,
    pub scope: MemoryScope,
    pub content: String,
    pub provenance: String,
    pub classification: MemoryClassification,
    pub created_at: u64,
    pub updated_at: u64,
    pub retention_until: u64,
    pub version: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DerivedDeletion {
    pub deletion_id: i64,
    pub memory_id: String,
    pub target: String,
    pub artifact_ref: String,
    pub created_at: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryError {
    InvalidInput,
    NoActiveConsent,
    ConsentRevoked,
    ConsentExpired,
    NotFound,
    Conflict,
    Unavailable,
}

pub struct SqliteG05MemoryService {
    connection: Mutex<Connection>,
}

impl SqliteG05MemoryService {
    pub fn open(path: impl AsRef<std::path::Path>) -> Result<Self, MemoryError> {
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
                        return Err(MemoryError::Unavailable);
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .mode(0o600)
                        .open(path)
                        .map_err(|_| MemoryError::Unavailable)?;
                }
                Err(_) => return Err(MemoryError::Unavailable),
            }
        }
        let connection = Connection::open(path).map_err(|_| MemoryError::Unavailable)?;
        Self::initialize(connection)
    }

    pub fn open_in_memory() -> Result<Self, MemoryError> {
        let connection = Connection::open_in_memory().map_err(|_| MemoryError::Unavailable)?;
        Self::initialize(connection)
    }

    fn initialize(connection: Connection) -> Result<Self, MemoryError> {
        connection
            .busy_timeout(std::time::Duration::from_secs(5))
            .map_err(|_| MemoryError::Unavailable)?;
        connection
            .execute_batch(
                "PRAGMA foreign_keys = ON;
                 PRAGMA journal_mode = WAL;
                 PRAGMA synchronous = FULL;
                 CREATE TABLE IF NOT EXISTS g05_memory_consents (
                     consent_id TEXT PRIMARY KEY NOT NULL,
                     subject TEXT NOT NULL,
                     tenant_id TEXT NOT NULL,
                     application_id TEXT NOT NULL,
                     purpose TEXT NOT NULL,
                     granted_at INTEGER NOT NULL CHECK (granted_at >= 0),
                     expires_at INTEGER NOT NULL CHECK (expires_at > granted_at),
                     retention_until INTEGER NOT NULL CHECK (retention_until >= expires_at),
                     revoked_at INTEGER
                 );
                 CREATE INDEX IF NOT EXISTS g05_memory_consent_scope
                   ON g05_memory_consents(subject, tenant_id, application_id, purpose);
                 CREATE TABLE IF NOT EXISTS g05_memories (
                     memory_id TEXT PRIMARY KEY NOT NULL,
                     consent_id TEXT NOT NULL REFERENCES g05_memory_consents(consent_id),
                     subject TEXT NOT NULL,
                     tenant_id TEXT NOT NULL,
                     application_id TEXT NOT NULL,
                     purpose TEXT NOT NULL,
                     content TEXT NOT NULL,
                     content_sha256 TEXT NOT NULL,
                     provenance TEXT NOT NULL,
                     provenance_sha256 TEXT NOT NULL,
                     classification TEXT NOT NULL CHECK (
                       classification IN ('public','internal','confidential','restricted')
                     ),
                     created_at INTEGER NOT NULL,
                     updated_at INTEGER NOT NULL,
                     retention_until INTEGER NOT NULL,
                     version INTEGER NOT NULL CHECK (version > 0)
                 );
                 CREATE INDEX IF NOT EXISTS g05_memory_scope
                   ON g05_memories(subject, tenant_id, application_id, purpose);
                 CREATE TABLE IF NOT EXISTS g05_memory_derivatives (
                     derivative_id TEXT PRIMARY KEY NOT NULL,
                     memory_id TEXT NOT NULL REFERENCES g05_memories(memory_id) ON DELETE CASCADE,
                     target TEXT NOT NULL,
                     artifact_ref TEXT NOT NULL,
                     artifact_sha256 TEXT NOT NULL,
                     created_at INTEGER NOT NULL,
                     UNIQUE(target, artifact_ref)
                 );
                 CREATE TABLE IF NOT EXISTS g05_memory_deletion_outbox (
                     deletion_id INTEGER PRIMARY KEY AUTOINCREMENT,
                     memory_id TEXT NOT NULL,
                     target TEXT NOT NULL,
                     artifact_ref TEXT NOT NULL,
                     created_at INTEGER NOT NULL,
                     acknowledged_at INTEGER,
                     UNIQUE(target, artifact_ref)
                 );
                 CREATE TABLE IF NOT EXISTS g05_memory_audit (
                     event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                     action TEXT NOT NULL,
                     consent_id TEXT,
                     memory_id_sha256 TEXT,
                     content_sha256 TEXT,
                     provenance_sha256 TEXT,
                     occurred_at INTEGER NOT NULL
                 );",
            )
            .map_err(|_| MemoryError::Unavailable)?;
        Ok(Self {
            connection: Mutex::new(connection),
        })
    }

    /// Trusted consent-issuance hook. It is crate-private by design: callers
    /// must first complete the G05 consent-issuance workflow and any required
    /// G02 authorization. A provider-consent record is not accepted here.
    #[allow(dead_code)]
    pub(crate) fn grant_consent(
        &self,
        consent_id: &str,
        scope: &MemoryScope,
        granted_at: u64,
        expires_at: u64,
        retention_until: u64,
    ) -> Result<(), MemoryError> {
        validate_scope(scope)?;
        if !valid_id(consent_id) || expires_at <= granted_at || retention_until < expires_at {
            return Err(MemoryError::InvalidInput);
        }
        let granted_at = to_i64(granted_at)?;
        let expires_at = to_i64(expires_at)?;
        let retention_until = to_i64(retention_until)?;
        let connection = self
            .connection
            .lock()
            .map_err(|_| MemoryError::Unavailable)?;
        connection.execute(
            "INSERT INTO g05_memory_consents
             (consent_id,subject,tenant_id,application_id,purpose,granted_at,expires_at,retention_until)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
            params![consent_id, scope.subject, scope.tenant_id, scope.application_id,
                scope.purpose, granted_at, expires_at, retention_until],
        ).map_err(map_write_error)?;
        Ok(())
    }

    pub fn write(
        &self,
        scope: &MemoryScope,
        memory_id: &str,
        content: &str,
        provenance: &str,
        classification: MemoryClassification,
        now: u64,
    ) -> Result<(), MemoryError> {
        validate_scope(scope)?;
        if !valid_id(memory_id)
            || content.is_empty()
            || content.len() > MAX_CONTENT_BYTES
            || provenance.trim().is_empty()
            || provenance.len() > MAX_PROVENANCE_BYTES
            || content.chars().any(char::is_control)
        {
            return Err(MemoryError::InvalidInput);
        }
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| MemoryError::Unavailable)?;
        let tx = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| MemoryError::Unavailable)?;
        let (consent_id, retention_until) = active_consent(&tx, scope, now)?;
        let content_hash = sha256(content.as_bytes());
        let provenance_hash = sha256(provenance.as_bytes());
        tx.execute(
            "INSERT INTO g05_memories
             (memory_id,consent_id,subject,tenant_id,application_id,purpose,content,content_sha256,
              provenance,provenance_sha256,classification,created_at,updated_at,retention_until,version)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?12,?13,1)",
            params![memory_id, consent_id, scope.subject, scope.tenant_id, scope.application_id,
                scope.purpose, content, content_hash, provenance, provenance_hash,
                classification.as_str(), to_i64(now)?, to_i64(retention_until)?],
        ).map_err(map_write_error)?;
        append_audit(
            &tx,
            "memory.write",
            Some(&consent_id),
            memory_id,
            Some(&content_hash),
            Some(&provenance_hash),
            now,
        )?;
        tx.commit().map_err(|_| MemoryError::Unavailable)
    }

    pub fn read(
        &self,
        scope: &MemoryScope,
        memory_id: &str,
        now: u64,
    ) -> Result<MemoryEntry, MemoryError> {
        validate_scope(scope)?;
        if !valid_id(memory_id) {
            return Err(MemoryError::InvalidInput);
        }
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| MemoryError::Unavailable)?;
        let tx = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| MemoryError::Unavailable)?;
        let (consent_id, _) = active_consent(&tx, scope, now)?;
        let entry = load_entry(&tx, scope, memory_id)?;
        append_audit(
            &tx,
            "memory.read",
            Some(&consent_id),
            memory_id,
            None,
            None,
            now,
        )?;
        tx.commit().map_err(|_| MemoryError::Unavailable)?;
        Ok(entry)
    }

    pub fn correct(
        &self,
        scope: &MemoryScope,
        memory_id: &str,
        replacement: &str,
        provenance: &str,
        now: u64,
    ) -> Result<(), MemoryError> {
        validate_scope(scope)?;
        if !valid_id(memory_id)
            || replacement.is_empty()
            || replacement.len() > MAX_CONTENT_BYTES
            || replacement.chars().any(char::is_control)
            || provenance.trim().is_empty()
            || provenance.len() > MAX_PROVENANCE_BYTES
        {
            return Err(MemoryError::InvalidInput);
        }
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| MemoryError::Unavailable)?;
        let tx = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| MemoryError::Unavailable)?;
        let (consent_id, _) = active_consent(&tx, scope, now)?;
        let content_hash = sha256(replacement.as_bytes());
        let provenance_hash = sha256(provenance.as_bytes());
        let changed = tx
            .execute(
                "UPDATE g05_memories SET content=?1,content_sha256=?2,provenance=?3,
             provenance_sha256=?4,updated_at=?5,version=version+1
             WHERE memory_id=?6 AND consent_id=?7 AND subject=?8 AND tenant_id=?9
             AND application_id=?10 AND purpose=?11 AND retention_until>?5",
                params![
                    replacement,
                    content_hash,
                    provenance,
                    provenance_hash,
                    to_i64(now)?,
                    memory_id,
                    consent_id,
                    scope.subject,
                    scope.tenant_id,
                    scope.application_id,
                    scope.purpose
                ],
            )
            .map_err(|_| MemoryError::Unavailable)?;
        if changed != 1 {
            return Err(MemoryError::NotFound);
        }
        append_audit(
            &tx,
            "memory.correct",
            Some(&consent_id),
            memory_id,
            Some(&content_hash),
            Some(&provenance_hash),
            now,
        )?;
        tx.commit().map_err(|_| MemoryError::Unavailable)
    }

    pub fn export(&self, scope: &MemoryScope, now: u64) -> Result<Vec<MemoryEntry>, MemoryError> {
        validate_scope(scope)?;
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| MemoryError::Unavailable)?;
        let tx = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| MemoryError::Unavailable)?;
        let (consent_id, _) = active_consent(&tx, scope, now)?;
        let mut statement = tx.prepare(
            "SELECT memory_id,content,provenance,classification,created_at,updated_at,retention_until,version
             FROM g05_memories WHERE consent_id=?1 AND subject=?2 AND tenant_id=?3
             AND application_id=?4 AND purpose=?5 AND retention_until>?6 ORDER BY created_at,memory_id"
        ).map_err(|_| MemoryError::Unavailable)?;
        let rows = statement
            .query_map(
                params![
                    consent_id,
                    scope.subject,
                    scope.tenant_id,
                    scope.application_id,
                    scope.purpose,
                    to_i64(now)?
                ],
                |row| {
                    let class: String = row.get(3)?;
                    Ok(MemoryEntry {
                        memory_id: row.get(0)?,
                        scope: scope.clone(),
                        content: row.get(1)?,
                        provenance: row.get(2)?,
                        classification: parse_classification(&class)
                            .ok_or(rusqlite::Error::InvalidQuery)?,
                        created_at: row.get::<_, i64>(4)? as u64,
                        updated_at: row.get::<_, i64>(5)? as u64,
                        retention_until: row.get::<_, i64>(6)? as u64,
                        version: row.get::<_, i64>(7)? as u64,
                    })
                },
            )
            .map_err(|_| MemoryError::Unavailable)?;
        let entries = rows
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| MemoryError::Unavailable)?;
        drop(statement);
        append_audit(
            &tx,
            "memory.export",
            Some(&consent_id),
            "export",
            None,
            None,
            now,
        )?;
        tx.commit().map_err(|_| MemoryError::Unavailable)?;
        Ok(entries)
    }

    /// Register a derivative (cache, summary, local index document, or external
    /// artifact reference). It is always subordinate to one source memory.
    // This is a security-boundary API: each positional value is a distinct
    // scope, target, artifact, digest, or time binding and is validated below.
    #[allow(clippy::too_many_arguments)]
    pub fn register_derivative(
        &self,
        scope: &MemoryScope,
        memory_id: &str,
        derivative_id: &str,
        target: &str,
        artifact_ref: &str,
        artifact_hash: &str,
        now: u64,
    ) -> Result<(), MemoryError> {
        validate_scope(scope)?;
        if !valid_id(memory_id)
            || !valid_id(derivative_id)
            || !valid_id(target)
            || artifact_ref.trim().is_empty()
            || artifact_ref.len() > MAX_DERIVATIVE_REF_BYTES
            || !valid_id(artifact_hash)
        {
            return Err(MemoryError::InvalidInput);
        }
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| MemoryError::Unavailable)?;
        let tx = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| MemoryError::Unavailable)?;
        let (consent_id, _) = active_consent(&tx, scope, now)?;
        let owned: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM g05_memories WHERE memory_id=?1 AND consent_id=?2
             AND subject=?3 AND tenant_id=?4 AND application_id=?5 AND purpose=?6 AND retention_until>?7)",
            params![memory_id, consent_id, scope.subject, scope.tenant_id, scope.application_id,
                scope.purpose, to_i64(now)?], |row| row.get(0)
        ).map_err(|_| MemoryError::Unavailable)?;
        if !owned {
            return Err(MemoryError::NotFound);
        }
        tx.execute(
            "INSERT INTO g05_memory_derivatives
             (derivative_id,memory_id,target,artifact_ref,artifact_sha256,created_at)
             VALUES (?1,?2,?3,?4,?5,?6)",
            params![
                derivative_id,
                memory_id,
                target,
                artifact_ref,
                artifact_hash,
                to_i64(now)?
            ],
        )
        .map_err(map_write_error)?;
        append_audit(
            &tx,
            "memory.derivative.register",
            Some(&consent_id),
            memory_id,
            Some(artifact_hash),
            None,
            now,
        )?;
        tx.commit().map_err(|_| MemoryError::Unavailable)
    }

    /// User-directed deletion remains available even after consent expiry.
    /// Scope ownership is still checked, and all derivatives are queued before
    /// the source row is removed.
    pub fn delete_memory(
        &self,
        scope: &MemoryScope,
        memory_id: &str,
        now: u64,
    ) -> Result<(), MemoryError> {
        validate_scope(scope)?;
        if !valid_id(memory_id) {
            return Err(MemoryError::InvalidInput);
        }
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| MemoryError::Unavailable)?;
        let tx = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| MemoryError::Unavailable)?;
        let consent_id: String = tx
            .query_row(
                "SELECT consent_id FROM g05_memories WHERE memory_id=?1 AND subject=?2
             AND tenant_id=?3 AND application_id=?4 AND purpose=?5",
                params![
                    memory_id,
                    scope.subject,
                    scope.tenant_id,
                    scope.application_id,
                    scope.purpose
                ],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| MemoryError::Unavailable)?
            .ok_or(MemoryError::NotFound)?;
        queue_derivative_deletions(&tx, memory_id, now)?;
        tx.execute("DELETE FROM g05_memories WHERE memory_id=?1", [memory_id])
            .map_err(|_| MemoryError::Unavailable)?;
        append_audit(
            &tx,
            "memory.delete",
            Some(&consent_id),
            memory_id,
            None,
            None,
            now,
        )?;
        tx.commit().map_err(|_| MemoryError::Unavailable)
    }

    /// Revoke is crate-private: only the trusted G05 consent workflow may call
    /// it. Revocation and local erasure commit atomically; external derivative
    /// cleanup remains durably queued and is retried idempotently.
    pub(crate) fn revoke_consent(&self, consent_id: &str, now: u64) -> Result<(), MemoryError> {
        if !valid_id(consent_id) {
            return Err(MemoryError::InvalidInput);
        }
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| MemoryError::Unavailable)?;
        let tx = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| MemoryError::Unavailable)?;
        let exists: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM g05_memory_consents WHERE consent_id=?1)",
                [consent_id],
                |row| row.get(0),
            )
            .map_err(|_| MemoryError::Unavailable)?;
        if !exists {
            return Err(MemoryError::NoActiveConsent);
        }
        tx.execute(
            "UPDATE g05_memory_consents SET revoked_at=COALESCE(revoked_at,?1) WHERE consent_id=?2",
            params![to_i64(now)?, consent_id],
        )
        .map_err(|_| MemoryError::Unavailable)?;
        let mut stmt = tx
            .prepare("SELECT memory_id FROM g05_memories WHERE consent_id=?1")
            .map_err(|_| MemoryError::Unavailable)?;
        let ids = stmt
            .query_map([consent_id], |row| row.get::<_, String>(0))
            .map_err(|_| MemoryError::Unavailable)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| MemoryError::Unavailable)?;
        drop(stmt);
        for memory_id in &ids {
            queue_derivative_deletions(&tx, memory_id, now)?;
        }
        tx.execute("DELETE FROM g05_memories WHERE consent_id=?1", [consent_id])
            .map_err(|_| MemoryError::Unavailable)?;
        append_audit(
            &tx,
            "memory.consent.revoke",
            Some(consent_id),
            "consent",
            None,
            None,
            now,
        )?;
        tx.commit().map_err(|_| MemoryError::Unavailable)
    }

    /// Expiry/retention sweeper. Expired consent is not silently renewed.
    pub fn expire_retained(&self, now: u64) -> Result<usize, MemoryError> {
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| MemoryError::Unavailable)?;
        let tx = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| MemoryError::Unavailable)?;
        let mut stmt = tx
            .prepare("SELECT memory_id,consent_id FROM g05_memories WHERE retention_until<=?1")
            .map_err(|_| MemoryError::Unavailable)?;
        let rows = stmt
            .query_map([to_i64(now)?], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(|_| MemoryError::Unavailable)?;
        let expired = rows
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| MemoryError::Unavailable)?;
        drop(stmt);
        for (memory_id, consent_id) in &expired {
            queue_derivative_deletions(&tx, memory_id, now)?;
            append_audit(
                &tx,
                "memory.retention.expire",
                Some(consent_id),
                memory_id,
                None,
                None,
                now,
            )?;
            tx.execute("DELETE FROM g05_memories WHERE memory_id=?1", [memory_id])
                .map_err(|_| MemoryError::Unavailable)?;
        }
        tx.commit().map_err(|_| MemoryError::Unavailable)?;
        Ok(expired.len())
    }

    pub fn pending_derivative_deletions(
        &self,
        limit: usize,
    ) -> Result<Vec<DerivedDeletion>, MemoryError> {
        if limit == 0 || limit > 1000 {
            return Err(MemoryError::InvalidInput);
        }
        let connection = self
            .connection
            .lock()
            .map_err(|_| MemoryError::Unavailable)?;
        let mut stmt = connection
            .prepare(
                "SELECT deletion_id,memory_id,target,artifact_ref,created_at
             FROM g05_memory_deletion_outbox WHERE acknowledged_at IS NULL
             ORDER BY deletion_id LIMIT ?1",
            )
            .map_err(|_| MemoryError::Unavailable)?;
        let rows = stmt
            .query_map(
                [i64::try_from(limit).map_err(|_| MemoryError::InvalidInput)?],
                |row| {
                    Ok(DerivedDeletion {
                        deletion_id: row.get(0)?,
                        memory_id: row.get(1)?,
                        target: row.get(2)?,
                        artifact_ref: row.get(3)?,
                        created_at: row.get::<_, i64>(4)? as u64,
                    })
                },
            )
            .map_err(|_| MemoryError::Unavailable)?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|_| MemoryError::Unavailable)
    }

    /// Acknowledge only after the downstream derivative store confirms deletion.
    pub fn acknowledge_derivative_deletion(
        &self,
        deletion_id: i64,
        now: u64,
    ) -> Result<(), MemoryError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| MemoryError::Unavailable)?;
        let changed = connection
            .execute(
                "UPDATE g05_memory_deletion_outbox SET acknowledged_at=?1
             WHERE deletion_id=?2 AND acknowledged_at IS NULL",
                params![to_i64(now)?, deletion_id],
            )
            .map_err(|_| MemoryError::Unavailable)?;
        if changed == 1 {
            Ok(())
        } else {
            Err(MemoryError::NotFound)
        }
    }
}

fn active_consent(
    tx: &Transaction<'_>,
    scope: &MemoryScope,
    now: u64,
) -> Result<(String, u64), MemoryError> {
    let row: Option<(String, i64, i64, Option<i64>)> = tx
        .query_row(
            "SELECT consent_id,expires_at,retention_until,revoked_at FROM g05_memory_consents
         WHERE subject=?1 AND tenant_id=?2 AND application_id=?3 AND purpose=?4
         ORDER BY granted_at DESC LIMIT 1",
            params![
                scope.subject,
                scope.tenant_id,
                scope.application_id,
                scope.purpose
            ],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .optional()
        .map_err(|_| MemoryError::Unavailable)?;
    let (id, expires, retention, revoked) = row.ok_or(MemoryError::NoActiveConsent)?;
    if revoked.is_some() {
        return Err(MemoryError::ConsentRevoked);
    }
    if expires <= to_i64(now)? {
        return Err(MemoryError::ConsentExpired);
    }
    if retention <= to_i64(now)? {
        return Err(MemoryError::ConsentExpired);
    }
    Ok((id, retention as u64))
}

fn load_entry(
    tx: &Transaction<'_>,
    scope: &MemoryScope,
    memory_id: &str,
) -> Result<MemoryEntry, MemoryError> {
    tx.query_row(
        "SELECT content,provenance,classification,created_at,updated_at,retention_until,version
         FROM g05_memories WHERE memory_id=?1 AND subject=?2 AND tenant_id=?3
         AND application_id=?4 AND purpose=?5",
        params![
            memory_id,
            scope.subject,
            scope.tenant_id,
            scope.application_id,
            scope.purpose
        ],
        |row| {
            let class: String = row.get(2)?;
            Ok(MemoryEntry {
                memory_id: memory_id.to_owned(),
                scope: scope.clone(),
                content: row.get(0)?,
                provenance: row.get(1)?,
                classification: parse_classification(&class)
                    .ok_or(rusqlite::Error::InvalidQuery)?,
                created_at: row.get::<_, i64>(3)? as u64,
                updated_at: row.get::<_, i64>(4)? as u64,
                retention_until: row.get::<_, i64>(5)? as u64,
                version: row.get::<_, i64>(6)? as u64,
            })
        },
    )
    .optional()
    .map_err(|_| MemoryError::Unavailable)?
    .ok_or(MemoryError::NotFound)
}

fn queue_derivative_deletions(
    tx: &Transaction<'_>,
    memory_id: &str,
    now: u64,
) -> Result<(), MemoryError> {
    tx.execute(
        "INSERT OR IGNORE INTO g05_memory_deletion_outbox(memory_id,target,artifact_ref,created_at)
         SELECT memory_id,target,artifact_ref,?1 FROM g05_memory_derivatives WHERE memory_id=?2",
        params![to_i64(now)?, memory_id],
    )
    .map_err(|_| MemoryError::Unavailable)?;
    Ok(())
}

fn append_audit(
    tx: &Transaction<'_>,
    action: &str,
    consent_id: Option<&str>,
    memory_id: &str,
    content_hash: Option<&str>,
    provenance_hash: Option<&str>,
    now: u64,
) -> Result<(), MemoryError> {
    let id_hash = sha256(memory_id.as_bytes());
    tx.execute(
        "INSERT INTO g05_memory_audit(action,consent_id,memory_id_sha256,content_sha256,provenance_sha256,occurred_at)
         VALUES (?1,?2,?3,?4,?5,?6)",
        params![action,consent_id,id_hash,content_hash,provenance_hash,to_i64(now)?]
    ).map_err(|_| MemoryError::Unavailable)?;
    Ok(())
}

fn validate_scope(scope: &MemoryScope) -> Result<(), MemoryError> {
    if !valid_id(&scope.subject)
        || !valid_id(&scope.tenant_id)
        || !valid_id(&scope.application_id)
        || scope.purpose.trim().is_empty()
        || scope.purpose.len() > MAX_PURPOSE_BYTES
        || scope.purpose.chars().any(char::is_control)
    {
        Err(MemoryError::InvalidInput)
    } else {
        Ok(())
    }
}

fn valid_id(value: &str) -> bool {
    !value.trim().is_empty() && value.len() <= MAX_ID_BYTES && !value.chars().any(char::is_control)
}

fn to_i64(value: u64) -> Result<i64, MemoryError> {
    i64::try_from(value).map_err(|_| MemoryError::InvalidInput)
}

fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn parse_classification(value: &str) -> Option<MemoryClassification> {
    match value {
        "public" => Some(MemoryClassification::Public),
        "internal" => Some(MemoryClassification::Internal),
        "confidential" => Some(MemoryClassification::Confidential),
        "restricted" => Some(MemoryClassification::Restricted),
        _ => None,
    }
}

fn map_write_error(error: rusqlite::Error) -> MemoryError {
    match error {
        rusqlite::Error::SqliteFailure(ref failure, _)
            if failure.code == rusqlite::ErrorCode::ConstraintViolation =>
        {
            MemoryError::Conflict
        }
        _ => MemoryError::Unavailable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_FILE: AtomicU64 = AtomicU64::new(1);

    fn scope() -> MemoryScope {
        MemoryScope {
            subject: "subject:alice".into(),
            tenant_id: "tenant:a".into(),
            application_id: "app:iroka".into(),
            purpose: "personal-assistance".into(),
        }
    }

    fn grant(service: &SqliteG05MemoryService) {
        service
            .grant_consent("g05:consent:1", &scope(), 100, 10_000, 20_000)
            .unwrap();
    }

    fn service_path() -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "iroka-g05-memory-{}-{}.sqlite",
            std::process::id(),
            NEXT_FILE.fetch_add(1, Ordering::Relaxed)
        ))
    }

    #[test]
    fn full_lifecycle_write_read_correct_export_revoke_and_derived_deletion() {
        let service = SqliteG05MemoryService::open_in_memory().unwrap();
        grant(&service);
        service
            .write(
                &scope(),
                "memory:1",
                "first fact",
                "user supplied at 120",
                MemoryClassification::Internal,
                120,
            )
            .unwrap();
        assert_eq!(
            service.read(&scope(), "memory:1", 130).unwrap().content,
            "first fact"
        );
        service
            .correct(
                &scope(),
                "memory:1",
                "corrected fact",
                "user correction at 140",
                140,
            )
            .unwrap();
        let exported = service.export(&scope(), 150).unwrap();
        assert_eq!(exported.len(), 1);
        assert_eq!(exported[0].content, "corrected fact");
        assert_eq!(exported[0].version, 2);

        service
            .register_derivative(
                &scope(),
                "memory:1",
                "derivative:cache",
                "cache",
                "cache://memory/1",
                &sha256(b"cache payload"),
                160,
            )
            .unwrap();
        service
            .register_derivative(
                &scope(),
                "memory:1",
                "derivative:index",
                "local-index",
                "index://memory/1",
                &sha256(b"index payload"),
                161,
            )
            .unwrap();

        service.revoke_consent("g05:consent:1", 170).unwrap();
        assert_eq!(
            service.read(&scope(), "memory:1", 180),
            Err(MemoryError::ConsentRevoked)
        );
        let connection = service.connection.lock().unwrap();
        let memories: i64 = connection
            .query_row("SELECT COUNT(*) FROM g05_memories", [], |r| r.get(0))
            .unwrap();
        let derivatives: i64 = connection
            .query_row("SELECT COUNT(*) FROM g05_memory_derivatives", [], |r| {
                r.get(0)
            })
            .unwrap();
        let audit_has_content: bool = connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM g05_memory_audit WHERE content_sha256 IS NOT NULL AND action='memory.write')",
            [], |r| r.get(0)).unwrap();
        assert_eq!(memories, 0);
        assert_eq!(derivatives, 0);
        assert!(audit_has_content);
        drop(connection);
        let pending = service.pending_derivative_deletions(10).unwrap();
        assert_eq!(pending.len(), 2);
        assert_eq!(pending[0].target, "cache");
        service
            .acknowledge_derivative_deletion(pending[0].deletion_id, 190)
            .unwrap();
        assert_eq!(service.pending_derivative_deletions(10).unwrap().len(), 1);
    }

    #[test]
    fn denies_missing_consent_wrong_tenant_and_wrong_purpose() {
        let service = SqliteG05MemoryService::open_in_memory().unwrap();
        assert_eq!(
            service.write(
                &scope(),
                "memory:1",
                "x",
                "source",
                MemoryClassification::Public,
                120
            ),
            Err(MemoryError::NoActiveConsent)
        );
        grant(&service);
        let mut other = scope();
        other.tenant_id = "tenant:b".into();
        assert_eq!(
            service.read(&other, "memory:1", 120),
            Err(MemoryError::NoActiveConsent)
        );
        let mut other_purpose = scope();
        other_purpose.purpose = "training".into();
        assert_eq!(
            service.export(&other_purpose, 120),
            Err(MemoryError::NoActiveConsent)
        );
    }

    #[test]
    fn retention_expiry_erases_primary_and_queues_derivatives() {
        let service = SqliteG05MemoryService::open_in_memory().unwrap();
        service
            .grant_consent("g05:consent:retention", &scope(), 100, 500, 600)
            .unwrap();
        service
            .write(
                &scope(),
                "memory:retained",
                "short-lived",
                "source",
                MemoryClassification::Internal,
                120,
            )
            .unwrap();
        service
            .register_derivative(
                &scope(),
                "memory:retained",
                "derivative:retained",
                "cache",
                "cache://retained",
                &sha256(b"derived"),
                130,
            )
            .unwrap();
        assert_eq!(service.expire_retained(600).unwrap(), 1);
        assert_eq!(service.pending_derivative_deletions(10).unwrap().len(), 1);
        assert_eq!(
            service.read(&scope(), "memory:retained", 601),
            Err(MemoryError::ConsentExpired)
        );
    }

    #[test]
    fn user_deletion_is_available_after_consent_expiry_and_is_scope_bound() {
        let service = SqliteG05MemoryService::open_in_memory().unwrap();
        service
            .grant_consent("g05:consent:delete", &scope(), 100, 200, 500)
            .unwrap();
        service
            .write(
                &scope(),
                "memory:delete",
                "erase me",
                "source",
                MemoryClassification::Internal,
                120,
            )
            .unwrap();
        service
            .delete_memory(&scope(), "memory:delete", 300)
            .unwrap();
        assert_eq!(service.pending_derivative_deletions(10).unwrap().len(), 0);
        assert_eq!(
            service.read(&scope(), "memory:delete", 301),
            Err(MemoryError::ConsentExpired)
        );
    }

    #[test]
    fn durable_reopen_preserves_memory_and_deletion_outbox() {
        let path = service_path();
        {
            let service = SqliteG05MemoryService::open(&path).unwrap();
            grant(&service);
            service
                .write(
                    &scope(),
                    "memory:durable",
                    "persisted",
                    "source",
                    MemoryClassification::Internal,
                    120,
                )
                .unwrap();
            service
                .register_derivative(
                    &scope(),
                    "memory:durable",
                    "derivative:durable",
                    "external-cache",
                    "cache://durable",
                    &sha256(b"payload"),
                    130,
                )
                .unwrap();
            service.revoke_consent("g05:consent:1", 140).unwrap();
        }
        {
            let service = SqliteG05MemoryService::open(&path).unwrap();
            assert_eq!(service.pending_derivative_deletions(10).unwrap().len(), 1);
        }
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("sqlite-wal"));
        let _ = std::fs::remove_file(path.with_extension("sqlite-shm"));
    }

    #[test]
    fn audit_failure_rolls_back_memory_write() {
        let service = SqliteG05MemoryService::open_in_memory().unwrap();
        grant(&service);
        {
            let connection = service.connection.lock().unwrap();
            connection
                .execute_batch(
                    "CREATE TRIGGER reject_memory_audit BEFORE INSERT ON g05_memory_audit
                 BEGIN SELECT RAISE(ABORT,'injected audit outage'); END;",
                )
                .unwrap();
        }
        assert_eq!(
            service.write(
                &scope(),
                "memory:audit-fail",
                "secret",
                "source",
                MemoryClassification::Internal,
                120
            ),
            Err(MemoryError::Unavailable)
        );
        let connection = service.connection.lock().unwrap();
        let count: i64 = connection
            .query_row("SELECT COUNT(*) FROM g05_memories", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 0);
    }
}
