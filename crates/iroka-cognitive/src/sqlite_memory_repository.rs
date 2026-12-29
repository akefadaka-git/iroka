//! SQLite ciphertext repository with a separately attached tombstone ledger.
//!
//! The main database stores metadata, ciphertext and the G11 audit outbox.
//! The attached tombstone database is a separate file and must be excluded from
//! ordinary content backups. SQLite rollback-journal mode is required so the
//! two-file mutation commits atomically.

use crate::memory_boundary::{
    BoundaryError, DeletionWorkKind, EncryptedMemoryRepository, EncryptedPayload,
    MemoryLifecycleState, MemoryRecordMetadata, PendingDerivativeDeletion,
};
use iroka_kernel::MemoryLifecycleEvent;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::sync::Mutex;

pub(crate) struct SqliteEncryptedMemoryRepository {
    connection: Mutex<Connection>,
}

type DurableActivationJournalRow = (
    String,
    String,
    String,
    String,
    i64,
    String,
    String,
    String,
    Option<i64>,
);

impl SqliteEncryptedMemoryRepository {
    /// Open a disk-backed ciphertext database and an independently backed-up tombstone ledger.
    pub(crate) fn open(
        content_db_path: impl AsRef<Path>,
        tombstone_db_path: impl AsRef<Path>,
    ) -> Result<Self, BoundaryError> {
        secure_database_file(content_db_path.as_ref())?;
        secure_database_file(tombstone_db_path.as_ref())?;
        if content_db_path.as_ref() == tombstone_db_path.as_ref() {
            return Err(BoundaryError::InvalidRequest);
        }
        let connection =
            Connection::open(content_db_path).map_err(|_| BoundaryError::RepositoryUnavailable)?;
        Self::initialize(connection, tombstone_db_path.as_ref())
    }

    #[cfg(test)]
    pub(crate) fn open_in_memory() -> Result<Self, BoundaryError> {
        let connection =
            Connection::open_in_memory().map_err(|_| BoundaryError::RepositoryUnavailable)?;
        Self::initialize(connection, Path::new(":memory:"))
    }

    fn initialize(connection: Connection, tombstone_path: &Path) -> Result<Self, BoundaryError> {
        connection
            .pragma_update(None, "journal_mode", "DELETE")
            .map_err(|_| BoundaryError::RepositoryUnavailable)?;
        connection
            .pragma_update(None, "synchronous", "FULL")
            .map_err(|_| BoundaryError::RepositoryUnavailable)?;
        connection
            .execute(
                "ATTACH DATABASE ?1 AS tombstone",
                [tombstone_path.to_string_lossy().as_ref()],
            )
            .map_err(|_| BoundaryError::RepositoryUnavailable)?;
        connection
            .pragma_update(
                Some(rusqlite::DatabaseName::Attached("tombstone")),
                "journal_mode",
                "DELETE",
            )
            .map_err(|_| BoundaryError::RepositoryUnavailable)?;
        connection
            .pragma_update(
                Some(rusqlite::DatabaseName::Attached("tombstone")),
                "synchronous",
                "FULL",
            )
            .map_err(|_| BoundaryError::RepositoryUnavailable)?;
        connection
            .execute_batch(
                "CREATE TABLE IF NOT EXISTS main.g05_encrypted_memory_records (
                tenant_ref TEXT NOT NULL,
                subject_ref TEXT NOT NULL,
                memory_id TEXT NOT NULL,
                record_version INTEGER NOT NULL,
                metadata_json TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                deleted INTEGER NOT NULL DEFAULT 0 CHECK(deleted IN (0,1)),
                PRIMARY KEY(tenant_ref,subject_ref,memory_id)
            ) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS main.g05_durable_activation_journal (
                operation_id TEXT PRIMARY KEY NOT NULL,
                receipt_digest TEXT NOT NULL,
                tenant_ref TEXT NOT NULL,
                subject_ref TEXT NOT NULL,
                memory_id TEXT NOT NULL,
                expected_version INTEGER NOT NULL,
                content_sha256 TEXT NOT NULL,
                event_id TEXT NOT NULL UNIQUE,
                state TEXT NOT NULL CHECK(state IN ('prepared','committed')),
                result_version INTEGER,
                CHECK((state='prepared' AND result_version IS NULL) OR
                      (state='committed' AND result_version IS NOT NULL))
            ) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS main.g05_memory_audit_outbox (
                event_id TEXT PRIMARY KEY NOT NULL,
                event_json TEXT NOT NULL,
                delivered_at INTEGER
            ) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS tombstone.g05_memory_tombstones (
                tenant_ref TEXT NOT NULL,
                subject_ref TEXT NOT NULL,
                memory_id TEXT NOT NULL,
                record_version INTEGER NOT NULL,
                key_id TEXT NOT NULL,
                deleted_at INTEGER NOT NULL,
                ciphertext_purged_at INTEGER,
                PRIMARY KEY(tenant_ref,subject_ref,memory_id)
            ) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS tombstone.g05_memory_derivative_refs (
                tenant_ref TEXT NOT NULL,
                subject_ref TEXT NOT NULL,
                memory_id TEXT NOT NULL,
                target TEXT NOT NULL,
                artifact_ref TEXT NOT NULL,
                PRIMARY KEY(tenant_ref,subject_ref,memory_id,target,artifact_ref)
            ) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS tombstone.g05_memory_deletion_jobs (
                deletion_id TEXT PRIMARY KEY NOT NULL,
                tenant_ref TEXT NOT NULL,
                subject_ref TEXT NOT NULL,
                memory_id TEXT NOT NULL,
                job_json TEXT NOT NULL,
                acknowledged_at INTEGER
            ) WITHOUT ROWID;",
            )
            .map_err(|_| BoundaryError::RepositoryUnavailable)?;
        Ok(Self {
            connection: Mutex::new(connection),
        })
    }

    /// Persist the exact activation intent before G01/G05 consumption. The row
    /// contains only digests and scope metadata; neither proof bytes nor plaintext.
    pub(crate) fn begin_durable_activation(
        &self,
        operation_id: &str,
        receipt_digest: &str,
        metadata: &MemoryRecordMetadata,
        event_id: &str,
    ) -> Result<(), BoundaryError> {
        validate_ref(operation_id)?;
        validate_ref(receipt_digest)?;
        validate_ref(event_id)?;
        if metadata.memory_class != crate::memory_boundary::MemoryClass::Durable
            || metadata.lifecycle_state != MemoryLifecycleState::PendingReview
            || metadata.content_sha256.len() != 64
        {
            return Err(BoundaryError::InvalidRequest);
        }
        let connection = self
            .connection
            .lock()
            .map_err(|_| BoundaryError::RepositoryUnavailable)?;
        let tx = connection
            .unchecked_transaction()
            .map_err(|_| BoundaryError::RepositoryUnavailable)?;
        let existing: Option<(String,String,String,String,i64,String,String)> = tx.query_row(
            "SELECT receipt_digest,tenant_ref,subject_ref,memory_id,expected_version,content_sha256,event_id
             FROM main.g05_durable_activation_journal WHERE operation_id=?1",
            [operation_id],
            |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?,row.get(4)?,row.get(5)?,row.get(6)?))
        ).optional().map_err(|_| BoundaryError::RepositoryUnavailable)?;
        if let Some(row) = existing {
            let expected = (
                receipt_digest.to_owned(),
                metadata.tenant_ref.clone(),
                metadata.subject_ref.clone(),
                metadata.memory_id.clone(),
                to_i64(metadata.record_version)?,
                metadata.content_sha256.clone(),
                event_id.to_owned(),
            );
            if row != expected {
                return Err(BoundaryError::IntegrityFailure);
            }
            return Ok(());
        }
        tx.execute(
            "INSERT INTO main.g05_durable_activation_journal
             (operation_id,receipt_digest,tenant_ref,subject_ref,memory_id,expected_version,
              content_sha256,event_id,state,result_version)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,'prepared',NULL)",
            params![
                operation_id,
                receipt_digest,
                metadata.tenant_ref,
                metadata.subject_ref,
                metadata.memory_id,
                to_i64(metadata.record_version)?,
                metadata.content_sha256,
                event_id
            ],
        )
        .map_err(|_| BoundaryError::RepositoryUnavailable)?;
        tx.commit()
            .map_err(|_| BoundaryError::RepositoryUnavailable)
    }

    /// Atomic CAS of the encrypted canonical record, activation journal and
    /// content-free G11 outbox. A committed operation is idempotent only when
    /// every immutable binding and the exact resulting event match.
    pub(crate) fn commit_durable_activation(
        &self,
        operation_id: &str,
        receipt_digest: &str,
        metadata: &MemoryRecordMetadata,
        payload: &EncryptedPayload,
        expected_version: u64,
        event: &MemoryLifecycleEvent,
    ) -> Result<(), BoundaryError> {
        validate_metadata(metadata)?;
        validate_payload(payload)?;
        if metadata.lifecycle_state != MemoryLifecycleState::Active
            || metadata.memory_class != crate::memory_boundary::MemoryClass::Durable
            || metadata.record_version
                != expected_version
                    .checked_add(1)
                    .ok_or(BoundaryError::VersionConflict)?
        {
            return Err(BoundaryError::InvalidRequest);
        }
        Self::validate_event(
            event,
            &metadata.memory_id,
            &metadata.tenant_ref,
            metadata.record_version,
        )?;
        let metadata_json =
            serde_json::to_string(metadata).map_err(|_| BoundaryError::RepositoryUnavailable)?;
        let payload_json =
            serde_json::to_string(payload).map_err(|_| BoundaryError::RepositoryUnavailable)?;
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| BoundaryError::RepositoryUnavailable)?;
        let tx = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| BoundaryError::RepositoryUnavailable)?;
        let journal: Option<DurableActivationJournalRow> = tx
            .query_row(
                "SELECT receipt_digest,tenant_ref,subject_ref,memory_id,expected_version,
                    content_sha256,event_id,state,result_version
             FROM main.g05_durable_activation_journal WHERE operation_id=?1",
                [operation_id],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                        row.get(6)?,
                        row.get(7)?,
                        row.get(8)?,
                    ))
                },
            )
            .optional()
            .map_err(|_| BoundaryError::RepositoryUnavailable)?;
        let (digest, tenant, subject, memory, version, content, event_id, state, result_version) =
            journal.ok_or(BoundaryError::RecordNotFound)?;
        if digest != receipt_digest
            || tenant != metadata.tenant_ref
            || subject != metadata.subject_ref
            || memory != metadata.memory_id
            || version != to_i64(expected_version)?
            || content != metadata.content_sha256
            || event_id != event.event_id
        {
            return Err(BoundaryError::IntegrityFailure);
        }
        if state == "committed" {
            if result_version == Some(to_i64(metadata.record_version)?) {
                let existing: Option<String> = tx
                    .query_row(
                        "SELECT event_json FROM main.g05_memory_audit_outbox WHERE event_id=?1",
                        [&event.event_id],
                        |row| row.get(0),
                    )
                    .optional()
                    .map_err(|_| BoundaryError::RepositoryUnavailable)?;
                let expected = serde_json::to_string(event)
                    .map_err(|_| BoundaryError::RepositoryUnavailable)?;
                if existing.as_deref() == Some(expected.as_str()) {
                    return Ok(());
                }
            }
            return Err(BoundaryError::IntegrityFailure);
        }
        if state != "prepared" {
            return Err(BoundaryError::IntegrityFailure);
        }
        let changed = tx
            .execute(
                "UPDATE main.g05_encrypted_memory_records
             SET record_version=?1,metadata_json=?2,payload_json=?3
             WHERE tenant_ref=?4 AND subject_ref=?5 AND memory_id=?6
               AND record_version=?7 AND deleted=0
               AND NOT EXISTS(SELECT 1 FROM tombstone.g05_memory_tombstones t
                 WHERE t.tenant_ref=?4 AND t.subject_ref=?5 AND t.memory_id=?6)",
                params![
                    to_i64(metadata.record_version)?,
                    metadata_json,
                    payload_json,
                    metadata.tenant_ref,
                    metadata.subject_ref,
                    metadata.memory_id,
                    to_i64(expected_version)?
                ],
            )
            .map_err(|_| BoundaryError::RepositoryUnavailable)?;
        if changed != 1 {
            return Err(BoundaryError::VersionConflict);
        }
        Self::insert_audit(&tx, event)?;
        let updated = tx
            .execute(
                "UPDATE main.g05_durable_activation_journal SET state='committed',result_version=?1
             WHERE operation_id=?2 AND state='prepared'",
                params![to_i64(metadata.record_version)?, operation_id],
            )
            .map_err(|_| BoundaryError::RepositoryUnavailable)?;
        if updated != 1 {
            return Err(BoundaryError::VersionConflict);
        }
        tx.commit()
            .map_err(|_| BoundaryError::RepositoryUnavailable)
    }

    /// Exact-receipt recovery lookup used after a crash that happened after
    /// the repository transaction committed but before the caller received it.
    pub(crate) fn durable_activation_committed(
        &self,
        receipt_digest: &str,
        tenant_ref: &str,
        subject_ref: &str,
        memory_id: &str,
    ) -> Result<bool, BoundaryError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| BoundaryError::RepositoryUnavailable)?;
        connection
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM main.g05_durable_activation_journal
             WHERE receipt_digest=?1 AND tenant_ref=?2 AND subject_ref=?3 AND memory_id=?4
               AND state='committed')",
                params![receipt_digest, tenant_ref, subject_ref, memory_id],
                |row| row.get(0),
            )
            .map_err(|_| BoundaryError::RepositoryUnavailable)
    }

    /// Register a derivative in the repository unit-test fixture.
    #[cfg(test)]
    pub(crate) fn register_derivative(
        &self,
        tenant_ref: &str,
        subject_ref: &str,
        memory_id: &str,
        target: &str,
        artifact_ref: &str,
    ) -> Result<(), BoundaryError> {
        validate_ref(tenant_ref)?;
        validate_ref(subject_ref)?;
        validate_ref(memory_id)?;
        validate_ref(target)?;
        validate_ref(artifact_ref)?;
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| BoundaryError::RepositoryUnavailable)?;
        let tx = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| BoundaryError::RepositoryUnavailable)?;
        let active: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM main.g05_encrypted_memory_records
             WHERE tenant_ref=?1 AND subject_ref=?2 AND memory_id=?3 AND deleted=0)
             AND NOT EXISTS(SELECT 1 FROM tombstone.g05_memory_tombstones
             WHERE tenant_ref=?1 AND subject_ref=?2 AND memory_id=?3)",
                params![tenant_ref, subject_ref, memory_id],
                |row| row.get(0),
            )
            .map_err(|_| BoundaryError::RepositoryUnavailable)?;
        if !active {
            return Err(BoundaryError::RecordNotFound);
        }
        tx.execute(
            "INSERT OR IGNORE INTO tombstone.g05_memory_derivative_refs
             (tenant_ref,subject_ref,memory_id,target,artifact_ref) VALUES(?1,?2,?3,?4,?5)",
            params![tenant_ref, subject_ref, memory_id, target, artifact_ref],
        )
        .map_err(|_| BoundaryError::RepositoryUnavailable)?;
        tx.commit()
            .map_err(|_| BoundaryError::RepositoryUnavailable)
    }

    fn insert_audit(
        tx: &rusqlite::Transaction<'_>,
        event: &MemoryLifecycleEvent,
    ) -> Result<(), BoundaryError> {
        let json =
            serde_json::to_string(event).map_err(|_| BoundaryError::RepositoryUnavailable)?;
        let existing: Option<String> = tx
            .query_row(
                "SELECT event_json FROM main.g05_memory_audit_outbox WHERE event_id=?1",
                [&event.event_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| BoundaryError::RepositoryUnavailable)?;
        if let Some(existing) = existing {
            return if existing == json {
                Ok(())
            } else {
                Err(BoundaryError::IntegrityFailure)
            };
        }
        tx.execute(
            "INSERT INTO main.g05_memory_audit_outbox(event_id,event_json,delivered_at)
             VALUES(?1,?2,NULL)",
            params![event.event_id, json],
        )
        .map_err(|_| BoundaryError::RepositoryUnavailable)?;
        Ok(())
    }

    fn validate_event(
        event: &MemoryLifecycleEvent,
        memory_id: &str,
        tenant_ref: &str,
        version: u64,
    ) -> Result<(), BoundaryError> {
        if event.event_id.trim().is_empty()
            || event.aggregate_ref != memory_id
            || event.tenant_ref != tenant_ref
            || event.record_version != version
            || event.event_id.len() > 512
        {
            return Err(BoundaryError::InvalidRequest);
        }
        Ok(())
    }

    fn make_job(
        tenant_ref: &str,
        subject_ref: &str,
        memory_id: &str,
        kind: DeletionWorkKind,
        target: &str,
        artifact_ref: &str,
        key_id: Option<String>,
    ) -> Result<PendingDerivativeDeletion, BoundaryError> {
        let kind_key = match kind {
            DeletionWorkKind::Derivative => "derivative",
            DeletionWorkKind::RecordKey => "record_key",
        };
        let mut hash = Sha256::new();
        hash.update(b"IROKA-G05-DELETION-JOB\0");
        for part in [
            tenant_ref,
            subject_ref,
            memory_id,
            kind_key,
            target,
            artifact_ref,
        ] {
            hash.update((part.len() as u64).to_be_bytes());
            hash.update(part.as_bytes());
        }
        let id = hex(&hash.finalize());
        Ok(PendingDerivativeDeletion {
            deletion_id: format!("g05-delete:{id}"),
            memory_id: memory_id.to_owned(),
            tenant_ref: tenant_ref.to_owned(),
            subject_ref: subject_ref.to_owned(),
            kind,
            target: target.to_owned(),
            artifact_ref: artifact_ref.to_owned(),
            key_id,
            idempotency_key: format!("g05-delete:{id}"),
        })
    }

    fn enqueue_job(
        tx: &rusqlite::Transaction<'_>,
        tenant_ref: &str,
        subject_ref: &str,
        job: &PendingDerivativeDeletion,
    ) -> Result<(), BoundaryError> {
        let json = serde_json::to_string(job).map_err(|_| BoundaryError::RepositoryUnavailable)?;
        tx.execute(
            "INSERT OR IGNORE INTO tombstone.g05_memory_deletion_jobs
             (deletion_id,tenant_ref,subject_ref,memory_id,job_json,acknowledged_at)
             VALUES(?1,?2,?3,?4,?5,NULL)",
            params![
                job.deletion_id,
                tenant_ref,
                subject_ref,
                job.memory_id,
                json
            ],
        )
        .map_err(|_| BoundaryError::RepositoryUnavailable)?;
        Ok(())
    }
}

impl EncryptedMemoryRepository for SqliteEncryptedMemoryRepository {
    fn insert_with_audit_outbox(
        &self,
        metadata: &MemoryRecordMetadata,
        payload: &EncryptedPayload,
        event: &MemoryLifecycleEvent,
    ) -> Result<(), BoundaryError> {
        validate_metadata(metadata)?;
        validate_payload(payload)?;
        Self::validate_event(
            event,
            &metadata.memory_id,
            &metadata.tenant_ref,
            metadata.record_version,
        )?;
        let metadata_json =
            serde_json::to_string(metadata).map_err(|_| BoundaryError::RepositoryUnavailable)?;
        let payload_json =
            serde_json::to_string(payload).map_err(|_| BoundaryError::RepositoryUnavailable)?;
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| BoundaryError::RepositoryUnavailable)?;
        let tx = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| BoundaryError::RepositoryUnavailable)?;
        let tombstoned: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM tombstone.g05_memory_tombstones
             WHERE tenant_ref=?1 AND subject_ref=?2 AND memory_id=?3)",
                params![
                    metadata.tenant_ref,
                    metadata.subject_ref,
                    metadata.memory_id
                ],
                |row| row.get(0),
            )
            .map_err(|_| BoundaryError::RepositoryUnavailable)?;
        if tombstoned {
            return Err(BoundaryError::IntegrityFailure);
        }
        tx.execute(
            "INSERT INTO main.g05_encrypted_memory_records
             (tenant_ref,subject_ref,memory_id,record_version,metadata_json,payload_json,deleted)
             VALUES(?1,?2,?3,?4,?5,?6,0)",
            params![
                metadata.tenant_ref,
                metadata.subject_ref,
                metadata.memory_id,
                to_i64(metadata.record_version)?,
                metadata_json,
                payload_json
            ],
        )
        .map_err(|_| BoundaryError::DuplicateRecord)?;
        Self::insert_audit(&tx, event)?;
        tx.commit()
            .map_err(|_| BoundaryError::RepositoryUnavailable)
    }

    fn read_metadata(
        &self,
        tenant_ref: &str,
        subject_ref: &str,
        memory_id: &str,
    ) -> Result<Option<MemoryRecordMetadata>, BoundaryError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| BoundaryError::RepositoryUnavailable)?;
        let json: Option<String> = connection.query_row(
            "SELECT metadata_json FROM main.g05_encrypted_memory_records r
             WHERE r.tenant_ref=?1 AND r.subject_ref=?2 AND r.memory_id=?3 AND r.deleted=0
             AND NOT EXISTS(SELECT 1 FROM tombstone.g05_memory_tombstones t
               WHERE t.tenant_ref=r.tenant_ref AND t.subject_ref=r.subject_ref AND t.memory_id=r.memory_id)",
            params![tenant_ref,subject_ref,memory_id], |row| row.get(0)
        ).optional().map_err(|_| BoundaryError::RepositoryUnavailable)?;
        json.map(|value| serde_json::from_str(&value).map_err(|_| BoundaryError::IntegrityFailure))
            .transpose()
    }

    fn read_payload(
        &self,
        tenant_ref: &str,
        subject_ref: &str,
        memory_id: &str,
        expected_version: u64,
    ) -> Result<EncryptedPayload, BoundaryError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| BoundaryError::RepositoryUnavailable)?;
        let json: Option<String> = connection.query_row(
            "SELECT payload_json FROM main.g05_encrypted_memory_records r
             WHERE r.tenant_ref=?1 AND r.subject_ref=?2 AND r.memory_id=?3
             AND r.record_version=?4 AND r.deleted=0
             AND NOT EXISTS(SELECT 1 FROM tombstone.g05_memory_tombstones t
               WHERE t.tenant_ref=r.tenant_ref AND t.subject_ref=r.subject_ref AND t.memory_id=r.memory_id)",
            params![tenant_ref,subject_ref,memory_id,to_i64(expected_version)?], |row| row.get(0)
        ).optional().map_err(|_| BoundaryError::RepositoryUnavailable)?;
        let json = json.ok_or(BoundaryError::RecordNotFound)?;
        let payload: EncryptedPayload =
            serde_json::from_str(&json).map_err(|_| BoundaryError::IntegrityFailure)?;
        validate_payload(&payload)?;
        Ok(payload)
    }

    fn update_with_audit_outbox(
        &self,
        metadata: &MemoryRecordMetadata,
        payload: &EncryptedPayload,
        expected_version: u64,
        event: &MemoryLifecycleEvent,
    ) -> Result<(), BoundaryError> {
        validate_metadata(metadata)?;
        validate_payload(payload)?;
        if metadata.record_version != expected_version.saturating_add(1) {
            return Err(BoundaryError::VersionConflict);
        }
        Self::validate_event(
            event,
            &metadata.memory_id,
            &metadata.tenant_ref,
            metadata.record_version,
        )?;
        let metadata_json =
            serde_json::to_string(metadata).map_err(|_| BoundaryError::RepositoryUnavailable)?;
        let payload_json =
            serde_json::to_string(payload).map_err(|_| BoundaryError::RepositoryUnavailable)?;
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| BoundaryError::RepositoryUnavailable)?;
        let tx = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| BoundaryError::RepositoryUnavailable)?;
        let changed = tx.execute(
            "UPDATE main.g05_encrypted_memory_records SET record_version=?1,metadata_json=?2,payload_json=?3
             WHERE tenant_ref=?4 AND subject_ref=?5 AND memory_id=?6 AND record_version=?7 AND deleted=0
             AND NOT EXISTS(SELECT 1 FROM tombstone.g05_memory_tombstones t
               WHERE t.tenant_ref=?4 AND t.subject_ref=?5 AND t.memory_id=?6)",
            params![to_i64(metadata.record_version)?,metadata_json,payload_json,
                metadata.tenant_ref,metadata.subject_ref,metadata.memory_id,to_i64(expected_version)?]
        ).map_err(|_| BoundaryError::RepositoryUnavailable)?;
        if changed != 1 {
            return Err(BoundaryError::VersionConflict);
        }
        Self::insert_audit(&tx, event)?;
        tx.commit()
            .map_err(|_| BoundaryError::RepositoryUnavailable)
    }

    fn delete_and_enqueue_derivatives(
        &self,
        tenant_ref: &str,
        subject_ref: &str,
        memory_id: &str,
        expected_version: u64,
        event: &MemoryLifecycleEvent,
    ) -> Result<(), BoundaryError> {
        validate_ref(tenant_ref)?;
        validate_ref(subject_ref)?;
        validate_ref(memory_id)?;
        Self::validate_event(event, memory_id, tenant_ref, expected_version)?;
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| BoundaryError::RepositoryUnavailable)?;
        let tx = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| BoundaryError::RepositoryUnavailable)?;
        let row: Option<(String, String)> = tx
            .query_row(
                "SELECT metadata_json,payload_json FROM main.g05_encrypted_memory_records
             WHERE tenant_ref=?1 AND subject_ref=?2 AND memory_id=?3
             AND record_version=?4 AND deleted=0",
                params![
                    tenant_ref,
                    subject_ref,
                    memory_id,
                    to_i64(expected_version)?
                ],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|_| BoundaryError::RepositoryUnavailable)?;
        let (metadata_json, payload_json) = row.ok_or(BoundaryError::VersionConflict)?;
        let mut metadata: MemoryRecordMetadata =
            serde_json::from_str(&metadata_json).map_err(|_| BoundaryError::IntegrityFailure)?;
        let payload: EncryptedPayload =
            serde_json::from_str(&payload_json).map_err(|_| BoundaryError::IntegrityFailure)?;
        validate_payload(&payload)?;
        metadata.lifecycle_state = MemoryLifecycleState::DeletionPending;
        let pending_metadata =
            serde_json::to_string(&metadata).map_err(|_| BoundaryError::RepositoryUnavailable)?;
        let changed = tx.execute(
            "UPDATE main.g05_encrypted_memory_records SET deleted=1,metadata_json=?1
             WHERE tenant_ref=?2 AND subject_ref=?3 AND memory_id=?4 AND record_version=?5 AND deleted=0",
            params![pending_metadata,tenant_ref,subject_ref,memory_id,to_i64(expected_version)?]
        ).map_err(|_| BoundaryError::RepositoryUnavailable)?;
        if changed != 1 {
            return Err(BoundaryError::VersionConflict);
        }

        let now = i64::try_from(event.occurred_at).map_err(|_| BoundaryError::InvalidRequest)?;
        tx.execute(
            "INSERT INTO tombstone.g05_memory_tombstones
             (tenant_ref,subject_ref,memory_id,record_version,key_id,deleted_at,ciphertext_purged_at)
             VALUES(?1,?2,?3,?4,?5,?6,NULL)",
            params![tenant_ref,subject_ref,memory_id,to_i64(expected_version)?,payload.key_id,now]
        ).map_err(|_| BoundaryError::RepositoryUnavailable)?;

        let key_job = Self::make_job(
            tenant_ref,
            subject_ref,
            memory_id,
            DeletionWorkKind::RecordKey,
            "g05-key-authority",
            memory_id,
            Some(payload.key_id.clone()),
        )?;
        Self::enqueue_job(&tx, tenant_ref, subject_ref, &key_job)?;

        let mut statement = tx
            .prepare(
                "SELECT target,artifact_ref FROM tombstone.g05_memory_derivative_refs
             WHERE tenant_ref=?1 AND subject_ref=?2 AND memory_id=?3 ORDER BY target,artifact_ref",
            )
            .map_err(|_| BoundaryError::RepositoryUnavailable)?;
        let derivatives = statement
            .query_map(params![tenant_ref, subject_ref, memory_id], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(|_| BoundaryError::RepositoryUnavailable)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| BoundaryError::RepositoryUnavailable)?;
        drop(statement);
        for (target, artifact_ref) in derivatives {
            let job = Self::make_job(
                tenant_ref,
                subject_ref,
                memory_id,
                DeletionWorkKind::Derivative,
                &target,
                &artifact_ref,
                None,
            )?;
            Self::enqueue_job(&tx, tenant_ref, subject_ref, &job)?;
        }
        Self::insert_audit(&tx, event)?;
        tx.commit()
            .map_err(|_| BoundaryError::RepositoryUnavailable)
    }

    fn pending_audit_events(&self, limit: u32) -> Result<Vec<MemoryLifecycleEvent>, BoundaryError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let connection = self
            .connection
            .lock()
            .map_err(|_| BoundaryError::RepositoryUnavailable)?;
        let mut statement = connection
            .prepare(
                "SELECT event_json FROM main.g05_memory_audit_outbox WHERE delivered_at IS NULL
             ORDER BY event_id LIMIT ?1",
            )
            .map_err(|_| BoundaryError::RepositoryUnavailable)?;
        let rows = statement
            .query_map([i64::from(limit)], |row| row.get::<_, String>(0))
            .map_err(|_| BoundaryError::RepositoryUnavailable)?;
        rows.map(|row| {
            let json = row.map_err(|_| BoundaryError::RepositoryUnavailable)?;
            serde_json::from_str(&json).map_err(|_| BoundaryError::IntegrityFailure)
        })
        .collect()
    }

    fn acknowledge_audit_event(&self, event_id: &str) -> Result<(), BoundaryError> {
        let now = unix_now()?;
        let connection = self
            .connection
            .lock()
            .map_err(|_| BoundaryError::RepositoryUnavailable)?;
        let changed = connection
            .execute(
                "UPDATE main.g05_memory_audit_outbox SET delivered_at=?1
             WHERE event_id=?2 AND delivered_at IS NULL",
                params![now, event_id],
            )
            .map_err(|_| BoundaryError::RepositoryUnavailable)?;
        if changed == 1 {
            return Ok(());
        }
        let exists: bool = connection
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM main.g05_memory_audit_outbox WHERE event_id=?1)",
                [event_id],
                |row| row.get(0),
            )
            .map_err(|_| BoundaryError::RepositoryUnavailable)?;
        if exists {
            Ok(())
        } else {
            Err(BoundaryError::RecordNotFound)
        }
    }

    fn pending_derivative_deletions(
        &self,
        limit: u32,
    ) -> Result<Vec<PendingDerivativeDeletion>, BoundaryError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let connection = self
            .connection
            .lock()
            .map_err(|_| BoundaryError::RepositoryUnavailable)?;
        let mut statement = connection
            .prepare(
                "SELECT job_json FROM tombstone.g05_memory_deletion_jobs
             WHERE acknowledged_at IS NULL ORDER BY deletion_id LIMIT ?1",
            )
            .map_err(|_| BoundaryError::RepositoryUnavailable)?;
        let rows = statement
            .query_map([i64::from(limit)], |row| row.get::<_, String>(0))
            .map_err(|_| BoundaryError::RepositoryUnavailable)?;
        rows.map(|row| {
            let json = row.map_err(|_| BoundaryError::RepositoryUnavailable)?;
            serde_json::from_str(&json).map_err(|_| BoundaryError::IntegrityFailure)
        })
        .collect()
    }

    fn acknowledge_derivative_deletion(&self, deletion_id: &str) -> Result<(), BoundaryError> {
        let now = unix_now()?;
        let connection = self
            .connection
            .lock()
            .map_err(|_| BoundaryError::RepositoryUnavailable)?;
        let changed = connection
            .execute(
                "UPDATE tombstone.g05_memory_deletion_jobs SET acknowledged_at=?1
             WHERE deletion_id=?2 AND acknowledged_at IS NULL",
                params![now, deletion_id],
            )
            .map_err(|_| BoundaryError::RepositoryUnavailable)?;
        if changed == 1 {
            return Ok(());
        }
        let exists: bool = connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM tombstone.g05_memory_deletion_jobs WHERE deletion_id=?1)",
            [deletion_id], |row| row.get(0)
        ).map_err(|_| BoundaryError::RepositoryUnavailable)?;
        if exists {
            Ok(())
        } else {
            Err(BoundaryError::RecordNotFound)
        }
    }

    fn finalize_deletion_after_outbox(
        &self,
        tenant_ref: &str,
        subject_ref: &str,
        memory_id: &str,
        expected_version: u64,
    ) -> Result<(), BoundaryError> {
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| BoundaryError::RepositoryUnavailable)?;
        let tx = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| BoundaryError::RepositoryUnavailable)?;
        let pending: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM tombstone.g05_memory_deletion_jobs
             WHERE tenant_ref=?1 AND subject_ref=?2 AND memory_id=?3 AND acknowledged_at IS NULL",
                params![tenant_ref, subject_ref, memory_id],
                |row| row.get(0),
            )
            .map_err(|_| BoundaryError::RepositoryUnavailable)?;
        if pending != 0 {
            return Err(BoundaryError::DeletionIncomplete);
        }
        let changed = tx.execute(
            "DELETE FROM main.g05_encrypted_memory_records
             WHERE tenant_ref=?1 AND subject_ref=?2 AND memory_id=?3 AND record_version=?4 AND deleted=1",
            params![tenant_ref,subject_ref,memory_id,to_i64(expected_version)?]
        ).map_err(|_| BoundaryError::RepositoryUnavailable)?;
        if changed != 1 {
            return Err(BoundaryError::RecordNotFound);
        }
        let tombstone = tx
            .execute(
                "UPDATE tombstone.g05_memory_tombstones SET ciphertext_purged_at=?1
             WHERE tenant_ref=?2 AND subject_ref=?3 AND memory_id=?4 AND record_version=?5",
                params![
                    unix_now()?,
                    tenant_ref,
                    subject_ref,
                    memory_id,
                    to_i64(expected_version)?
                ],
            )
            .map_err(|_| BoundaryError::RepositoryUnavailable)?;
        if tombstone != 1 {
            return Err(BoundaryError::IntegrityFailure);
        }
        tx.commit()
            .map_err(|_| BoundaryError::RepositoryUnavailable)
    }

    fn recover_and_reconcile(&self) -> Result<(), BoundaryError> {
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| BoundaryError::RepositoryUnavailable)?;
        let tx = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| BoundaryError::RepositoryUnavailable)?;
        tx.execute(
            "UPDATE main.g05_encrypted_memory_records SET deleted=1
             WHERE EXISTS(SELECT 1 FROM tombstone.g05_memory_tombstones t
               WHERE t.tenant_ref=main.g05_encrypted_memory_records.tenant_ref
               AND t.subject_ref=main.g05_encrypted_memory_records.subject_ref
               AND t.memory_id=main.g05_encrypted_memory_records.memory_id)",
            [],
        )
        .map_err(|_| BoundaryError::RepositoryUnavailable)?;
        tx.commit()
            .map_err(|_| BoundaryError::RepositoryUnavailable)
    }
}

fn validate_ref(value: &str) -> Result<(), BoundaryError> {
    if value.trim().is_empty() || value.len() > 512 || value.chars().any(char::is_control) {
        return Err(BoundaryError::InvalidRequest);
    }
    Ok(())
}

fn validate_metadata(metadata: &MemoryRecordMetadata) -> Result<(), BoundaryError> {
    for value in [
        &metadata.memory_id,
        &metadata.tenant_ref,
        &metadata.subject_ref,
        &metadata.application_ref,
    ] {
        validate_ref(value)?;
    }
    if metadata.record_version == 0
        || metadata.content_sha256.len() != 64
        || !metadata
            .content_sha256
            .bytes()
            .all(|b| b.is_ascii_hexdigit())
    {
        return Err(BoundaryError::InvalidRequest);
    }
    Ok(())
}

fn validate_payload(payload: &EncryptedPayload) -> Result<(), BoundaryError> {
    if payload.format_version != 1
        || payload.algorithm != "AES-256-GCM-SIV-RFC8452"
        || payload.key_id.trim().is_empty()
        || payload.key_id.len() > 256
        || payload.nonce.len() != 12
        || payload.wrapped_data_key.len() != 60
        || payload.ciphertext.len() < 16
        || payload.ciphertext.len() > 32_784
    {
        return Err(BoundaryError::IntegrityFailure);
    }
    Ok(())
}

fn to_i64(value: u64) -> Result<i64, BoundaryError> {
    i64::try_from(value).map_err(|_| BoundaryError::InvalidRequest)
}

fn unix_now() -> Result<i64, BoundaryError> {
    let value = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| BoundaryError::RepositoryUnavailable)?
        .as_secs();
    i64::try_from(value).map_err(|_| BoundaryError::RepositoryUnavailable)
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[cfg(unix)]
fn secure_database_file(path: &Path) -> Result<(), BoundaryError> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let parent = path.parent().ok_or(BoundaryError::RepositoryUnavailable)?;
    let parent_meta =
        std::fs::metadata(parent).map_err(|_| BoundaryError::RepositoryUnavailable)?;
    if !parent_meta.is_dir() || parent_meta.permissions().mode() & 0o077 != 0 {
        return Err(BoundaryError::RepositoryUnavailable);
    }
    if path.exists() {
        let meta =
            std::fs::symlink_metadata(path).map_err(|_| BoundaryError::RepositoryUnavailable)?;
        if !meta.file_type().is_file() || meta.permissions().mode() & 0o077 != 0 {
            return Err(BoundaryError::RepositoryUnavailable);
        }
    } else {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|_| BoundaryError::RepositoryUnavailable)?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn secure_database_file(_path: &Path) -> Result<(), BoundaryError> {
    Err(BoundaryError::RepositoryUnavailable)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory_boundary::{Classification, MemoryClass, Purpose};

    fn fixture() -> (
        SqliteEncryptedMemoryRepository,
        MemoryRecordMetadata,
        EncryptedPayload,
    ) {
        let repo = SqliteEncryptedMemoryRepository::open_in_memory().unwrap();
        let metadata = MemoryRecordMetadata {
            memory_id: "memory:one".into(),
            tenant_ref: "tenant:one".into(),
            subject_ref: "subject:one".into(),
            application_ref: "application:iroka".into(),
            memory_class: MemoryClass::Episodic,
            purpose: Purpose::TaskContinuity,
            classification: Classification::Confidential,
            lifecycle_state: MemoryLifecycleState::Active,
            content_sha256: "a".repeat(64),
            provenance_sha256: "b".repeat(64),
            record_version: 1,
            expires_at: Some(900),
            retention_policy_ref: "retention:v1".into(),
            approval_ref: None,
            episodic_consent_ref: Some("consent:one".into()),
        };
        let payload = EncryptedPayload {
            format_version: 1,
            algorithm: "AES-256-GCM-SIV-RFC8452".into(),
            key_id: "kek-v1".into(),
            nonce: vec![1; 12],
            wrapped_data_key: vec![2; 60],
            ciphertext: vec![3; 24],
        };
        (repo, metadata, payload)
    }

    fn event(memory: &str, version: u64, kind: &str) -> MemoryLifecycleEvent {
        MemoryLifecycleEvent::new(
            format!("event:{kind}:{version}"),
            format!("memory.{kind}"),
            memory,
            "tenant:one",
            "subject:one",
            "TASK_CONTINUITY",
            version,
            "accepted",
            "trace:one",
            100,
        )
    }

    #[test]
    fn durable_activation_journal_and_record_transition_commit_atomically() {
        let (repo, metadata, payload) = fixture();
        let mut pending = metadata.clone();
        pending.memory_class = MemoryClass::Durable;
        pending.lifecycle_state = MemoryLifecycleState::PendingReview;
        pending.expires_at = None;
        pending.episodic_consent_ref = None;
        repo.insert_with_audit_outbox(&pending, &payload, &event("memory:one", 1, "created"))
            .unwrap();
        let receipt_digest = "d".repeat(64);
        let activation_event = MemoryLifecycleEvent::new(
            "g05:activation:operation-one",
            "memory.durable.activated",
            "memory:one",
            "tenant:one",
            "reviewer:one",
            "TASK_CONTINUITY",
            2,
            "accepted",
            "trace:activation",
            120,
        );
        repo.begin_durable_activation(
            "operation:one",
            &receipt_digest,
            &pending,
            &activation_event.event_id,
        )
        .unwrap();
        let mut active = pending.clone();
        active.lifecycle_state = MemoryLifecycleState::Active;
        active.record_version = 2;
        active.approval_ref = Some("approval:one".into());
        repo.commit_durable_activation(
            "operation:one",
            &receipt_digest,
            &active,
            &payload,
            1,
            &activation_event,
        )
        .unwrap();
        assert_eq!(
            repo.read_metadata("tenant:one", "subject:one", "memory:one")
                .unwrap(),
            Some(active.clone())
        );
        assert_eq!(
            repo.pending_audit_events(20)
                .unwrap()
                .iter()
                .filter(|e| e.event_id == activation_event.event_id)
                .count(),
            1
        );
        assert!(repo
            .durable_activation_committed(
                &receipt_digest,
                "tenant:one",
                "subject:one",
                "memory:one"
            )
            .unwrap());
        repo.commit_durable_activation(
            "operation:one",
            &receipt_digest,
            &active,
            &payload,
            1,
            &activation_event,
        )
        .unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn durable_activation_prepared_and_committed_receipts_survive_repository_restart() {
        use std::os::unix::fs::PermissionsExt;
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let directory = std::env::temp_dir().join(format!(
            "iroka-g05-activation-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        let content_path = directory.join("content.sqlite");
        let tombstone_path = directory.join("tombstones.sqlite");
        let (_, metadata, payload) = fixture();
        let mut pending = metadata;
        pending.memory_class = MemoryClass::Durable;
        pending.lifecycle_state = MemoryLifecycleState::PendingReview;
        pending.expires_at = None;
        pending.episodic_consent_ref = None;
        let receipt_digest = "f".repeat(64);
        let activation_event = MemoryLifecycleEvent::new(
            "g05:activation:restart-one",
            "memory.durable.activated",
            "memory:one",
            "tenant:one",
            "reviewer:one",
            "TASK_CONTINUITY",
            2,
            "accepted",
            "trace:restart",
            120,
        );

        {
            let repository =
                SqliteEncryptedMemoryRepository::open(&content_path, &tombstone_path).unwrap();
            repository
                .insert_with_audit_outbox(&pending, &payload, &event("memory:one", 1, "created"))
                .unwrap();
            repository
                .begin_durable_activation(
                    "operation:restart-one",
                    &receipt_digest,
                    &pending,
                    &activation_event.event_id,
                )
                .unwrap();
        }

        {
            let repository =
                SqliteEncryptedMemoryRepository::open(&content_path, &tombstone_path).unwrap();
            repository
                .begin_durable_activation(
                    "operation:restart-one",
                    &receipt_digest,
                    &pending,
                    &activation_event.event_id,
                )
                .unwrap();
            assert!(!repository
                .durable_activation_committed(
                    &receipt_digest,
                    "tenant:one",
                    "subject:one",
                    "memory:one"
                )
                .unwrap());
            let mut active = pending.clone();
            active.lifecycle_state = MemoryLifecycleState::Active;
            active.record_version = 2;
            active.approval_ref = Some("approval:restart-one".into());
            repository
                .commit_durable_activation(
                    "operation:restart-one",
                    &receipt_digest,
                    &active,
                    &payload,
                    1,
                    &activation_event,
                )
                .unwrap();
        }

        let repository =
            SqliteEncryptedMemoryRepository::open(&content_path, &tombstone_path).unwrap();
        let mut active = pending;
        active.lifecycle_state = MemoryLifecycleState::Active;
        active.record_version = 2;
        active.approval_ref = Some("approval:restart-one".into());
        assert!(repository
            .durable_activation_committed(
                &receipt_digest,
                "tenant:one",
                "subject:one",
                "memory:one"
            )
            .unwrap());
        assert_eq!(
            repository
                .read_metadata("tenant:one", "subject:one", "memory:one")
                .unwrap(),
            Some(active.clone())
        );
        assert_eq!(
            repository
                .pending_audit_events(20)
                .unwrap()
                .iter()
                .filter(|item| item.event_id == activation_event.event_id)
                .count(),
            1
        );
        repository
            .commit_durable_activation(
                "operation:restart-one",
                &receipt_digest,
                &active,
                &payload,
                1,
                &activation_event,
            )
            .unwrap();
        drop(repository);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn durable_activation_version_conflict_does_not_commit_journal_or_audit() {
        let (repo, metadata, payload) = fixture();
        let mut pending = metadata.clone();
        pending.memory_class = MemoryClass::Durable;
        pending.lifecycle_state = MemoryLifecycleState::PendingReview;
        pending.expires_at = None;
        pending.episodic_consent_ref = None;
        repo.insert_with_audit_outbox(&pending, &payload, &event("memory:one", 1, "created"))
            .unwrap();
        let receipt_digest = "e".repeat(64);
        let activation_event = MemoryLifecycleEvent::new(
            "g05:activation:operation-two",
            "memory.durable.activated",
            "memory:one",
            "tenant:one",
            "reviewer:one",
            "TASK_CONTINUITY",
            2,
            "accepted",
            "trace:activation",
            120,
        );
        repo.begin_durable_activation(
            "operation:two",
            &receipt_digest,
            &pending,
            &activation_event.event_id,
        )
        .unwrap();
        let mut active = pending.clone();
        active.lifecycle_state = MemoryLifecycleState::Active;
        active.record_version = 2;
        active.approval_ref = Some("approval:two".into());
        repo.update_with_audit_outbox(
            &active,
            &payload,
            1,
            &event("memory:one", 2, "other_transition"),
        )
        .unwrap();
        assert_eq!(
            repo.commit_durable_activation(
                "operation:two",
                &receipt_digest,
                &active,
                &payload,
                1,
                &activation_event
            ),
            Err(BoundaryError::VersionConflict)
        );
        assert!(!repo
            .durable_activation_committed(
                &receipt_digest,
                "tenant:one",
                "subject:one",
                "memory:one"
            )
            .unwrap());
        assert!(!repo
            .pending_audit_events(20)
            .unwrap()
            .iter()
            .any(|e| e.event_id == activation_event.event_id));
    }

    #[test]
    fn insert_read_and_versioned_update_keep_ciphertext_only() {
        let (repo, metadata, payload) = fixture();
        repo.insert_with_audit_outbox(&metadata, &payload, &event("memory:one", 1, "created"))
            .unwrap();
        assert_eq!(
            repo.read_metadata("tenant:one", "subject:one", "memory:one")
                .unwrap(),
            Some(metadata.clone())
        );
        assert_eq!(
            repo.read_payload("tenant:one", "subject:one", "memory:one", 1)
                .unwrap(),
            payload
        );
        let mut updated = metadata;
        updated.record_version = 2;
        updated.content_sha256 = "c".repeat(64);
        let mut updated_payload = payload.clone();
        updated_payload.ciphertext = vec![4; 24];
        repo.update_with_audit_outbox(
            &updated,
            &updated_payload,
            1,
            &event("memory:one", 2, "updated"),
        )
        .unwrap();
        assert_eq!(
            repo.read_payload("tenant:one", "subject:one", "memory:one", 2)
                .unwrap(),
            updated_payload
        );
        assert_eq!(
            repo.read_payload("tenant:one", "subject:one", "memory:one", 1),
            Err(BoundaryError::RecordNotFound)
        );
    }

    #[test]
    fn tombstone_and_deletion_jobs_gate_ciphertext_purge() {
        let (repo, metadata, payload) = fixture();
        repo.insert_with_audit_outbox(&metadata, &payload, &event("memory:one", 1, "created"))
            .unwrap();
        repo.register_derivative(
            "tenant:one",
            "subject:one",
            "memory:one",
            "cache",
            "cache:item:1",
        )
        .unwrap();
        repo.delete_and_enqueue_derivatives(
            "tenant:one",
            "subject:one",
            "memory:one",
            1,
            &event("memory:one", 1, "deletion_requested"),
        )
        .unwrap();
        assert_eq!(
            repo.read_metadata("tenant:one", "subject:one", "memory:one")
                .unwrap(),
            None
        );
        let jobs = repo.pending_derivative_deletions(10).unwrap();
        assert_eq!(jobs.len(), 2);
        assert_eq!(
            repo.finalize_deletion_after_outbox("tenant:one", "subject:one", "memory:one", 1),
            Err(BoundaryError::DeletionIncomplete)
        );
        for job in jobs {
            repo.acknowledge_derivative_deletion(&job.deletion_id)
                .unwrap();
        }
        repo.finalize_deletion_after_outbox("tenant:one", "subject:one", "memory:one", 1)
            .unwrap();
        assert_eq!(
            repo.read_payload("tenant:one", "subject:one", "memory:one", 1),
            Err(BoundaryError::RecordNotFound)
        );
        assert_eq!(repo.pending_derivative_deletions(10).unwrap().len(), 0);
    }

    #[test]
    fn external_tombstone_prevents_backup_restore_resurrection() {
        let (repo, metadata, payload) = fixture();
        repo.insert_with_audit_outbox(&metadata, &payload, &event("memory:one", 1, "created"))
            .unwrap();
        repo.delete_and_enqueue_derivatives(
            "tenant:one",
            "subject:one",
            "memory:one",
            1,
            &event("memory:one", 1, "deletion_requested"),
        )
        .unwrap();
        {
            let connection = repo.connection.lock().unwrap();
            connection.execute(
                "INSERT OR REPLACE INTO main.g05_encrypted_memory_records
                 (tenant_ref,subject_ref,memory_id,record_version,metadata_json,payload_json,deleted)
                 VALUES(?1,?2,?3,1,?4,?5,0)",
                params!["tenant:one","subject:one","memory:one",
                    serde_json::to_string(&metadata).unwrap(),serde_json::to_string(&payload).unwrap()]
            ).unwrap();
        }
        repo.recover_and_reconcile().unwrap();
        assert_eq!(
            repo.read_metadata("tenant:one", "subject:one", "memory:one")
                .unwrap(),
            None
        );
    }

    #[cfg(unix)]
    #[test]
    fn external_tombstone_survives_repository_reopen_and_restore() {
        use std::os::unix::fs::PermissionsExt;
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let directory = std::env::temp_dir().join(format!(
            "iroka-g05-repository-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        let content_path = directory.join("content.sqlite");
        let tombstone_path = directory.join("tombstones.sqlite");

        let (repository, metadata, payload) = fixture();
        drop(repository);
        let repository =
            SqliteEncryptedMemoryRepository::open(&content_path, &tombstone_path).unwrap();
        repository
            .insert_with_audit_outbox(&metadata, &payload, &event("memory:one", 1, "created"))
            .unwrap();
        repository
            .delete_and_enqueue_derivatives(
                "tenant:one",
                "subject:one",
                "memory:one",
                1,
                &event("memory:one", 1, "deletion_requested"),
            )
            .unwrap();
        drop(repository);

        let repository =
            SqliteEncryptedMemoryRepository::open(&content_path, &tombstone_path).unwrap();
        {
            let connection = repository.connection.lock().unwrap();
            connection.execute(
                "UPDATE main.g05_encrypted_memory_records SET deleted=0
                 WHERE tenant_ref='tenant:one' AND subject_ref='subject:one' AND memory_id='memory:one'",
                [],
            ).unwrap();
        }
        repository.recover_and_reconcile().unwrap();
        assert_eq!(
            repository
                .read_metadata("tenant:one", "subject:one", "memory:one")
                .unwrap(),
            None
        );
        assert!(!repository
            .pending_derivative_deletions(10)
            .unwrap()
            .is_empty());
        drop(repository);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn g11_outbox_is_idempotent_and_acknowledged_only_after_delivery() {
        let (repo, metadata, payload) = fixture();
        let event = event("memory:one", 1, "created");
        repo.insert_with_audit_outbox(&metadata, &payload, &event)
            .unwrap();
        assert_eq!(repo.pending_audit_events(10).unwrap(), vec![event.clone()]);
        repo.acknowledge_audit_event(&event.event_id).unwrap();
        repo.acknowledge_audit_event(&event.event_id).unwrap();
        assert!(repo.pending_audit_events(10).unwrap().is_empty());
    }
}
