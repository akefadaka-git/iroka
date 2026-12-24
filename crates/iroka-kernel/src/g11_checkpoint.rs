//! Ratified G11 Profile C: signed audit checkpoints and durable publication outbox.
//!
//! A destination implementation is injected and MUST be independently
//! administered and immutable. The crate intentionally provides no local-file
//! destination because that would not establish administrative independence.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, path::Path, sync::Mutex, time::Duration};

const DOMAIN: &[u8] = b"IROKA-G11-AUDIT-CHECKPOINT-v1\0";
const ZERO_DIGEST: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum G11CheckpointError {
    InvalidInput,
    ClockUnavailable,
    UnknownKey,
    KeyNotTrusted,
    StaleTrustSnapshot,
    InvalidSignature,
    ChainDiscontinuity,
    OutboxUnavailable,
    DestinationUnavailable,
    /// Provider guarantees that no object was committed; retry is safe.
    DestinationRetryable,
    /// Provider guarantees the request cannot succeed without intervention.
    DestinationPermanent,
    ReadbackMismatch,
}

pub trait G11CheckpointClock {
    fn now_unix_seconds(&self) -> Result<u64, G11CheckpointError>;
}

/// Implementations MUST be independently administered, immutable and
/// idempotent: same object key/same bytes succeeds; same key/different bytes
/// fails. `DestinationRetryable` and `DestinationPermanent` MUST only be returned
/// when the provider can prove no object was committed. All other put errors are
/// ambiguous and require reconciliation. A successful put is not trusted until
/// get() returns identical bytes.
pub trait ExternalCheckpointDestination {
    fn put_immutable(&self, object_key: &str, bytes: &[u8]) -> Result<(), G11CheckpointError>;
    fn get(&self, object_key: &str) -> Result<Vec<u8>, G11CheckpointError>;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct G11CheckpointEnvelope {
    pub profile_id: String,
    pub profile_version: String,
    pub audit_authority: String,
    pub sink_id: String,
    pub sequence: u64,
    pub chain_algorithm: String,
    pub chain_head_digest: String,
    pub first_event_sequence: u64,
    pub last_event_sequence: u64,
    pub last_event_id: String,
    pub previous_checkpoint_digest: String,
    pub issued_at: u64,
    pub signer_key_ref: String,
    pub signer_key_version: String,
    pub database_generation: String,
    pub signature: String,
}

#[derive(Debug, Clone, Serialize)]
struct UnsignedCheckpoint<'a> {
    profile_id: &'a str,
    profile_version: &'a str,
    audit_authority: &'a str,
    sink_id: &'a str,
    sequence: u64,
    chain_algorithm: &'a str,
    chain_head_digest: &'a str,
    first_event_sequence: u64,
    last_event_sequence: u64,
    last_event_id: &'a str,
    previous_checkpoint_digest: &'a str,
    issued_at: u64,
    signer_key_ref: &'a str,
    signer_key_version: &'a str,
    database_generation: &'a str,
}

impl G11CheckpointEnvelope {
    fn unsigned(&self) -> UnsignedCheckpoint<'_> {
        UnsignedCheckpoint {
            profile_id: &self.profile_id,
            profile_version: &self.profile_version,
            audit_authority: &self.audit_authority,
            sink_id: &self.sink_id,
            sequence: self.sequence,
            chain_algorithm: &self.chain_algorithm,
            chain_head_digest: &self.chain_head_digest,
            first_event_sequence: self.first_event_sequence,
            last_event_sequence: self.last_event_sequence,
            last_event_id: &self.last_event_id,
            previous_checkpoint_digest: &self.previous_checkpoint_digest,
            issued_at: self.issued_at,
            signer_key_ref: &self.signer_key_ref,
            signer_key_version: &self.signer_key_version,
            database_generation: &self.database_generation,
        }
    }

    pub fn signing_bytes(&self) -> Result<Vec<u8>, G11CheckpointError> {
        let canonical =
            serde_jcs::to_vec(&self.unsigned()).map_err(|_| G11CheckpointError::InvalidInput)?;
        let mut message = Vec::with_capacity(DOMAIN.len() + canonical.len());
        message.extend_from_slice(DOMAIN);
        message.extend_from_slice(&canonical);
        Ok(message)
    }

    pub fn sign(&mut self, key: &SigningKey) -> Result<(), G11CheckpointError> {
        self.signature = URL_SAFE_NO_PAD.encode(key.sign(&self.signing_bytes()?).to_bytes());
        Ok(())
    }

    pub fn canonical_signed_bytes(&self) -> Result<Vec<u8>, G11CheckpointError> {
        serde_jcs::to_vec(self).map_err(|_| G11CheckpointError::InvalidInput)
    }

    pub fn digest(&self) -> Result<String, G11CheckpointError> {
        let bytes = self.canonical_signed_bytes()?;
        Ok(format!("sha256:{}", hex_lower(&Sha256::digest(bytes))))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct G11CheckpointTrustedKey {
    pub key_ref: String,
    pub key_version: String,
    pub public_key: [u8; 32],
    pub not_before: u64,
    pub not_after: u64,
    pub revoked: bool,
}

#[derive(Debug, Clone)]
pub struct G11CheckpointTrustSnapshot {
    pub snapshot_version: String,
    pub issued_at: u64,
    pub maximum_age_seconds: u64,
    keys: BTreeMap<(String, String), G11CheckpointTrustedKey>,
}

impl G11CheckpointTrustSnapshot {
    pub fn new(
        snapshot_version: impl Into<String>,
        issued_at: u64,
        maximum_age_seconds: u64,
        keys: Vec<G11CheckpointTrustedKey>,
    ) -> Result<Self, G11CheckpointError> {
        let snapshot_version = snapshot_version.into();
        if snapshot_version.trim().is_empty() || maximum_age_seconds == 0 {
            return Err(G11CheckpointError::InvalidInput);
        }
        let mut indexed = BTreeMap::new();
        for key in keys {
            if key.key_ref.trim().is_empty()
                || key.key_version.trim().is_empty()
                || key.not_after <= key.not_before
                || indexed
                    .insert((key.key_ref.clone(), key.key_version.clone()), key)
                    .is_some()
            {
                return Err(G11CheckpointError::InvalidInput);
            }
        }
        Ok(Self {
            snapshot_version,
            issued_at,
            maximum_age_seconds,
            keys: indexed,
        })
    }

    fn resolve(
        &self,
        key_ref: &str,
        key_version: &str,
        now: u64,
    ) -> Result<&G11CheckpointTrustedKey, G11CheckpointError> {
        if self.issued_at > now || now - self.issued_at > self.maximum_age_seconds {
            return Err(G11CheckpointError::StaleTrustSnapshot);
        }
        let key = self
            .keys
            .get(&(key_ref.into(), key_version.into()))
            .ok_or(G11CheckpointError::UnknownKey)?;
        if key.revoked || now < key.not_before || now > key.not_after {
            return Err(G11CheckpointError::KeyNotTrusted);
        }
        Ok(key)
    }
}

pub fn verify_g11_checkpoint(
    checkpoint: &G11CheckpointEnvelope,
    trust: &G11CheckpointTrustSnapshot,
    now: u64,
) -> Result<(), G11CheckpointError> {
    if checkpoint.profile_id != "IROKA-G11-AUDIT-CHECKPOINT"
        || checkpoint.profile_version != "0.1.0"
        || checkpoint.chain_algorithm != "SHA-256"
        || checkpoint.sequence == 0
        || checkpoint.first_event_sequence == 0
        || checkpoint.last_event_sequence < checkpoint.first_event_sequence
        || checkpoint.audit_authority.trim().is_empty()
        || checkpoint.sink_id.trim().is_empty()
        || checkpoint.last_event_id.trim().is_empty()
        || checkpoint.database_generation.trim().is_empty()
        || checkpoint.issued_at > now
        || !valid_digest(&checkpoint.chain_head_digest)
        || !valid_digest(&checkpoint.previous_checkpoint_digest)
        || checkpoint.signature.trim().is_empty()
    {
        return Err(G11CheckpointError::InvalidInput);
    }
    let key = trust.resolve(
        &checkpoint.signer_key_ref,
        &checkpoint.signer_key_version,
        now,
    )?;
    let verifying_key =
        VerifyingKey::from_bytes(&key.public_key).map_err(|_| G11CheckpointError::KeyNotTrusted)?;
    let signature_bytes = URL_SAFE_NO_PAD
        .decode(&checkpoint.signature)
        .map_err(|_| G11CheckpointError::InvalidSignature)?;
    let signature = Signature::from_slice(&signature_bytes)
        .map_err(|_| G11CheckpointError::InvalidSignature)?;
    verifying_key
        .verify(&checkpoint.signing_bytes()?, &signature)
        .map_err(|_| G11CheckpointError::InvalidSignature)
}

pub fn verify_checkpoint_continuity(
    previous: Option<&G11CheckpointEnvelope>,
    current: &G11CheckpointEnvelope,
) -> Result<(), G11CheckpointError> {
    match previous {
        None => {
            if current.sequence != 1
                || current.previous_checkpoint_digest != ZERO_DIGEST
                || current.first_event_sequence != 1
            {
                return Err(G11CheckpointError::ChainDiscontinuity);
            }
        }
        Some(previous) => {
            let next_sequence = previous
                .sequence
                .checked_add(1)
                .ok_or(G11CheckpointError::ChainDiscontinuity)?;
            let next_event = previous
                .last_event_sequence
                .checked_add(1)
                .ok_or(G11CheckpointError::ChainDiscontinuity)?;
            if current.sequence != next_sequence
                || current.previous_checkpoint_digest != previous.digest()?
                || current.first_event_sequence != next_event
                || current.audit_authority != previous.audit_authority
                || current.sink_id != previous.sink_id
                || current.database_generation != previous.database_generation
                || current.issued_at < previous.issued_at
            {
                return Err(G11CheckpointError::ChainDiscontinuity);
            }
        }
    }
    Ok(())
}

pub struct SqliteCheckpointOutbox {
    connection: Mutex<Connection>,
}

impl SqliteCheckpointOutbox {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, G11CheckpointError> {
        let path = path.as_ref();
        #[cfg(unix)]
        {
            use std::{
                fs::{symlink_metadata, OpenOptions},
                os::unix::fs::{OpenOptionsExt, PermissionsExt},
            };
            match symlink_metadata(path) {
                Ok(metadata)
                    if metadata.file_type().is_symlink()
                        || metadata.permissions().mode() & 0o077 != 0 =>
                {
                    return Err(G11CheckpointError::OutboxUnavailable);
                }
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .mode(0o600)
                        .open(path)
                        .map_err(|_| G11CheckpointError::OutboxUnavailable)?;
                }
                Err(_) => return Err(G11CheckpointError::OutboxUnavailable),
            }
        }
        let connection =
            Connection::open(path).map_err(|_| G11CheckpointError::OutboxUnavailable)?;
        Self::from_connection(connection)
    }

    pub fn open_in_memory() -> Result<Self, G11CheckpointError> {
        let connection =
            Connection::open_in_memory().map_err(|_| G11CheckpointError::OutboxUnavailable)?;
        Self::from_connection(connection)
    }

    fn from_connection(connection: Connection) -> Result<Self, G11CheckpointError> {
        connection
            .busy_timeout(Duration::from_secs(5))
            .map_err(|_| G11CheckpointError::OutboxUnavailable)?;
        connection
            .execute_batch(
                "PRAGMA journal_mode=WAL;\n             PRAGMA synchronous=FULL;\n             CREATE TABLE IF NOT EXISTS g11_checkpoint_outbox(
               sequence INTEGER PRIMARY KEY,
               object_key TEXT NOT NULL UNIQUE,
               checkpoint_digest TEXT NOT NULL UNIQUE,
               canonical_bytes BLOB NOT NULL,
               published INTEGER NOT NULL DEFAULT 0 CHECK(published IN (0,1)),
               publication_state TEXT NOT NULL DEFAULT 'queued'
                 CHECK(publication_state IN (
                   'queued','publishing','retryable_failure','published',
                   'verified','permanent_failure','reconciliation_required'
                 )),
               attempt_count INTEGER NOT NULL DEFAULT 0 CHECK(attempt_count >= 0),
               last_error_code TEXT
             );
             CREATE TABLE IF NOT EXISTS g11_checkpoint_attempts(
               attempt_id INTEGER PRIMARY KEY AUTOINCREMENT,
               sequence INTEGER NOT NULL,
               attempt_number INTEGER NOT NULL,
               started_at INTEGER NOT NULL,
               completed_at INTEGER,
               outcome TEXT NOT NULL CHECK(outcome IN (
                 'started','published','retryable_failure','permanent_failure',
                 'reconciliation_required'
               )),
               error_code TEXT,
               UNIQUE(sequence,attempt_number)
             );",
            )
            .map_err(|_| G11CheckpointError::OutboxUnavailable)?;

        let mut columns = Vec::new();
        {
            let mut statement = connection
                .prepare("PRAGMA table_info(g11_checkpoint_outbox)")
                .map_err(|_| G11CheckpointError::OutboxUnavailable)?;
            let rows = statement
                .query_map([], |row| row.get::<_, String>(1))
                .map_err(|_| G11CheckpointError::OutboxUnavailable)?;
            for column in rows {
                columns.push(column.map_err(|_| G11CheckpointError::OutboxUnavailable)?);
            }
        }
        if !columns.iter().any(|column| column == "publication_state") {
            connection
                .execute(
                    "ALTER TABLE g11_checkpoint_outbox ADD COLUMN publication_state TEXT NOT NULL DEFAULT 'queued'",
                    [],
                )
                .map_err(|_| G11CheckpointError::OutboxUnavailable)?;
        }
        if !columns.iter().any(|column| column == "attempt_count") {
            connection
                .execute(
                    "ALTER TABLE g11_checkpoint_outbox ADD COLUMN attempt_count INTEGER NOT NULL DEFAULT 0",
                    [],
                )
                .map_err(|_| G11CheckpointError::OutboxUnavailable)?;
        }
        if !columns.iter().any(|column| column == "last_error_code") {
            connection
                .execute(
                    "ALTER TABLE g11_checkpoint_outbox ADD COLUMN last_error_code TEXT",
                    [],
                )
                .map_err(|_| G11CheckpointError::OutboxUnavailable)?;
        }
        connection
            .execute(
                "UPDATE g11_checkpoint_outbox SET publication_state='published' WHERE published=1 AND publication_state='queued'",
                [],
            )
            .map_err(|_| G11CheckpointError::OutboxUnavailable)?;
        connection
            .execute(
                "UPDATE g11_checkpoint_outbox SET publication_state='reconciliation_required', last_error_code='INTERRUPTED_PUBLICATION' WHERE publication_state='publishing'",
                [],
            )
            .map_err(|_| G11CheckpointError::OutboxUnavailable)?;
        connection
            .execute(
                "UPDATE g11_checkpoint_attempts SET outcome='reconciliation_required', error_code='INTERRUPTED_PUBLICATION' WHERE outcome='started' AND sequence IN (SELECT sequence FROM g11_checkpoint_outbox WHERE publication_state='reconciliation_required' AND last_error_code='INTERRUPTED_PUBLICATION')",
                [],
            )
            .map_err(|_| G11CheckpointError::OutboxUnavailable)?;

        Ok(Self {
            connection: Mutex::new(connection),
        })
    }

    pub fn queue(&self, checkpoint: &G11CheckpointEnvelope) -> Result<String, G11CheckpointError> {
        let bytes = checkpoint.canonical_signed_bytes()?;
        let digest = checkpoint.digest()?;
        let object_key = format!(
            "g11/checkpoints/{:020}/{}.jcs",
            checkpoint.sequence,
            digest.trim_start_matches("sha256:")
        );
        let sequence =
            i64::try_from(checkpoint.sequence).map_err(|_| G11CheckpointError::InvalidInput)?;
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| G11CheckpointError::OutboxUnavailable)?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| G11CheckpointError::OutboxUnavailable)?;
        let latest: Option<(i64, String, Vec<u8>)> = transaction
            .query_row(
                "SELECT sequence,checkpoint_digest,canonical_bytes FROM g11_checkpoint_outbox ORDER BY sequence DESC LIMIT 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(|_| G11CheckpointError::OutboxUnavailable)?;
        match latest {
            None => verify_checkpoint_continuity(None, checkpoint)?,
            Some((last_sequence, last_digest, previous_bytes)) => {
                if checkpoint.sequence != u64::try_from(last_sequence).unwrap_or(0) + 1
                    || checkpoint.previous_checkpoint_digest != last_digest
                {
                    return Err(G11CheckpointError::ChainDiscontinuity);
                }
                let previous: G11CheckpointEnvelope = serde_json::from_slice(&previous_bytes)
                    .map_err(|_| G11CheckpointError::ChainDiscontinuity)?;
                verify_checkpoint_continuity(Some(&previous), checkpoint)?;
            }
        }
        transaction.execute(
            "INSERT INTO g11_checkpoint_outbox(sequence,object_key,checkpoint_digest,canonical_bytes,published)
             VALUES(?1,?2,?3,?4,0)",
            params![sequence, object_key, digest, bytes],
        ).map_err(|_| G11CheckpointError::OutboxUnavailable)?;
        transaction
            .commit()
            .map_err(|_| G11CheckpointError::OutboxUnavailable)?;
        Ok(object_key)
    }

    pub fn publish_pending<D: ExternalCheckpointDestination, C: G11CheckpointClock>(
        &self,
        destination: &D,
        trust: &G11CheckpointTrustSnapshot,
        clock: &C,
    ) -> Result<usize, G11CheckpointError> {
        self.publish_pending_inner(destination, trust, clock, || Ok(()))
    }

    #[cfg(test)]
    pub(crate) fn publish_pending_with_interruption_hook<
        D: ExternalCheckpointDestination,
        C: G11CheckpointClock,
        F: FnMut() -> Result<(), G11CheckpointError>,
    >(
        &self,
        destination: &D,
        trust: &G11CheckpointTrustSnapshot,
        clock: &C,
        after_readback: F,
    ) -> Result<usize, G11CheckpointError> {
        self.publish_pending_inner(destination, trust, clock, after_readback)
    }

    fn publish_pending_inner<
        D: ExternalCheckpointDestination,
        C: G11CheckpointClock,
        F: FnMut() -> Result<(), G11CheckpointError>,
    >(
        &self,
        destination: &D,
        trust: &G11CheckpointTrustSnapshot,
        clock: &C,
        mut after_readback: F,
    ) -> Result<usize, G11CheckpointError> {
        let trusted_now = clock.now_unix_seconds()?;
        let pending: Vec<(i64, String, Vec<u8>)> = {
            let connection = self
                .connection
                .lock()
                .map_err(|_| G11CheckpointError::OutboxUnavailable)?;
            let mut statement = connection.prepare(
                "SELECT sequence,object_key,canonical_bytes FROM g11_checkpoint_outbox WHERE publication_state IN ('queued','retryable_failure') ORDER BY sequence"
            ).map_err(|_| G11CheckpointError::OutboxUnavailable)?;
            let rows = statement
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
                .map_err(|_| G11CheckpointError::OutboxUnavailable)?;
            rows.collect::<Result<Vec<_>, _>>()
                .map_err(|_| G11CheckpointError::OutboxUnavailable)?
        };
        let mut published = 0usize;
        for (sequence, object_key, bytes) in pending {
            let checkpoint: G11CheckpointEnvelope =
                serde_json::from_slice(&bytes).map_err(|_| G11CheckpointError::InvalidInput)?;
            if checkpoint.canonical_signed_bytes()? != bytes {
                return Err(G11CheckpointError::InvalidInput);
            }
            verify_g11_checkpoint(&checkpoint, trust, trusted_now)?;
            let attempt_id = {
                let mut connection = self
                    .connection
                    .lock()
                    .map_err(|_| G11CheckpointError::OutboxUnavailable)?;
                let transaction = connection
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .map_err(|_| G11CheckpointError::OutboxUnavailable)?;
                let changed = transaction.execute(
                    "UPDATE g11_checkpoint_outbox SET publication_state='publishing', attempt_count=attempt_count+1, last_error_code=NULL WHERE sequence=?1 AND object_key=?2 AND canonical_bytes=?3 AND publication_state IN ('queued','retryable_failure')",
                    params![sequence, object_key, bytes],
                ).map_err(|_| G11CheckpointError::OutboxUnavailable)?;
                if changed != 1 {
                    return Err(G11CheckpointError::OutboxUnavailable);
                }
                let attempt_number = transaction
                    .query_row(
                        "SELECT attempt_count FROM g11_checkpoint_outbox WHERE sequence=?1",
                        params![sequence],
                        |row| row.get::<_, i64>(0),
                    )
                    .map_err(|_| G11CheckpointError::OutboxUnavailable)?;
                transaction.execute(
                    "INSERT INTO g11_checkpoint_attempts(sequence,attempt_number,started_at,outcome) VALUES(?1,?2,?3,'started')",
                    params![
                        sequence,
                        attempt_number,
                        i64::try_from(trusted_now).map_err(|_| G11CheckpointError::InvalidInput)?
                    ],
                ).map_err(|_| G11CheckpointError::OutboxUnavailable)?;
                let attempt_id = transaction.last_insert_rowid();
                transaction
                    .commit()
                    .map_err(|_| G11CheckpointError::OutboxUnavailable)?;
                attempt_id
            };

            if let Err(error) = destination.put_immutable(&object_key, &bytes) {
                let (state, outcome, error_code) = match error {
                    G11CheckpointError::DestinationRetryable => (
                        "retryable_failure",
                        "retryable_failure",
                        "DESTINATION_RETRYABLE_NO_COMMIT",
                    ),
                    G11CheckpointError::DestinationPermanent => (
                        "permanent_failure",
                        "permanent_failure",
                        "DESTINATION_PERMANENT_NO_COMMIT",
                    ),
                    _ => (
                        "reconciliation_required",
                        "reconciliation_required",
                        "DESTINATION_PUT_OUTCOME_UNCERTAIN",
                    ),
                };
                self.finish_attempt(
                    sequence,
                    attempt_id,
                    state,
                    outcome,
                    error_code,
                    trusted_now,
                )?;
                return Err(error);
            }
            let stored = match destination.get(&object_key) {
                Ok(stored) => stored,
                Err(error) => {
                    self.finish_attempt(
                        sequence,
                        attempt_id,
                        "reconciliation_required",
                        "reconciliation_required",
                        "DESTINATION_READBACK_UNAVAILABLE",
                        trusted_now,
                    )?;
                    return Err(error);
                }
            };
            if stored != bytes {
                self.finish_attempt(
                    sequence,
                    attempt_id,
                    "reconciliation_required",
                    "reconciliation_required",
                    "DESTINATION_READBACK_MISMATCH",
                    trusted_now,
                )?;
                return Err(G11CheckpointError::ReadbackMismatch);
            }
            // The test hook models abrupt process loss after confirmed remote
            // readback but before the local acknowledgement transaction.
            after_readback()?;
            let mut connection = self
                .connection
                .lock()
                .map_err(|_| G11CheckpointError::OutboxUnavailable)?;
            let transaction = connection
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|_| G11CheckpointError::OutboxUnavailable)?;
            let changed = transaction.execute(
                "UPDATE g11_checkpoint_outbox SET published=1, publication_state='published', last_error_code=NULL WHERE sequence=?1 AND object_key=?2 AND canonical_bytes=?3 AND publication_state='publishing'",
                params![sequence, object_key, bytes],
            ).map_err(|_| G11CheckpointError::OutboxUnavailable)?;
            if changed != 1 {
                return Err(G11CheckpointError::OutboxUnavailable);
            }
            let attempt_changed = transaction.execute(
                "UPDATE g11_checkpoint_attempts SET completed_at=?1, outcome='published', error_code=NULL WHERE attempt_id=?2 AND outcome='started'",
                params![
                    i64::try_from(trusted_now).map_err(|_| G11CheckpointError::InvalidInput)?,
                    attempt_id
                ],
            ).map_err(|_| G11CheckpointError::OutboxUnavailable)?;
            if attempt_changed != 1 {
                return Err(G11CheckpointError::OutboxUnavailable);
            }
            transaction
                .commit()
                .map_err(|_| G11CheckpointError::OutboxUnavailable)?;
            published += 1;
        }
        Ok(published)
    }

    fn finish_attempt(
        &self,
        sequence: i64,
        attempt_id: i64,
        state: &str,
        outcome: &str,
        error_code: &str,
        now: u64,
    ) -> Result<(), G11CheckpointError> {
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| G11CheckpointError::OutboxUnavailable)?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| G11CheckpointError::OutboxUnavailable)?;
        let state_changed = transaction
            .execute(
                "UPDATE g11_checkpoint_outbox SET publication_state=?1, last_error_code=?2 WHERE sequence=?3 AND publication_state='publishing'",
                params![state, error_code, sequence],
            )
            .map_err(|_| G11CheckpointError::OutboxUnavailable)?;
        let attempt_changed = transaction
            .execute(
                "UPDATE g11_checkpoint_attempts SET completed_at=?1, outcome=?2, error_code=?3 WHERE attempt_id=?4 AND outcome='started'",
                params![
                    i64::try_from(now).map_err(|_| G11CheckpointError::InvalidInput)?,
                    outcome,
                    error_code,
                    attempt_id
                ],
            )
            .map_err(|_| G11CheckpointError::OutboxUnavailable)?;
        if state_changed != 1 || attempt_changed != 1 {
            return Err(G11CheckpointError::OutboxUnavailable);
        }
        transaction
            .commit()
            .map_err(|_| G11CheckpointError::OutboxUnavailable)?;
        Ok(())
    }

    /// Reconcile the durable local outbox against an independently supplied
    /// enumeration. This produces evidence only; it never repairs or deletes
    /// either side and never upgrades local publication state to assurance.
    pub fn reconcile<E: ExternalCheckpointEnumerator, C: G11CheckpointClock>(
        &self,
        enumerator: &E,
        trust: &G11CheckpointTrustSnapshot,
        clock: &C,
    ) -> Result<G11CheckpointReconciliationReport, G11CheckpointError> {
        let checked_at = clock.now_unix_seconds()?;
        let local: Vec<(u64, String, Vec<u8>)> = {
            let connection = self
                .connection
                .lock()
                .map_err(|_| G11CheckpointError::OutboxUnavailable)?;
            let mut statement = connection
                .prepare("SELECT sequence,object_key,canonical_bytes FROM g11_checkpoint_outbox ORDER BY sequence")
                .map_err(|_| G11CheckpointError::OutboxUnavailable)?;
            let rows = statement
                .query_map([], |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, Vec<u8>>(2)?,
                    ))
                })
                .map_err(|_| G11CheckpointError::OutboxUnavailable)?;
            rows.map(|row| {
                let (sequence, key, bytes) =
                    row.map_err(|_| G11CheckpointError::OutboxUnavailable)?;
                Ok((
                    u64::try_from(sequence).map_err(|_| G11CheckpointError::OutboxUnavailable)?,
                    key,
                    bytes,
                ))
            })
            .collect::<Result<Vec<_>, G11CheckpointError>>()?
        };
        let external = enumerator.enumerate()?;
        Ok(reconcile_checkpoint_records(
            &local,
            &external,
            trust,
            checked_at,
        ))
    }

    /// Return durable publication-attempt evidence in deterministic order.
    /// This is diagnostic evidence, not proof of external immutability.
    pub fn publication_attempts(
        &self,
    ) -> Result<Vec<G11CheckpointPublicationAttempt>, G11CheckpointError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| G11CheckpointError::OutboxUnavailable)?;
        let mut statement = connection
            .prepare(
                "SELECT a.sequence,o.object_key,o.checkpoint_digest,a.attempt_number,
                        a.started_at,a.completed_at,a.outcome,a.error_code
                 FROM g11_checkpoint_attempts a
                 JOIN g11_checkpoint_outbox o ON o.sequence=a.sequence
                 ORDER BY a.sequence,a.attempt_number",
            )
            .map_err(|_| G11CheckpointError::OutboxUnavailable)?;
        let rows = statement
            .query_map([], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, Option<i64>>(5)?,
                    row.get::<_, String>(6)?,
                    row.get::<_, Option<String>>(7)?,
                ))
            })
            .map_err(|_| G11CheckpointError::OutboxUnavailable)?;
        rows.map(|row| {
            let (
                sequence,
                object_key,
                checkpoint_digest,
                attempt_number,
                started_at,
                completed_at,
                outcome,
                error_code,
            ) = row.map_err(|_| G11CheckpointError::OutboxUnavailable)?;
            let outcome = match outcome.as_str() {
                "started" => G11CheckpointAttemptOutcome::Started,
                "published" => G11CheckpointAttemptOutcome::Published,
                "retryable_failure" => G11CheckpointAttemptOutcome::RetryableFailure,
                "permanent_failure" => G11CheckpointAttemptOutcome::PermanentFailure,
                "reconciliation_required" => {
                    G11CheckpointAttemptOutcome::ReconciliationRequired
                }
                _ => return Err(G11CheckpointError::OutboxUnavailable),
            };
            Ok(G11CheckpointPublicationAttempt {
                sequence: u64::try_from(sequence)
                    .map_err(|_| G11CheckpointError::OutboxUnavailable)?,
                object_key,
                checkpoint_digest,
                attempt_number: u64::try_from(attempt_number)
                    .map_err(|_| G11CheckpointError::OutboxUnavailable)?,
                started_at: u64::try_from(started_at)
                    .map_err(|_| G11CheckpointError::OutboxUnavailable)?,
                completed_at: completed_at
                    .map(u64::try_from)
                    .transpose()
                    .map_err(|_| G11CheckpointError::OutboxUnavailable)?,
                outcome,
                error_code,
            })
        })
        .collect()
    }

    pub fn pending_count(&self) -> Result<u64, G11CheckpointError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| G11CheckpointError::OutboxUnavailable)?;
        let count: i64 = connection
            .query_row(
                "SELECT COUNT(*) FROM g11_checkpoint_outbox WHERE published=0",
                [],
                |row| row.get(0),
            )
            .map_err(|_| G11CheckpointError::OutboxUnavailable)?;
        u64::try_from(count).map_err(|_| G11CheckpointError::OutboxUnavailable)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum G11CheckpointAttemptOutcome {
    Started,
    Published,
    RetryableFailure,
    PermanentFailure,
    ReconciliationRequired,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct G11CheckpointPublicationAttempt {
    pub sequence: u64,
    pub object_key: String,
    pub checkpoint_digest: String,
    pub attempt_number: u64,
    pub started_at: u64,
    pub completed_at: Option<u64>,
    pub outcome: G11CheckpointAttemptOutcome,
    pub error_code: Option<String>,
}

fn valid_digest(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    struct FixedClock(u64);
    impl G11CheckpointClock for FixedClock {
        fn now_unix_seconds(&self) -> Result<u64, G11CheckpointError> {
            Ok(self.0)
        }
    }

    struct MemoryDestination(Mutex<HashMap<String, Vec<u8>>>);
    impl ExternalCheckpointDestination for MemoryDestination {
        fn put_immutable(&self, key: &str, bytes: &[u8]) -> Result<(), G11CheckpointError> {
            let mut objects = self.0.lock().unwrap();
            match objects.get(key) {
                Some(existing) if existing != bytes => {
                    Err(G11CheckpointError::DestinationUnavailable)
                }
                Some(_) => Ok(()),
                None => {
                    objects.insert(key.into(), bytes.to_vec());
                    Ok(())
                }
            }
        }
        fn get(&self, key: &str) -> Result<Vec<u8>, G11CheckpointError> {
            self.0
                .lock()
                .unwrap()
                .get(key)
                .cloned()
                .ok_or(G11CheckpointError::DestinationUnavailable)
        }
    }

    fn checkpoint(
        key: &SigningKey,
        sequence: u64,
        first: u64,
        last: u64,
        previous: String,
        issued_at: u64,
    ) -> G11CheckpointEnvelope {
        let mut value = G11CheckpointEnvelope {
            profile_id: "IROKA-G11-AUDIT-CHECKPOINT".into(),
            profile_version: "0.1.0".into(),
            audit_authority: "audit-authority:test".into(),
            sink_id: "sink:test".into(),
            sequence,
            chain_algorithm: "SHA-256".into(),
            chain_head_digest: format!("sha256:{:064x}", sequence),
            first_event_sequence: first,
            last_event_sequence: last,
            last_event_id: format!("event:{last}"),
            previous_checkpoint_digest: previous,
            issued_at,
            signer_key_ref: "checkpoint-key:1".into(),
            signer_key_version: "v1".into(),
            database_generation: "db-generation:1".into(),
            signature: String::new(),
        };
        value.sign(key).unwrap();
        value
    }

    fn trust(key: &SigningKey) -> G11CheckpointTrustSnapshot {
        G11CheckpointTrustSnapshot::new(
            "checkpoint-trust:1",
            1_800_000_000,
            600,
            vec![G11CheckpointTrustedKey {
                key_ref: "checkpoint-key:1".into(),
                key_version: "v1".into(),
                public_key: key.verifying_key().to_bytes(),
                not_before: 1_799_999_000,
                not_after: 1_800_001_000,
                revoked: false,
            }],
        )
        .unwrap()
    }

    #[test]
    fn verifies_signed_checkpoint_and_detects_field_tampering() {
        let key = SigningKey::from_bytes(&[51u8; 32]);
        let cp = checkpoint(&key, 1, 1, 5, ZERO_DIGEST.into(), 1_800_000_001);
        assert_eq!(
            verify_g11_checkpoint(&cp, &trust(&key), 1_800_000_002),
            Ok(())
        );
        let mut changed = cp.clone();
        changed.last_event_id = "event:other".into();
        assert_eq!(
            verify_g11_checkpoint(&changed, &trust(&key), 1_800_000_002),
            Err(G11CheckpointError::InvalidSignature)
        );
    }

    #[test]
    fn detects_sequence_rollback_fork_and_chain_head_substitution() {
        let key = SigningKey::from_bytes(&[52u8; 32]);
        let first = checkpoint(&key, 1, 1, 5, ZERO_DIGEST.into(), 1_800_000_001);
        let second = checkpoint(&key, 2, 6, 9, first.digest().unwrap(), 1_800_000_002);
        assert_eq!(verify_checkpoint_continuity(None, &first), Ok(()));
        assert_eq!(verify_checkpoint_continuity(Some(&first), &second), Ok(()));
        let fork = checkpoint(&key, 2, 6, 9, ZERO_DIGEST.into(), 1_800_000_002);
        assert_eq!(
            verify_checkpoint_continuity(Some(&first), &fork),
            Err(G11CheckpointError::ChainDiscontinuity)
        );
    }

    #[test]
    fn rejects_unknown_checkpoint_fields_and_event_range_gaps() {
        let key = SigningKey::from_bytes(&[55u8; 32]);
        let first = checkpoint(&key, 1, 1, 5, ZERO_DIGEST.into(), 1_800_000_001);
        let mut value = serde_json::to_value(&first).unwrap();
        value
            .as_object_mut()
            .unwrap()
            .insert("unrecognized".into(), serde_json::Value::Bool(true));
        assert!(serde_json::from_value::<G11CheckpointEnvelope>(value).is_err());

        let gap = checkpoint(&key, 2, 7, 9, first.digest().unwrap(), 1_800_000_002);
        assert_eq!(
            verify_checkpoint_continuity(Some(&first), &gap),
            Err(G11CheckpointError::ChainDiscontinuity)
        );
    }

    #[test]
    fn durable_outbox_requires_external_readback_before_acknowledgment() {
        let key = SigningKey::from_bytes(&[53u8; 32]);
        let outbox = SqliteCheckpointOutbox::open_in_memory().unwrap();
        let cp = checkpoint(&key, 1, 1, 5, ZERO_DIGEST.into(), 1_800_000_001);
        outbox.queue(&cp).unwrap();
        assert_eq!(outbox.pending_count().unwrap(), 1);
        let destination = MemoryDestination(Mutex::new(HashMap::new()));
        assert_eq!(
            outbox.publish_pending(&destination, &trust(&key), &FixedClock(1_800_000_002)),
            Ok(1)
        );
        assert_eq!(outbox.pending_count().unwrap(), 0);
        {
            let connection = outbox.connection.lock().unwrap();
            let (state, attempts, outcome): (String, i64, String) = connection
                .query_row(
                    "SELECT o.publication_state,o.attempt_count,a.outcome FROM g11_checkpoint_outbox o JOIN g11_checkpoint_attempts a ON a.sequence=o.sequence WHERE o.sequence=1",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .unwrap();
            assert_eq!(state, "published");
            assert_eq!(attempts, 1);
            assert_eq!(outcome, "published");
        }
        let evidence = outbox.publication_attempts().unwrap();
        assert_eq!(evidence.len(), 1);
        assert_eq!(evidence[0].sequence, 1);
        assert_eq!(evidence[0].attempt_number, 1);
        assert_eq!(evidence[0].outcome, G11CheckpointAttemptOutcome::Published);
        assert_eq!(evidence[0].error_code, None);
        assert!(evidence[0].completed_at.is_some());
        assert_eq!(
            outbox.publish_pending(&destination, &trust(&key), &FixedClock(1_800_000_002)),
            Ok(0)
        );
    }

    struct UncertainDestination;

    impl ExternalCheckpointDestination for UncertainDestination {
        fn put_immutable(&self, _key: &str, _bytes: &[u8]) -> Result<(), G11CheckpointError> {
            Err(G11CheckpointError::DestinationUnavailable)
        }

        fn get(&self, _key: &str) -> Result<Vec<u8>, G11CheckpointError> {
            Err(G11CheckpointError::DestinationUnavailable)
        }
    }

    #[test]
    fn ambiguous_publication_failure_requires_reconciliation() {
        let key = SigningKey::from_bytes(&[56u8; 32]);
        let outbox = SqliteCheckpointOutbox::open_in_memory().unwrap();
        let cp = checkpoint(&key, 1, 1, 5, ZERO_DIGEST.into(), 1_800_000_001);
        outbox.queue(&cp).unwrap();

        assert_eq!(
            outbox.publish_pending(
                &UncertainDestination,
                &trust(&key),
                &FixedClock(1_800_000_002)
            ),
            Err(G11CheckpointError::DestinationUnavailable)
        );
        assert_eq!(outbox.pending_count().unwrap(), 1);

        let connection = outbox.connection.lock().unwrap();
        let (state, error_code, outcome): (String, String, String) = connection
            .query_row(
                "SELECT o.publication_state,o.last_error_code,a.outcome FROM g11_checkpoint_outbox o JOIN g11_checkpoint_attempts a ON a.sequence=o.sequence WHERE o.sequence=1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(state, "reconciliation_required");
        assert_eq!(error_code, "DESTINATION_PUT_OUTCOME_UNCERTAIN");
        assert_eq!(outcome, "reconciliation_required");
    }

    #[test]
    fn legacy_outbox_migration_preserves_published_marker() {
        let connection = Connection::open_in_memory().unwrap();
        connection
            .execute_batch(
                "CREATE TABLE g11_checkpoint_outbox(
                   sequence INTEGER PRIMARY KEY,
                   object_key TEXT NOT NULL UNIQUE,
                   checkpoint_digest TEXT NOT NULL UNIQUE,
                   canonical_bytes BLOB NOT NULL,
                   published INTEGER NOT NULL DEFAULT 0 CHECK(published IN (0,1))
                 );
                 INSERT INTO g11_checkpoint_outbox(
                   sequence,object_key,checkpoint_digest,canonical_bytes,published
                 ) VALUES(1,'legacy-key','legacy-digest',X'01',1);",
            )
            .unwrap();

        let outbox = SqliteCheckpointOutbox::from_connection(connection).unwrap();
        let connection = outbox.connection.lock().unwrap();
        let state: String = connection
            .query_row(
                "SELECT publication_state FROM g11_checkpoint_outbox WHERE sequence=1",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(state, "published");
    }

    #[test]
    fn startup_converts_interrupted_publication_to_reconciliation() {
        let connection = Connection::open_in_memory().unwrap();
        connection
            .execute_batch(
                "CREATE TABLE g11_checkpoint_outbox(
                   sequence INTEGER PRIMARY KEY,
                   object_key TEXT NOT NULL UNIQUE,
                   checkpoint_digest TEXT NOT NULL UNIQUE,
                   canonical_bytes BLOB NOT NULL,
                   published INTEGER NOT NULL DEFAULT 0 CHECK(published IN (0,1)),
                   publication_state TEXT NOT NULL DEFAULT 'queued',
                   attempt_count INTEGER NOT NULL DEFAULT 1,
                   last_error_code TEXT
                 );
                 INSERT INTO g11_checkpoint_outbox(
                   sequence,object_key,checkpoint_digest,canonical_bytes,published,
                   publication_state,attempt_count
                 ) VALUES(1,'key','digest',X'01',0,'publishing',1);",
            )
            .unwrap();

        let outbox = SqliteCheckpointOutbox::from_connection(connection).unwrap();
        let connection = outbox.connection.lock().unwrap();
        let (state, error_code): (String, String) = connection
            .query_row(
                "SELECT publication_state,last_error_code FROM g11_checkpoint_outbox WHERE sequence=1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(state, "reconciliation_required");
        assert_eq!(error_code, "INTERRUPTED_PUBLICATION");
    }

    #[test]
    fn rejects_revoked_checkpoint_key() {
        let key = SigningKey::from_bytes(&[54u8; 32]);
        let cp = checkpoint(&key, 1, 1, 1, ZERO_DIGEST.into(), 1_800_000_001);
        let revoked = G11CheckpointTrustSnapshot::new(
            "revoked",
            1_800_000_000,
            600,
            vec![G11CheckpointTrustedKey {
                key_ref: "checkpoint-key:1".into(),
                key_version: "v1".into(),
                public_key: key.verifying_key().to_bytes(),
                not_before: 1_799_999_000,
                not_after: 1_800_001_000,
                revoked: true,
            }],
        )
        .unwrap();
        assert_eq!(
            verify_g11_checkpoint(&cp, &revoked, 1_800_000_002),
            Err(G11CheckpointError::KeyNotTrusted)
        );
    }
}


/// One externally enumerated object. The key and bytes are treated as
/// untrusted evidence until canonical encoding, signature, trust and chain
/// checks have completed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalCheckpointRecord {
    pub object_key: String,
    pub bytes: Vec<u8>,
}

/// Separate from the write destination so read-only recovery can be granted
/// independently and implementations must expose a complete stable listing.
pub trait ExternalCheckpointEnumerator {
    fn enumerate(&self) -> Result<Vec<ExternalCheckpointRecord>, G11CheckpointError>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum G11CheckpointReconciliationFinding {
    MissingExternalRecord { sequence: u64, object_key: String },
    UnknownExternalRecord { sequence: u64, object_key: String },
    DuplicateExternalSequence { sequence: u64 },
    ConflictingExternalSequence { sequence: u64 },
    ReorderedExternalRecords { previous: u64, current: u64 },
    EnumerationGap { expected: u64, observed: u64 },
    InvalidExternalRecord { object_key: String },
    ExternalObjectKeyMismatch { sequence: u64, object_key: String },
    UntrustedExternalRecord { sequence: u64 },
    BrokenExternalChain { sequence: u64 },
    LocalExternalMismatch { sequence: u64 },
    LocalInvalidRecord { sequence: u64 },
    LocalTrustFailure { sequence: u64, error: G11CheckpointError },
    LocalDigestFailure { sequence: u64 },
    ExternalDigestFailure { sequence: u64 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct G11CheckpointReconciliationReport {
    pub checked_at: u64,
    pub trust_snapshot_version: String,
    pub local_record_count: usize,
    pub external_record_count: usize,
    pub findings: Vec<G11CheckpointReconciliationFinding>,
}

impl G11CheckpointReconciliationReport {
    pub fn is_consistent(&self) -> bool {
        self.findings.is_empty()
    }
}

fn reconcile_checkpoint_records(
    local: &[(u64, String, Vec<u8>)],
    external: &[ExternalCheckpointRecord],
    trust: &G11CheckpointTrustSnapshot,
    checked_at: u64,
) -> G11CheckpointReconciliationReport {
    let mut findings = Vec::new();
    let mut local_by_sequence = BTreeMap::new();
    let mut external_by_sequence: BTreeMap<u64, (String, Vec<u8>, G11CheckpointEnvelope)> =
        BTreeMap::new();

    for (sequence, object_key, bytes) in local {
        if local_by_sequence
            .insert(*sequence, (object_key.as_str(), bytes.as_slice()))
            .is_some()
        {
            findings.push(G11CheckpointReconciliationFinding::LocalExternalMismatch {
                sequence: *sequence,
            });
        }
        let checkpoint = match serde_json::from_slice::<G11CheckpointEnvelope>(bytes) {
            Ok(checkpoint) => checkpoint,
            Err(_) => {
                findings.push(G11CheckpointReconciliationFinding::LocalInvalidRecord {
                    sequence: *sequence,
                });
                continue;
            }
        };
        match checkpoint.canonical_signed_bytes() {
            Ok(canonical) if canonical == *bytes => {}
            _ => {
                findings.push(G11CheckpointReconciliationFinding::LocalInvalidRecord {
                    sequence: *sequence,
                });
                continue;
            }
        }
        if checkpoint.sequence != *sequence {
            findings.push(G11CheckpointReconciliationFinding::LocalInvalidRecord {
                sequence: *sequence,
            });
            continue;
        }
        match verify_g11_checkpoint(&checkpoint, trust, checked_at) {
            Ok(()) => {}
            Err(G11CheckpointError::InvalidInput) => {
                findings.push(G11CheckpointReconciliationFinding::LocalInvalidRecord {
                    sequence: *sequence,
                });
                continue;
            }
            Err(error) => {
                findings.push(G11CheckpointReconciliationFinding::LocalTrustFailure {
                    sequence: *sequence,
                    error,
                });
                continue;
            }
        }
        let digest = match checkpoint.digest() {
            Ok(digest) => digest,
            Err(_) => {
                findings.push(G11CheckpointReconciliationFinding::LocalDigestFailure {
                    sequence: *sequence,
                });
                continue;
            }
        };
        let expected_key = format!(
            "g11/checkpoints/{:020}/{}.jcs",
            sequence,
            digest.trim_start_matches("sha256:")
        );
        if expected_key != *object_key {
            findings.push(G11CheckpointReconciliationFinding::LocalExternalMismatch {
                sequence: *sequence,
            });
        }
    }

    let mut previous_observed = None;
    for record in external {
        let parsed = serde_json::from_slice::<G11CheckpointEnvelope>(&record.bytes);
        let checkpoint = match parsed {
            Ok(checkpoint)
                if checkpoint.canonical_signed_bytes().ok().as_deref()
                    == Some(record.bytes.as_slice()) =>
            {
                checkpoint
            }
            _ => {
                findings.push(
                    G11CheckpointReconciliationFinding::InvalidExternalRecord {
                        object_key: record.object_key.clone(),
                    },
                );
                continue;
            }
        };
        let sequence = checkpoint.sequence;
        if let Some(previous) = previous_observed {
            if sequence <= previous {
                findings.push(
                    G11CheckpointReconciliationFinding::ReorderedExternalRecords {
                        previous,
                        current: sequence,
                    },
                );
            }
        }
        previous_observed = Some(sequence);

        match verify_g11_checkpoint(&checkpoint, trust, checked_at) {
            Ok(()) => {}
            Err(G11CheckpointError::InvalidInput) => {
                findings.push(
                    G11CheckpointReconciliationFinding::InvalidExternalRecord {
                        object_key: record.object_key.clone(),
                    },
                );
                continue;
            }
            Err(_) => {
                findings.push(
                    G11CheckpointReconciliationFinding::UntrustedExternalRecord { sequence },
                );
                continue;
            }
        }
        let digest = match checkpoint.digest() {
            Ok(digest) => digest,
            Err(_) => {
                findings.push(
                    G11CheckpointReconciliationFinding::ExternalDigestFailure { sequence },
                );
                continue;
            }
        };
        let expected_key = format!(
            "g11/checkpoints/{:020}/{}.jcs",
            sequence,
            digest.trim_start_matches("sha256:")
        );
        if record.object_key != expected_key {
            findings.push(
                G11CheckpointReconciliationFinding::ExternalObjectKeyMismatch {
                    sequence,
                    object_key: record.object_key.clone(),
                },
            );
        }

        if let Some((existing_key, existing_bytes, _)) = external_by_sequence.get(&sequence) {
            if existing_bytes == &record.bytes && existing_key == &record.object_key {
                findings.push(
                    G11CheckpointReconciliationFinding::DuplicateExternalSequence { sequence },
                );
            } else {
                findings.push(
                    G11CheckpointReconciliationFinding::ConflictingExternalSequence { sequence },
                );
            }
            continue;
        }

        if let Some((local_key, local_bytes)) = local_by_sequence.get(&sequence) {
            if *local_key != record.object_key || *local_bytes != record.bytes.as_slice() {
                findings.push(
                    G11CheckpointReconciliationFinding::LocalExternalMismatch { sequence },
                );
            }
        } else {
            findings.push(G11CheckpointReconciliationFinding::UnknownExternalRecord {
                sequence,
                object_key: record.object_key.clone(),
            });
        }

        external_by_sequence.insert(
            sequence,
            (record.object_key.clone(), record.bytes.clone(), checkpoint),
        );
    }

    let mut previous: Option<G11CheckpointEnvelope> = None;
    let mut previous_sequence: Option<u64> = None;
    for (sequence, (_, _, checkpoint)) in &external_by_sequence {
        if let Some(previous_sequence) = previous_sequence {
            if previous_sequence.checked_add(1) != Some(*sequence) {
                findings.push(G11CheckpointReconciliationFinding::EnumerationGap {
                    expected: previous_sequence.saturating_add(1),
                    observed: *sequence,
                });
            }
        }
        previous_sequence = Some(*sequence);
        if verify_checkpoint_continuity(previous.as_ref(), checkpoint).is_err() {
            findings.push(G11CheckpointReconciliationFinding::BrokenExternalChain {
                sequence: *sequence,
            });
        }
        previous = Some(checkpoint.clone());
    }

    for (sequence, (object_key, _)) in &local_by_sequence {
        if !external_by_sequence.contains_key(sequence) {
            findings.push(G11CheckpointReconciliationFinding::MissingExternalRecord {
                sequence: *sequence,
                object_key: (*object_key).to_owned(),
            });
        }
    }

    G11CheckpointReconciliationReport {
        checked_at,
        trust_snapshot_version: trust.snapshot_version.clone(),
        local_record_count: local.len(),
        external_record_count: external.len(),
        findings,
    }
}


#[cfg(test)]
mod reconciliation_tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    fn test_checkpoint(
        key: &SigningKey,
        sequence: u64,
        first: u64,
        last: u64,
        previous: String,
        issued_at: u64,
    ) -> G11CheckpointEnvelope {
        let mut checkpoint = G11CheckpointEnvelope {
            profile_id: "IROKA-G11-AUDIT-CHECKPOINT".into(),
            profile_version: "0.1.0".into(),
            audit_authority: "audit-authority:test".into(),
            sink_id: "sink:test".into(),
            sequence,
            chain_algorithm: "SHA-256".into(),
            chain_head_digest: format!("sha256:{:064x}", sequence),
            first_event_sequence: first,
            last_event_sequence: last,
            last_event_id: format!("event:{last}"),
            previous_checkpoint_digest: previous,
            issued_at,
            signer_key_ref: "checkpoint-key:reconcile".into(),
            signer_key_version: "v1".into(),
            database_generation: "db-generation:reconcile".into(),
            signature: String::new(),
        };
        checkpoint.sign(key).unwrap();
        checkpoint
    }

    fn test_trust(key: &SigningKey) -> G11CheckpointTrustSnapshot {
        G11CheckpointTrustSnapshot::new(
            "reconciliation-trust-v1",
            1_800_000_000,
            600,
            vec![G11CheckpointTrustedKey {
                key_ref: "checkpoint-key:reconcile".into(),
                key_version: "v1".into(),
                public_key: key.verifying_key().to_bytes(),
                not_before: 1_799_999_000,
                not_after: 1_800_001_000,
                revoked: false,
            }],
        )
        .unwrap()
    }

    fn record(checkpoint: &G11CheckpointEnvelope) -> ExternalCheckpointRecord {
        ExternalCheckpointRecord {
            object_key: format!(
                "g11/checkpoints/{:020}/{}.jcs",
                checkpoint.sequence,
                checkpoint.digest().unwrap().trim_start_matches("sha256:")
            ),
            bytes: checkpoint.canonical_signed_bytes().unwrap(),
        }
    }

    fn local_record(checkpoint: &G11CheckpointEnvelope) -> (u64, String, Vec<u8>) {
        let external = record(checkpoint);
        (checkpoint.sequence, external.object_key, external.bytes)
    }

    #[test]
    fn reconciliation_accepts_complete_trusted_sequential_history() {
        let key = SigningKey::from_bytes(&[81u8; 32]);
        let first = test_checkpoint(&key, 1, 1, 4, ZERO_DIGEST.into(), 1_800_000_001);
        let second = test_checkpoint(
            &key,
            2,
            5,
            8,
            first.digest().unwrap(),
            1_800_000_002,
        );
        let local = vec![local_record(&first), local_record(&second)];
        let external = vec![record(&first), record(&second)];
        let report =
            reconcile_checkpoint_records(&local, &external, &test_trust(&key), 1_800_000_003);
        assert!(report.is_consistent(), "{:?}", report.findings);
        assert_eq!(report.local_record_count, 2);
        assert_eq!(report.external_record_count, 2);
    }

    #[test]
    fn reconciliation_detects_missing_unknown_duplicate_and_reordered_records() {
        let key = SigningKey::from_bytes(&[82u8; 32]);
        let first = test_checkpoint(&key, 1, 1, 4, ZERO_DIGEST.into(), 1_800_000_001);
        let second = test_checkpoint(
            &key,
            2,
            5,
            8,
            first.digest().unwrap(),
            1_800_000_002,
        );
        let third = test_checkpoint(
            &key,
            3,
            9,
            12,
            second.digest().unwrap(),
            1_800_000_003,
        );
        let local = vec![local_record(&first), local_record(&second)];
        let external = vec![record(&third), record(&first), record(&first)];
        let report =
            reconcile_checkpoint_records(&local, &external, &test_trust(&key), 1_800_000_004);
        assert!(report.findings.iter().any(|finding| matches!(
            finding,
            G11CheckpointReconciliationFinding::ReorderedExternalRecords { .. }
        )));
        assert!(report.findings.iter().any(|finding| matches!(
            finding,
            G11CheckpointReconciliationFinding::DuplicateExternalSequence { sequence: 1 }
        )));
        assert!(report.findings.iter().any(|finding| matches!(
            finding,
            G11CheckpointReconciliationFinding::UnknownExternalRecord { sequence: 3, .. }
        )));
        assert!(report.findings.iter().any(|finding| matches!(
            finding,
            G11CheckpointReconciliationFinding::MissingExternalRecord { sequence: 2, .. }
        )));
    }

    #[test]
    fn reconciliation_detects_conflicting_fork_invalid_bytes_and_untrusted_key() {
        let key = SigningKey::from_bytes(&[83u8; 32]);
        let first = test_checkpoint(&key, 1, 1, 4, ZERO_DIGEST.into(), 1_800_000_001);
        let mut fork = first.clone();
        fork.chain_head_digest = format!("sha256:{:064x}", 99);
        fork.sign(&key).unwrap();
        let mut invalid = record(&first);
        invalid.bytes[0] ^= 0x01;
        let external = vec![record(&first), record(&fork), invalid];
        let trusted_report = reconcile_checkpoint_records(
            &[],
            &external,
            &test_trust(&key),
            1_800_000_003,
        );
        assert!(trusted_report.findings.iter().any(|finding| matches!(
            finding,
            G11CheckpointReconciliationFinding::ConflictingExternalSequence { sequence: 1 }
        )));
        assert!(trusted_report.findings.iter().any(|finding| matches!(
            finding,
            G11CheckpointReconciliationFinding::InvalidExternalRecord { .. }
        )));

        let revoked = G11CheckpointTrustSnapshot::new(
            "revoked-reconciliation-trust",
            1_800_000_000,
            600,
            vec![G11CheckpointTrustedKey {
                key_ref: "checkpoint-key:reconcile".into(),
                key_version: "v1".into(),
                public_key: key.verifying_key().to_bytes(),
                not_before: 1_799_999_000,
                not_after: 1_800_001_000,
                revoked: true,
            }],
        )
        .unwrap();
        let revoked_report = reconcile_checkpoint_records(
            &[],
            &[record(&first)],
            &revoked,
            1_800_000_003,
        );
        assert!(revoked_report.findings.iter().any(|finding| matches!(
            finding,
            G11CheckpointReconciliationFinding::UntrustedExternalRecord { sequence: 1 }
        )));
    }
}


#[cfg(test)]
mod enumerator_contract_tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    struct StaticEnumerator(Vec<ExternalCheckpointRecord>);

    impl ExternalCheckpointEnumerator for StaticEnumerator {
        fn enumerate(&self) -> Result<Vec<ExternalCheckpointRecord>, G11CheckpointError> {
            Ok(self.0.clone())
        }
    }

    struct FixedReconciliationClock(u64);

    impl G11CheckpointClock for FixedReconciliationClock {
        fn now_unix_seconds(&self) -> Result<u64, G11CheckpointError> {
            Ok(self.0)
        }
    }

    #[test]
    fn outbox_reconciliation_uses_separate_read_only_enumerator() {
        let key = SigningKey::from_bytes(&[84u8; 32]);
        let mut checkpoint = G11CheckpointEnvelope {
            profile_id: "IROKA-G11-AUDIT-CHECKPOINT".into(),
            profile_version: "0.1.0".into(),
            audit_authority: "audit-authority:test".into(),
            sink_id: "sink:test".into(),
            sequence: 1,
            chain_algorithm: "SHA-256".into(),
            chain_head_digest: format!("sha256:{:064x}", 1),
            first_event_sequence: 1,
            last_event_sequence: 3,
            last_event_id: "event:3".into(),
            previous_checkpoint_digest: ZERO_DIGEST.into(),
            issued_at: 1_800_000_001,
            signer_key_ref: "checkpoint-key:enum".into(),
            signer_key_version: "v1".into(),
            database_generation: "db-generation:enum".into(),
            signature: String::new(),
        };
        checkpoint.sign(&key).unwrap();
        let bytes = checkpoint.canonical_signed_bytes().unwrap();
        let object_key = format!(
            "g11/checkpoints/{:020}/{}.jcs",
            checkpoint.sequence,
            checkpoint.digest().unwrap().trim_start_matches("sha256:")
        );
        let outbox = SqliteCheckpointOutbox::open_in_memory().unwrap();
        outbox.queue(&checkpoint).unwrap();
        let trust = G11CheckpointTrustSnapshot::new(
            "enum-trust-v1",
            1_800_000_000,
            600,
            vec![G11CheckpointTrustedKey {
                key_ref: "checkpoint-key:enum".into(),
                key_version: "v1".into(),
                public_key: key.verifying_key().to_bytes(),
                not_before: 1_799_999_000,
                not_after: 1_800_001_000,
                revoked: false,
            }],
        )
        .unwrap();

        let report = outbox
            .reconcile(
                &StaticEnumerator(vec![ExternalCheckpointRecord { object_key, bytes }]),
                &trust,
                &FixedReconciliationClock(1_800_000_002),
            )
            .unwrap();
        assert!(report.is_consistent(), "{:?}", report.findings);
    }
}


#[cfg(test)]
mod publication_interruption_tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use std::collections::HashMap;

    struct TestClock(u64);

    impl G11CheckpointClock for TestClock {
        fn now_unix_seconds(&self) -> Result<u64, G11CheckpointError> {
            Ok(self.0)
        }
    }

    struct PutThenReadFailure(Mutex<HashMap<String, Vec<u8>>>);

    impl ExternalCheckpointDestination for PutThenReadFailure {
        fn put_immutable(&self, key: &str, bytes: &[u8]) -> Result<(), G11CheckpointError> {
            self.0.lock().unwrap().insert(key.into(), bytes.to_vec());
            Ok(())
        }

        fn get(&self, _key: &str) -> Result<Vec<u8>, G11CheckpointError> {
            Err(G11CheckpointError::DestinationUnavailable)
        }
    }

    struct PutThenCorruptReadback(Mutex<HashMap<String, Vec<u8>>>);

    impl ExternalCheckpointDestination for PutThenCorruptReadback {
        fn put_immutable(&self, key: &str, bytes: &[u8]) -> Result<(), G11CheckpointError> {
            self.0.lock().unwrap().insert(key.into(), bytes.to_vec());
            Ok(())
        }

        fn get(&self, key: &str) -> Result<Vec<u8>, G11CheckpointError> {
            let mut bytes = self
                .0
                .lock()
                .unwrap()
                .get(key)
                .cloned()
                .ok_or(G11CheckpointError::DestinationUnavailable)?;
            if let Some(first) = bytes.first_mut() {
                *first ^= 0x01;
            }
            Ok(bytes)
        }
    }

    fn signed_checkpoint(key: &SigningKey) -> G11CheckpointEnvelope {
        let mut checkpoint = G11CheckpointEnvelope {
            profile_id: "IROKA-G11-AUDIT-CHECKPOINT".into(),
            profile_version: "0.1.0".into(),
            audit_authority: "audit-authority:interruption".into(),
            sink_id: "sink:interruption".into(),
            sequence: 1,
            chain_algorithm: "SHA-256".into(),
            chain_head_digest: format!("sha256:{:064x}", 1),
            first_event_sequence: 1,
            last_event_sequence: 2,
            last_event_id: "event:2".into(),
            previous_checkpoint_digest: ZERO_DIGEST.into(),
            issued_at: 1_800_000_001,
            signer_key_ref: "checkpoint-key:interruption".into(),
            signer_key_version: "v1".into(),
            database_generation: "db-generation:interruption".into(),
            signature: String::new(),
        };
        checkpoint.sign(key).unwrap();
        checkpoint
    }

    fn trusted_key(key: &SigningKey) -> G11CheckpointTrustSnapshot {
        G11CheckpointTrustSnapshot::new(
            "interruption-trust-v1",
            1_800_000_000,
            600,
            vec![G11CheckpointTrustedKey {
                key_ref: "checkpoint-key:interruption".into(),
                key_version: "v1".into(),
                public_key: key.verifying_key().to_bytes(),
                not_before: 1_799_999_000,
                not_after: 1_800_001_000,
                revoked: false,
            }],
        )
        .unwrap()
    }

    fn assert_reconciliation_required(outbox: &SqliteCheckpointOutbox, expected: &str) {
        let connection = outbox.connection.lock().unwrap();
        let (state, error): (String, String) = connection
            .query_row(
                "SELECT publication_state,last_error_code FROM g11_checkpoint_outbox WHERE sequence=1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(state, "reconciliation_required");
        assert_eq!(error, expected);
    }

    #[test]
    fn successful_write_without_readback_never_acknowledges_publication() {
        let key = SigningKey::from_bytes(&[85u8; 32]);
        let outbox = SqliteCheckpointOutbox::open_in_memory().unwrap();
        outbox.queue(&signed_checkpoint(&key)).unwrap();
        let destination = PutThenReadFailure(Mutex::new(HashMap::new()));
        assert_eq!(
            outbox.publish_pending(
                &destination,
                &trusted_key(&key),
                &TestClock(1_800_000_002)
            ),
            Err(G11CheckpointError::DestinationUnavailable)
        );
        assert_eq!(outbox.pending_count().unwrap(), 1);
        assert_reconciliation_required(&outbox, "DESTINATION_READBACK_UNAVAILABLE");
    }

    #[test]
    fn mismatched_readback_never_acknowledges_publication() {
        let key = SigningKey::from_bytes(&[86u8; 32]);
        let outbox = SqliteCheckpointOutbox::open_in_memory().unwrap();
        outbox.queue(&signed_checkpoint(&key)).unwrap();
        let destination = PutThenCorruptReadback(Mutex::new(HashMap::new()));
        assert_eq!(
            outbox.publish_pending(
                &destination,
                &trusted_key(&key),
                &TestClock(1_800_000_002)
            ),
            Err(G11CheckpointError::ReadbackMismatch)
        );
        assert_eq!(outbox.pending_count().unwrap(), 1);
        assert_reconciliation_required(&outbox, "DESTINATION_READBACK_MISMATCH");
    }
    #[test]
    fn reconciliation_distinguishes_local_corruption_from_stale_trust() {
        let key = SigningKey::from_bytes(&[84u8; 32]);
        let checkpoint = test_checkpoint(
            &key,
            1,
            1,
            4,
            ZERO_DIGEST.into(),
            1_800_000_001,
        );
        let valid_local = local_record(&checkpoint);
        let corrupt_local = vec![(
            1,
            valid_local.1.clone(),
            b"not-canonical-checkpoint-json".to_vec(),
        )];
        let corrupt_report = reconcile_checkpoint_records(
            &corrupt_local,
            &[],
            &test_trust(&key),
            1_800_000_003,
        );
        assert!(corrupt_report.findings.iter().any(|finding| matches!(
            finding,
            G11CheckpointReconciliationFinding::LocalInvalidRecord { sequence: 1 }
        )));

        let mut invalid_semantics = checkpoint.clone();
        invalid_semantics.profile_id = "unrecognized-profile".into();
        let invalid_bytes = invalid_semantics.canonical_signed_bytes().unwrap();
        let invalid_semantic_report = reconcile_checkpoint_records(
            &[(1, valid_local.1.clone(), invalid_bytes)],
            &[],
            &test_trust(&key),
            1_800_000_003,
        );
        assert!(invalid_semantic_report.findings.iter().any(|finding| matches!(
            finding,
            G11CheckpointReconciliationFinding::LocalInvalidRecord { sequence: 1 }
        )));

        let stale_report = reconcile_checkpoint_records(
            &[valid_local],
            &[],
            &test_trust(&key),
            1_800_000_700,
        );
        assert!(stale_report.findings.iter().any(|finding| matches!(
            finding,
            G11CheckpointReconciliationFinding::LocalTrustFailure {
                sequence: 1,
                error: G11CheckpointError::StaleTrustSnapshot,
            }
        )));
    }

}
