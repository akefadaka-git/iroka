//! Deterministic C6 conformance tests for Profile C restart, trust,
//! enumeration integrity, conflicting histories and idempotent retry.
//! All destinations and enumerators here are test fixtures, never production anchors.

use crate::{
    ExternalCheckpointDestination, ExternalCheckpointEnumerator, ExternalCheckpointRecord,
    G11CheckpointAttemptOutcome, G11CheckpointClock, G11CheckpointEnvelope, G11CheckpointError,
    G11CheckpointReconciliationFinding, G11CheckpointTrustSnapshot, G11CheckpointTrustedKey,
    SqliteCheckpointOutbox,
};
use ed25519_dalek::SigningKey;
use std::{collections::HashMap, fs, sync::Mutex};

const ZERO: &str =
    "sha256:0000000000000000000000000000000000000000000000000000000000000000";
const NOW: u64 = 1_800_000_100;

struct FixedClock(u64);
impl G11CheckpointClock for FixedClock {
    fn now_unix_seconds(&self) -> Result<u64, G11CheckpointError> {
        Ok(self.0)
    }
}

fn checkpoint(
    key: &SigningKey,
    sequence: u64,
    previous: String,
    issued_at: u64,
    head: u64,
) -> G11CheckpointEnvelope {
    let mut value = G11CheckpointEnvelope {
        profile_id: "IROKA-G11-AUDIT-CHECKPOINT".into(),
        profile_version: "0.1.0".into(),
        audit_authority: "audit-authority:c6-test".into(),
        sink_id: "sink:c6-test".into(),
        sequence,
        chain_algorithm: "SHA-256".into(),
        chain_head_digest: format!("sha256:{head:064x}"),
        first_event_sequence: (sequence - 1) * 4 + 1,
        last_event_sequence: sequence * 4,
        last_event_id: format!("event:{}", sequence * 4),
        previous_checkpoint_digest: previous,
        issued_at,
        signer_key_ref: "checkpoint-key:c6-test".into(),
        signer_key_version: "v1".into(),
        database_generation: "db-generation:c6-test".into(),
        signature: String::new(),
    };
    value.sign(key).unwrap();
    value
}

fn trusted(key: &SigningKey, issued_at: u64, max_age: u64) -> G11CheckpointTrustSnapshot {
    G11CheckpointTrustSnapshot::new(
        "c6-trust-snapshot",
        issued_at,
        max_age,
        vec![G11CheckpointTrustedKey {
            key_ref: "checkpoint-key:c6-test".into(),
            key_version: "v1".into(),
            public_key: key.verifying_key().to_bytes(),
            not_before: 1_799_000_000,
            not_after: 1_801_000_000,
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

struct StaticEnumerator(Vec<ExternalCheckpointRecord>);
impl ExternalCheckpointEnumerator for StaticEnumerator {
    fn enumerate(&self) -> Result<Vec<ExternalCheckpointRecord>, G11CheckpointError> {
        Ok(self.0.clone())
    }
}

#[derive(Default)]
struct IdempotentDestination {
    objects: Mutex<HashMap<String, Vec<u8>>>,
    puts: Mutex<Vec<(String, Vec<u8>)>>,
    fail_once: Mutex<bool>,
}
impl ExternalCheckpointDestination for IdempotentDestination {
    fn put_immutable(&self, key: &str, bytes: &[u8]) -> Result<(), G11CheckpointError> {
        self.puts.lock().unwrap().push((key.into(), bytes.to_vec()));
        let mut fail_once = self.fail_once.lock().unwrap();
        if !*fail_once {
            *fail_once = true;
            return Err(G11CheckpointError::DestinationRetryable);
        }
        let mut objects = self.objects.lock().unwrap();
        match objects.get(key) {
            Some(existing) if existing != bytes => Err(G11CheckpointError::DestinationPermanent),
            Some(_) => Ok(()),
            None => {
                objects.insert(key.into(), bytes.to_vec());
                Ok(())
            }
        }
    }

    fn get(&self, key: &str) -> Result<Vec<u8>, G11CheckpointError> {
        self.objects
            .lock()
            .unwrap()
            .get(key)
            .cloned()
            .ok_or(G11CheckpointError::DestinationUnavailable)
    }
}

#[test]
fn retryable_no_commit_retries_same_key_and_bytes_idempotently() {
    let key = SigningKey::from_bytes(&[91u8; 32]);
    let cp = checkpoint(&key, 1, ZERO.into(), NOW - 1, 1);
    let outbox = SqliteCheckpointOutbox::open_in_memory().unwrap();
    let object_key = outbox.queue(&cp).unwrap();
    let destination = IdempotentDestination::default();

    assert_eq!(
        outbox.publish_pending(&destination, &trusted(&key, NOW - 2, 600), &FixedClock(NOW)),
        Err(G11CheckpointError::DestinationRetryable)
    );
    assert_eq!(outbox.pending_count().unwrap(), 1);
    let first_attempt = outbox.publication_attempts().unwrap();
    assert_eq!(first_attempt.len(), 1);
    assert_eq!(first_attempt[0].outcome, G11CheckpointAttemptOutcome::RetryableFailure);

    assert_eq!(
        outbox.publish_pending(&destination, &trusted(&key, NOW - 2, 600), &FixedClock(NOW + 1)),
        Ok(1)
    );
    assert_eq!(outbox.pending_count().unwrap(), 0);
    assert_eq!(
        outbox.publish_pending(&destination, &trusted(&key, NOW - 2, 600), &FixedClock(NOW + 2)),
        Ok(0)
    );

    let puts = destination.puts.lock().unwrap();
    assert_eq!(puts.len(), 2);
    assert_eq!(puts[0], puts[1]);
    assert_eq!(puts[0].0, object_key);
    assert_eq!(puts[0].1, cp.canonical_signed_bytes().unwrap());
    assert_eq!(destination.objects.lock().unwrap().len(), 1);

    let attempts = outbox.publication_attempts().unwrap();
    assert_eq!(attempts.len(), 2);
    assert_eq!(attempts[0].attempt_number, 1);
    assert_eq!(attempts[0].outcome, G11CheckpointAttemptOutcome::RetryableFailure);
    assert_eq!(attempts[1].attempt_number, 2);
    assert_eq!(attempts[1].outcome, G11CheckpointAttemptOutcome::Published);
}

#[test]
fn stale_trust_snapshot_is_reported_and_never_accepts_external_history() {
    let key = SigningKey::from_bytes(&[92u8; 32]);
    let cp = checkpoint(&key, 1, ZERO.into(), NOW - 1, 1);
    let outbox = SqliteCheckpointOutbox::open_in_memory().unwrap();
    outbox.queue(&cp).unwrap();

    let report = outbox
        .reconcile(
            &StaticEnumerator(vec![record(&cp)]),
            &trusted(&key, NOW - 10_000, 10),
            &FixedClock(NOW),
        )
        .unwrap();
    assert!(!report.is_consistent());
    assert!(report.findings.iter().any(|finding| matches!(
        finding,
        G11CheckpointReconciliationFinding::UntrustedExternalRecord { sequence: 1 }
    )));
}

#[test]
fn enumeration_gap_is_explicit_even_when_signed_chain_points_to_omitted_record() {
    let key = SigningKey::from_bytes(&[93u8; 32]);
    let first = checkpoint(&key, 1, ZERO.into(), NOW - 3, 1);
    let second = checkpoint(&key, 2, first.digest().unwrap(), NOW - 2, 2);
    let third = checkpoint(&key, 3, second.digest().unwrap(), NOW - 1, 3);
    let outbox = SqliteCheckpointOutbox::open_in_memory().unwrap();
    outbox.queue(&first).unwrap();
    outbox.queue(&second).unwrap();
    outbox.queue(&third).unwrap();

    let report = outbox
        .reconcile(
            &StaticEnumerator(vec![record(&first), record(&third)]),
            &trusted(&key, NOW - 4, 600),
            &FixedClock(NOW),
        )
        .unwrap();
    assert!(report.findings.iter().any(|finding| matches!(
        finding,
        G11CheckpointReconciliationFinding::EnumerationGap { expected: 2, observed: 3 }
    )));
    assert!(report.findings.iter().any(|finding| matches!(
        finding,
        G11CheckpointReconciliationFinding::MissingExternalRecord { sequence: 2, .. }
    )));
}

#[test]
fn conflicting_external_histories_are_rejected_for_the_same_sequence() {
    let key = SigningKey::from_bytes(&[94u8; 32]);
    let canonical = checkpoint(&key, 1, ZERO.into(), NOW - 2, 1);
    let conflicting = checkpoint(&key, 1, ZERO.into(), NOW - 2, 999);
    let outbox = SqliteCheckpointOutbox::open_in_memory().unwrap();
    outbox.queue(&canonical).unwrap();

    let report = outbox
        .reconcile(
            &StaticEnumerator(vec![record(&canonical), record(&conflicting)]),
            &trusted(&key, NOW - 3, 600),
            &FixedClock(NOW),
        )
        .unwrap();
    assert!(report.findings.iter().any(|finding| matches!(
        finding,
        G11CheckpointReconciliationFinding::ConflictingExternalSequence { sequence: 1 }
    )));
    assert!(!report.is_consistent());
}

#[test]
fn restart_after_remote_put_before_local_ack_recovers_as_reconciliation_required() {
    let key = SigningKey::from_bytes(&[95u8; 32]);
    let cp = checkpoint(&key, 1, ZERO.into(), NOW - 1, 1);
    let mut path = std::env::temp_dir();
    path.push(format!("iroka-g11-c6-restart-{}.sqlite", std::process::id()));
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(path.with_extension("sqlite-wal"));
    let _ = fs::remove_file(path.with_extension("sqlite-shm"));

    let outbox = SqliteCheckpointOutbox::open(&path).unwrap();
    outbox.queue(&cp).unwrap();
    // This fixture succeeds on its first put and retains the exact remote bytes.
    let destination = IdempotentDestination {
        fail_once: Mutex::new(true),
        ..IdempotentDestination::default()
    };

    // Exercise the real publication method through immutable put and exact
    // readback. The injected interruption happens at the production boundary
    // immediately before the local acknowledgement transaction.
    assert_eq!(
        outbox.publish_pending_with_interruption_hook(
            &destination,
            &trusted(&key, NOW - 2, 600),
            &FixedClock(NOW),
            || Err(G11CheckpointError::OutboxUnavailable),
        ),
        Err(G11CheckpointError::OutboxUnavailable)
    );
    {
        let puts = destination.puts.lock().unwrap();
        assert_eq!(puts.len(), 1);
        assert_eq!(puts[0].0, outbox_key(&cp));
        assert_eq!(puts[0].1, cp.canonical_signed_bytes().unwrap());
    }
    assert_eq!(destination.objects.lock().unwrap().len(), 1);
    assert_eq!(outbox.pending_count().unwrap(), 1);
    drop(outbox);

    // Reopening performs the actual startup recovery of the durable publishing
    // state and in-flight attempt created by publish_pending_inner.
    let recovered = SqliteCheckpointOutbox::open(&path).unwrap();
    let attempts = recovered.publication_attempts().unwrap();
    assert_eq!(attempts.len(), 1);
    assert_eq!(
        attempts[0].outcome,
        G11CheckpointAttemptOutcome::ReconciliationRequired
    );
    assert_eq!(attempts[0].completed_at, None);

    let remote_key = outbox_key(&cp);
    let remote_bytes = destination
        .objects
        .lock()
        .unwrap()
        .get(&remote_key)
        .cloned()
        .expect("successful put must retain the remote object");
    let remote = ExternalCheckpointRecord {
        object_key: remote_key,
        bytes: remote_bytes,
    };
    let report = recovered
        .reconcile(
            &StaticEnumerator(vec![remote]),
            &trusted(&key, NOW - 2, 600),
            &FixedClock(NOW),
        )
        .unwrap();
    assert!(report.is_consistent(), "{:?}", report.findings);
    // Reconciliation is evidence only: it does not silently mark local state published.
    assert_eq!(recovered.pending_count().unwrap(), 1);

    drop(recovered);
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(path.with_extension("sqlite-wal"));
    let _ = fs::remove_file(path.with_extension("sqlite-shm"));
}

fn outbox_key(checkpoint: &G11CheckpointEnvelope) -> String {
    format!(
        "g11/checkpoints/{:020}/{}.jcs",
        checkpoint.sequence,
        checkpoint.digest().unwrap().trim_start_matches("sha256:")
    )
}
