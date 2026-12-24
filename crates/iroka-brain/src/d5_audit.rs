//! D5's sealed durable audit adapter.
//!
//! Local audit events are stored in the Kernel's append-only SQLite hash chain.
//! Before a D5 invocation can proceed, the current chain head must also be
//! externally anchored and verified by the owner-governed G11 checkpoint service.

use iroka_kernel::{
    AuditError, AuditEvent, AuditSink, AuditStoreError, SqliteAuditSink, TrustedTimeObservation,
};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum D5AuditSinkError {
    Unavailable,
    IntegrityFailure,
    Rejected,
}

/// Owner-governed external G11 checkpoint service.
///
/// Implementations must durably anchor the exact sequence and head hash,
/// including the empty-chain genesis state (sequence 0 and zero hash); verify
/// the signed checkpoint against the G11 trust root; enforce monotonicity,
/// anti-replay and revocation; and fail closed when trusted time or the
/// checkpoint service is unavailable. Repeated checks for the same head must
/// be idempotent. The returned reference identifies the durable checkpoint.
pub trait G11CheckpointVerifier: Send + Sync {
    fn anchor_and_verify(
        &self,
        sequence: u64,
        head_hash: &[u8; 32],
        time: &TrustedTimeObservation,
    ) -> Result<String, D5AuditSinkError>;
}

mod sealed {
    pub trait Sealed {}
}

/// Only the checkpointed SQLite adapter can satisfy the D5 audit requirement.
#[allow(private_bounds)]
pub trait D5DurableAuditSink: AuditSink + Send + Sync + sealed::Sealed {
    fn ensure_integrity(
        &self,
        time: &TrustedTimeObservation,
    ) -> Result<(), D5AuditSinkError>;
}

pub struct CheckpointedSqliteAuditSink<C> {
    local: SqliteAuditSink,
    checkpoint: C,
}

impl<C: G11CheckpointVerifier> CheckpointedSqliteAuditSink<C> {
    /// Open a persistent, permission-restricted SQLite audit chain.
    pub fn open(path: impl AsRef<Path>, checkpoint: C) -> Result<Self, D5AuditSinkError> {
        let local = SqliteAuditSink::open(path).map_err(map_store_error)?;
        Ok(Self { local, checkpoint })
    }
}

impl<C: G11CheckpointVerifier> sealed::Sealed for CheckpointedSqliteAuditSink<C> {}

impl<C: G11CheckpointVerifier> AuditSink for CheckpointedSqliteAuditSink<C> {
    fn append(&self, event: &AuditEvent) -> Result<(), AuditError> {
        self.local.append(event)
    }
}

impl<C: G11CheckpointVerifier> D5DurableAuditSink for CheckpointedSqliteAuditSink<C> {
    fn ensure_integrity(
        &self,
        time: &TrustedTimeObservation,
    ) -> Result<(), D5AuditSinkError> {
        if !time.is_fresh() {
            return Err(D5AuditSinkError::Unavailable);
        }
        self.local.verify_integrity().map_err(map_store_error)?;
        let (sequence, head_hash) = self.local.head().map_err(map_store_error)?;
        let checkpoint_ref = self
            .checkpoint
            .anchor_and_verify(sequence, &head_hash, time)?;
        if checkpoint_ref.trim().is_empty() || checkpoint_ref.len() > 256 {
            return Err(D5AuditSinkError::IntegrityFailure);
        }
        Ok(())
    }
}

fn map_store_error(error: AuditStoreError) -> D5AuditSinkError {
    match error {
        AuditStoreError::Unavailable => D5AuditSinkError::Unavailable,
        AuditStoreError::IntegrityFailure => D5AuditSinkError::IntegrityFailure,
        AuditStoreError::Rejected => D5AuditSinkError::Rejected,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iroka_kernel::DecisionCode;
    use std::{
        sync::atomic::{AtomicBool, Ordering},
        time::{SystemTime, UNIX_EPOCH},
    };

    struct TestCheckpoint {
        fail: AtomicBool,
    }

    impl G11CheckpointVerifier for TestCheckpoint {
        fn anchor_and_verify(
            &self,
            sequence: u64,
            head_hash: &[u8; 32],
            _time: &TrustedTimeObservation,
        ) -> Result<String, D5AuditSinkError> {
            if self.fail.load(Ordering::SeqCst) {
                return Err(D5AuditSinkError::Unavailable);
            }
            if (sequence == 0 && head_hash.iter().any(|byte| *byte != 0))
                || (sequence > 0 && head_hash.iter().all(|byte| *byte == 0))
            {
                return Err(D5AuditSinkError::IntegrityFailure);
            }
            Ok(format!("test-checkpoint-{}", sequence))
        }
    }

    fn temp_path() -> std::path::PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock after epoch")
            .as_nanos();
        std::env::temp_dir().join(format!(
            "iroka-d5-audit-{}-{}.sqlite",
            std::process::id(),
            nonce
        ))
    }

    fn event() -> AuditEvent {
        AuditEvent::new(
            "d5-event-1",
            "d5-correlation-1",
            "principal-1",
            "brain.neural_adapter.invoke",
            "adapter:inga-neural-adapter@1.0.0/circuit:inga-fixed-point-v1",
            "policy-v1",
            DecisionCode::Deny,
            1_800_000_000,
        )
    }

    fn cleanup(path: &Path) {
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_file(path.with_extension("sqlite-wal"));
        let _ = std::fs::remove_file(path.with_extension("sqlite-shm"));
    }

    #[test]
    fn checkpointed_sqlite_sink_verifies_local_chain_and_external_head() {
        let path = temp_path();
        let sink = CheckpointedSqliteAuditSink::open(
            &path,
            TestCheckpoint {
                fail: AtomicBool::new(false),
            },
        )
        .unwrap();
        assert_eq!(
            sink.ensure_integrity(&iroka_kernel::TrustedClock::observe().unwrap()),
            Ok(())
        );
        sink.append(&event()).unwrap();
        assert_eq!(
            sink.ensure_integrity(&iroka_kernel::TrustedClock::observe().unwrap()),
            Ok(())
        );
        drop(sink);
        cleanup(&path);
    }

    #[test]
    fn unavailable_external_checkpoint_blocks_d5_audit_readiness() {
        let path = temp_path();
        let sink = CheckpointedSqliteAuditSink::open(
            &path,
            TestCheckpoint {
                fail: AtomicBool::new(true),
            },
        )
        .unwrap();
        sink.append(&event()).unwrap();
        assert_eq!(
            sink.ensure_integrity(&iroka_kernel::TrustedClock::observe().unwrap()),
            Err(D5AuditSinkError::Unavailable)
        );
        drop(sink);
        cleanup(&path);
    }
}
