//! Durable outbox delivery workers for G11 audit and G05 deletion jobs.
//!
//! Both workers acknowledge only after the downstream authority confirms
//! durable acceptance. Replays use stable event IDs and idempotency keys.

use crate::memory_boundary::{
    deliver_audit_event, BoundaryError, DeletionWorkKind, EncryptedMemoryRepository,
    MemoryDerivativeDeletionAuthority, MemoryKeyLifecycleAuthority,
};
use iroka_kernel::MemoryLifecycleAuditSink;

pub fn drain_g11_audit_outbox<R, S>(
    repository: &R,
    sink: &S,
    limit: u32,
) -> Result<usize, BoundaryError>
where
    R: EncryptedMemoryRepository,
    S: MemoryLifecycleAuditSink,
{
    let events = repository.pending_audit_events(limit)?;
    let mut delivered = 0;
    for event in events {
        deliver_audit_event(sink, &event)?;
        repository.acknowledge_audit_event(&event.event_id)?;
        delivered += 1;
    }
    Ok(delivered)
}

pub fn drain_derivative_deletion_outbox<R, D, K>(
    repository: &R,
    derivatives: &D,
    keys: &K,
    limit: u32,
) -> Result<usize, BoundaryError>
where
    R: EncryptedMemoryRepository,
    D: MemoryDerivativeDeletionAuthority,
    K: MemoryKeyLifecycleAuthority,
{
    let jobs = repository.pending_derivative_deletions(limit)?;
    let mut completed = 0;
    for job in jobs {
        match job.kind {
            DeletionWorkKind::Derivative => {
                derivatives.delete_derivative(
                    &job.target,
                    &job.artifact_ref,
                    &job.idempotency_key,
                )?;
            }
            DeletionWorkKind::RecordKey => {
                let key_id = job.key_id.as_deref().ok_or(BoundaryError::IntegrityFailure)?;
                keys.destroy_record_key(
                    key_id,
                    &job.memory_id,
                    &job.tenant_ref,
                    &job.subject_ref,
                )?;
            }
        }
        repository.acknowledge_derivative_deletion(&job.deletion_id)?;
        completed += 1;
    }
    Ok(completed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory_boundary::{
        Classification, EncryptedPayload, MemoryClass, MemoryLifecycleState,
        MemoryRecordMetadata, Purpose,
    };
    use crate::sqlite_memory_repository::SqliteEncryptedMemoryRepository;
    use iroka_kernel::{MemoryAuditError, MemoryLifecycleEvent};
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn repository_with_record() -> (SqliteEncryptedMemoryRepository, MemoryRecordMetadata, EncryptedPayload) {
        let repository = SqliteEncryptedMemoryRepository::open_in_memory().unwrap();
        let metadata = MemoryRecordMetadata {
            memory_id: "memory:worker".into(),
            tenant_ref: "tenant:worker".into(),
            subject_ref: "subject:worker".into(),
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
            episodic_consent_ref: Some("consent:worker".into()),
        };
        let payload = EncryptedPayload {
            format_version: 1,
            algorithm: "AES-256-GCM-SIV-RFC8452".into(),
            key_id: "kek-v1".into(),
            nonce: vec![1; 12],
            wrapped_data_key: vec![2; 60],
            ciphertext: vec![3; 24],
        };
        (repository, metadata, payload)
    }

    fn event(memory: &str, kind: &str) -> MemoryLifecycleEvent {
        MemoryLifecycleEvent::new(
            format!("event:{kind}:worker"),
            format!("memory.{kind}"),
            memory,
            "tenant:worker",
            "subject:worker",
            "TASK_CONTINUITY",
            1,
            "accepted",
            "trace:worker",
            100,
        )
    }

    struct RejectAudit;
    impl MemoryLifecycleAuditSink for RejectAudit {
        fn append_memory_event(&self, _: &MemoryLifecycleEvent) -> Result<(), MemoryAuditError> {
            Err(MemoryAuditError::Unavailable)
        }
    }

    struct AcceptAudit(AtomicUsize);
    impl MemoryLifecycleAuditSink for AcceptAudit {
        fn append_memory_event(&self, _: &MemoryLifecycleEvent) -> Result<(), MemoryAuditError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    struct RejectDerivative;
    impl MemoryDerivativeDeletionAuthority for RejectDerivative {
        fn delete_derivative(&self, _: &str, _: &str, _: &str) -> Result<(), BoundaryError> {
            Err(BoundaryError::DeletionIncomplete)
        }
    }

    struct AcceptDerivative(AtomicUsize);
    impl MemoryDerivativeDeletionAuthority for AcceptDerivative {
        fn delete_derivative(&self, _: &str, _: &str, id: &str) -> Result<(), BoundaryError> {
            assert!(id.starts_with("g05-delete:"));
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    struct AcceptKeys(AtomicUsize);
    impl MemoryKeyLifecycleAuthority for AcceptKeys {
        fn destroy_record_key(&self, id: &str, memory: &str, tenant: &str, subject: &str) -> Result<(), BoundaryError> {
            assert_eq!(id, "kek-v1");
            assert_eq!(memory, "memory:worker");
            assert_eq!(tenant, "tenant:worker");
            assert_eq!(subject, "subject:worker");
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
        fn rewrap_record_key(
            &self,
            _: &EncryptedPayload,
            _: &crate::memory_boundary::MemoryAssociatedData,
            _: &str,
        ) -> Result<EncryptedPayload, BoundaryError> {
            Err(BoundaryError::UnsupportedOperation)
        }
    }

    #[test]
    fn g11_event_is_not_acknowledged_until_sink_accepts_it() {
        let (repository, metadata, payload) = repository_with_record();
        let event = event("memory:worker", "created");
        repository.insert_with_audit_outbox(&metadata, &payload, &event).unwrap();
        assert_eq!(drain_g11_audit_outbox(&repository, &RejectAudit, 10), Err(BoundaryError::AuditUnavailable));
        assert_eq!(repository.pending_audit_events(10).unwrap().len(), 1);
        let sink = AcceptAudit(AtomicUsize::new(0));
        assert_eq!(drain_g11_audit_outbox(&repository, &sink, 10), Ok(1));
        assert_eq!(sink.0.load(Ordering::SeqCst), 1);
        assert!(repository.pending_audit_events(10).unwrap().is_empty());
    }

    #[test]
    fn derivative_and_key_jobs_ack_only_after_downstream_success() {
        let (repository, metadata, payload) = repository_with_record();
        repository.insert_with_audit_outbox(&metadata, &payload, &event("memory:worker", "created")).unwrap();
        repository.register_derivative("tenant:worker", "subject:worker", "memory:worker", "cache", "cache:worker").unwrap();
        repository.delete_and_enqueue_derivatives(
            "tenant:worker", "subject:worker", "memory:worker", 1,
            &event("memory:worker", "deletion_requested"),
        ).unwrap();

        let keys = AcceptKeys(AtomicUsize::new(0));
        assert_eq!(
            drain_derivative_deletion_outbox(&repository, &RejectDerivative, &keys, 10),
            Err(BoundaryError::DeletionIncomplete)
        );
        assert!(!repository.pending_derivative_deletions(10).unwrap().is_empty());

        let derivatives = AcceptDerivative(AtomicUsize::new(0));
        let drained = drain_derivative_deletion_outbox(&repository, &derivatives, &keys, 10).unwrap();
        assert!(drained >= 1);
        assert_eq!(derivatives.0.load(Ordering::SeqCst), 1);
        assert_eq!(keys.0.load(Ordering::SeqCst), 1);
        assert!(repository.pending_derivative_deletions(10).unwrap().is_empty());
        repository.finalize_deletion_after_outbox("tenant:worker", "subject:worker", "memory:worker", 1).unwrap();
    }
}
