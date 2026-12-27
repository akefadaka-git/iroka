//! Production-facing G05 memory boundary contracts.
//!
//! These are ports, not a runnable memory service. A production composition is
//! intentionally unavailable until the canonical tenant authority, G02 memory
//! authorization, G05 consent/reviewer authorities, and encrypted repository
//! are implemented and independently reviewed. The Kernel exposes a separate
//! G11 versioned, content-free memory lifecycle audit stream.
//!
//! G05 MUST receive a G01-verified principal. It MUST resolve tenant context
//! server-side, authorize before metadata/content access, and keep memory
//! consent separate from provider consent. A G02 ALLOW is not a G09 effect
//! grant. No implementation in this module creates authority or stores data.

use iroka_kernel::{MemoryLifecycleAuditSink, MemoryLifecycleEvent, VerifiedPrincipal};
use serde::{Deserialize, Serialize};

/// Contract-level memory class from IROKA-G05-MEM-001.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MemoryClass {
    Working,
    Episodic,
    Durable,
}

/// Information classification; this is a handling constraint, not an access grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Classification {
    Public,
    Internal,
    Confidential,
    Restricted,
}

/// Purpose vocabulary defined by the Owner-approved G05 contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Purpose {
    TaskContinuity,
    UserPreference,
    ProjectContext,
    OrganizationalContext,
    OperationalHistory,
    AuthorizedSystemAssurance,
}

/// G05 operations that must be individually authorized by G02.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    Propose,
    CreateWorking,
    CreateEpisodic,
    ActivateDurable,
    Retrieve,
    InspectMetadata,
    Correct,
    Restrict,
    RequestDeletion,
    VerifyDeletion,
    Share,
    GrantEpisodicConsent,
    WithdrawEpisodicConsent,
    DesignateReviewer,
    RevokeReviewerDesignation,
}

/// Fail-closed error categories shared by G05 boundary adapters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoundaryError {
    InvalidRequest,
    DuplicateRecord,
    TenantAuthorityUnavailable,
    TenantScopeMismatch,
    AuthorizationDenied,
    ConsentUnavailable,
    ConsentRequired,
    ApprovalUnavailable,
    ApprovalRequired,
    ApprovalReplay,
    ReviewerNotAuthorized,
    AuditUnavailable,
    CipherUnavailable,
    IntegrityFailure,
    RepositoryUnavailable,
    RecordNotFound,
    VersionConflict,
    DeletionIncomplete,
    UnsupportedOperation,
}

/// Deliver one durable G05 outbox event to the canonical G11 memory stream.
/// The repository must acknowledge the outbox item only after this returns Ok;
/// retries are safe because G11 deduplicates identical event IDs.
pub fn deliver_audit_event<S: MemoryLifecycleAuditSink>(
    sink: &S,
    event: &MemoryLifecycleEvent,
) -> Result<(), BoundaryError> {
    sink.append_memory_event(event)
        .map_err(|_| BoundaryError::AuditUnavailable)
}

/// Server-resolved tenant context. Implementations must be backed by the
/// canonical IROKA tenant authority; client-supplied tenant IDs are selectors
/// only and must never be returned without membership validation.
pub trait ResolvedTenantContext: Send + Sync {
    fn tenant_ref(&self) -> &str;
    fn application_ref(&self) -> &str;

    /// Organizational scope, when the requested memory belongs to an
    /// organization. A missing value must not be inferred from tenant membership.
    fn organization_ref(&self) -> Option<&str>;

    /// Exposes the immutable Kernel tenant binding only to in-process canonical
    /// adapters. Remote/custom contexts return None and therefore cannot use
    /// the Kernel G02 adapter accidentally.
    fn kernel_tenant_context(&self) -> Option<&iroka_kernel::TenantContext> {
        None
    }
}

/// Canonical server-side tenant resolver. Implementations must bind the
/// authenticated principal to current membership and immutable tenant context.
pub trait TenantAuthority: Send + Sync {
    type Context: ResolvedTenantContext;

    fn resolve(
        &self,
        principal: &VerifiedPrincipal,
        tenant_selector: Option<&str>,
        application_ref: &str,
    ) -> Result<Self::Context, BoundaryError>;
}

/// Full G05 operation envelope passed to G02. Subject identity is derived from
/// VerifiedPrincipal; tenant/application values come from ResolvedTenantContext.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizationRequest {
    pub operation: Operation,
    pub subject_ref: String,
    pub tenant_ref: String,
    pub application_ref: String,
    pub purpose: Purpose,
    pub classification: Classification,
    pub memory_id: Option<String>,
    pub recipient_refs: Vec<String>,
    pub correlation_ref: String,
}

/// G02 adapter port. Implementations must delegate to the canonical G01 ->
/// tenant -> G02 composition and return success only for a fully audited ALLOW.
/// They must not create a parallel policy engine or trust request-supplied identity.
pub trait G02MemoryAuthorization: Send + Sync {
    fn authorize(
        &self,
        principal: &VerifiedPrincipal,
        tenant: &dyn ResolvedTenantContext,
        request: &AuthorizationRequest,
        now: u64,
    ) -> Result<(), BoundaryError>;

    /// Organization-scoped reviewer administration is separate from global
    /// capability authorization. The default is DENY until G02 supplies a
    /// canonical, current delegation authority.
    fn authorize_organization_scope(
        &self,
        _principal: &VerifiedPrincipal,
        _tenant: &dyn ResolvedTenantContext,
        _organization_ref: &str,
        _request: &AuthorizationRequest,
        _now: u64,
    ) -> Result<(), BoundaryError> {
        Err(BoundaryError::ReviewerNotAuthorized)
    }
}

/// Opaque reference to an explicit, purpose-bound episodic opt-in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpisodicConsentRef(pub String);

/// G05-owned episodic consent authority. References are selectors, not proof;
/// implementations must re-resolve current state and check scope, purpose,
/// validity, withdrawal, revocation and integrity on every use.
pub trait G05EpisodicConsentAuthority: Send + Sync {
    fn verify_active_opt_in(
        &self,
        consent: &EpisodicConsentRef,
        tenant_ref: &str,
        subject_ref: &str,
        purpose: Purpose,
        now: u64,
    ) -> Result<(), BoundaryError>;

    fn grant_opt_in(
        &self,
        principal: &VerifiedPrincipal,
        tenant: &dyn ResolvedTenantContext,
        purpose: Purpose,
        expires_at: u64,
        now: u64,
    ) -> Result<EpisodicConsentRef, BoundaryError>;

    fn withdraw_opt_in(
        &self,
        principal: &VerifiedPrincipal,
        tenant: &dyn ResolvedTenantContext,
        consent: &EpisodicConsentRef,
        now: u64,
    ) -> Result<(), BoundaryError>;
}

/// Record-bound human approval receipt. The proof is opaque to G05 and must be
/// verified by the canonical G01/reviewer-proof authority, not by a local key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DurableApprovalReceipt {
    pub approval_ref: String,
    pub designation_ref: String,
    pub designation_version: u64,
    pub memory_id: String,
    pub tenant_ref: String,
    pub organization_ref: String,
    pub subject_ref: String,
    pub record_version: u64,
    pub content_sha256: String,
    pub purpose: Purpose,
    pub classification: Classification,
    pub reviewer_ref: String,
    pub policy_version: String,
    pub issued_at: u64,
    pub expires_at: u64,
    /// Opaque signed proof. G05 must delegate cryptographic verification to G01.
    pub proof: Vec<u8>,
}

/// G05 reviewer authority. It must resolve current organization-scoped reviewer
/// designation, delegate proof cryptography/key binding to G01, and check exact
/// organization/tenant/reviewer/memory/version/digest/purpose/classification
/// binding, expiry, revocation and single-use replay state.
pub trait G05DesignatedReviewerAuthority: Send + Sync {
    fn verify_and_consume(
        &self,
        receipt: &DurableApprovalReceipt,
        reviewer: &VerifiedPrincipal,
        tenant: &dyn ResolvedTenantContext,
        record: &iroka_g05_memory::MemoryRecord,
        now: u64,
    ) -> Result<(), BoundaryError>;
}

/// Versioned encrypted payload. Ciphertext is the only content representation
/// permitted in persistent storage; plaintext must never be logged or serialized
/// into audit events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedPayload {
    pub format_version: u32,
    pub algorithm: String,
    pub key_id: String,
    pub nonce: Vec<u8>,
    pub wrapped_data_key: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

/// Authenticated associated data must bind ciphertext to its complete scope and
/// record version. Concrete canonical encoding is part of the crypto review.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryAssociatedData {
    pub memory_id: String,
    pub tenant_ref: String,
    pub subject_ref: String,
    pub application_ref: String,
    pub purpose: Purpose,
    pub classification: Classification,
    pub schema_version: u32,
    pub record_version: u64,
}

/// Encryption/key-management port. A production implementation must use an
/// approved AEAD and server-side envelope-key provider, enforce nonce safety,
/// support key rotation/revocation, and fail closed on authentication errors.
/// No cipher or key provider is selected by this interface.
pub trait MemoryContentCipher: Send + Sync {
    fn seal(
        &self,
        plaintext: &[u8],
        associated_data: &MemoryAssociatedData,
    ) -> Result<EncryptedPayload, BoundaryError>;

    fn open(
        &self,
        payload: &EncryptedPayload,
        associated_data: &MemoryAssociatedData,
    ) -> Result<Vec<u8>, BoundaryError>;
}

/// Per-record envelope-key lifecycle. Implementations must use server-side
/// key custody. Deletion destroys or irreversibly invalidates the record DEK;
/// rotation rewraps the DEK without exposing plaintext.
pub trait MemoryKeyLifecycleAuthority: Send + Sync {
    fn destroy_record_key(
        &self,
        key_id: &str,
        memory_id: &str,
        tenant_ref: &str,
        subject_ref: &str,
    ) -> Result<(), BoundaryError>;

    fn rewrap_record_key(
        &self,
        payload: &EncryptedPayload,
        associated_data: &MemoryAssociatedData,
        new_key_id: &str,
    ) -> Result<EncryptedPayload, BoundaryError>;
}

/// Governed G05 record lifecycle. Only the authorized state machine may
/// change these values; callers cannot activate durable records by choosing a
/// state in request data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MemoryLifecycleState {
    Proposed,
    PendingReview,
    Active,
    Rejected,
    Restricted,
    CorrectionPending,
    DeletionPending,
    Expired,
    Deleted,
}

/// Metadata persisted beside ciphertext. No plaintext or content excerpt is
/// permitted in this structure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryRecordMetadata {
    pub memory_id: String,
    pub tenant_ref: String,
    pub subject_ref: String,
    pub application_ref: String,
    pub memory_class: MemoryClass,
    pub purpose: Purpose,
    pub classification: Classification,
    pub lifecycle_state: MemoryLifecycleState,
    pub content_sha256: String,
    pub provenance_sha256: String,
    pub record_version: u64,
    pub expires_at: Option<u64>,
    pub retention_policy_ref: String,
    pub approval_ref: Option<String>,
    pub episodic_consent_ref: Option<String>,
}

/// Derivative deletion work item persisted by the repository outbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeletionWorkKind {
    Derivative,
    RecordKey,
}

/// Durable, idempotent deletion work item. Record-key destruction is a
/// first-class work item and must complete before ciphertext is purged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingDerivativeDeletion {
    pub deletion_id: String,
    pub memory_id: String,
    pub tenant_ref: String,
    pub subject_ref: String,
    pub kind: DeletionWorkKind,
    pub target: String,
    pub artifact_ref: String,
    pub key_id: Option<String>,
    pub idempotency_key: String,
}

/// Ciphertext-only repository port. Each mutating method must atomically commit
/// the encrypted record/tombstone and a content-free G11 outbox event. Deletion
/// must also enqueue every derivative before acknowledging primary deletion.
pub trait EncryptedMemoryRepository: Send + Sync {
    fn insert_with_audit_outbox(
        &self,
        metadata: &MemoryRecordMetadata,
        payload: &EncryptedPayload,
        event: &MemoryLifecycleEvent,
    ) -> Result<(), BoundaryError>;

    fn read_metadata(
        &self,
        tenant_ref: &str,
        subject_ref: &str,
        memory_id: &str,
    ) -> Result<Option<MemoryRecordMetadata>, BoundaryError>;

    fn read_payload(
        &self,
        tenant_ref: &str,
        subject_ref: &str,
        memory_id: &str,
        expected_version: u64,
    ) -> Result<EncryptedPayload, BoundaryError>;

    fn update_with_audit_outbox(
        &self,
        metadata: &MemoryRecordMetadata,
        payload: &EncryptedPayload,
        expected_version: u64,
        event: &MemoryLifecycleEvent,
    ) -> Result<(), BoundaryError>;

    fn delete_and_enqueue_derivatives(
        &self,
        tenant_ref: &str,
        subject_ref: &str,
        memory_id: &str,
        expected_version: u64,
        event: &MemoryLifecycleEvent,
    ) -> Result<(), BoundaryError>;

    fn pending_audit_events(&self, limit: u32) -> Result<Vec<MemoryLifecycleEvent>, BoundaryError>;
    fn acknowledge_audit_event(&self, event_id: &str) -> Result<(), BoundaryError>;

    fn pending_derivative_deletions(
        &self,
        limit: u32,
    ) -> Result<Vec<PendingDerivativeDeletion>, BoundaryError>;

    fn acknowledge_derivative_deletion(&self, deletion_id: &str) -> Result<(), BoundaryError>;

    /// Purge the primary ciphertext only after all derivative and record-key
    /// work items have been acknowledged. A pending tombstone survives backups.
    fn finalize_deletion_after_outbox(
        &self,
        tenant_ref: &str,
        subject_ref: &str,
        memory_id: &str,
        expected_version: u64,
    ) -> Result<(), BoundaryError>;

    /// Run before serving reads after startup/restore. Reconcile tombstones and
    /// pending outboxes so backup restoration cannot resurrect deleted records.
    fn recover_and_reconcile(&self) -> Result<(), BoundaryError>;
}

/// Idempotent deletion worker port for caches, indexes, replicas and external
/// derivative stores. It must confirm deletion before the repository marks the
/// corresponding outbox item complete.
pub trait MemoryDerivativeDeletionAuthority: Send + Sync {
    fn delete_derivative(
        &self,
        target: &str,
        artifact_ref: &str,
        idempotency_key: &str,
    ) -> Result<(), BoundaryError>;
}

#[cfg(all(test, feature = "test-support"))]
mod tests {
    use super::*;

    struct TestTenant;

    impl ResolvedTenantContext for TestTenant {
        fn tenant_ref(&self) -> &str {
            "tenant:test"
        }

        fn application_ref(&self) -> &str {
            "application:test"
        }

        fn organization_ref(&self) -> Option<&str> {
            Some("organization:test")
        }
    }

    struct CapabilityOnly;

    impl G02MemoryAuthorization for CapabilityOnly {
        fn authorize(
            &self,
            _principal: &VerifiedPrincipal,
            _tenant: &dyn ResolvedTenantContext,
            _request: &AuthorizationRequest,
            _now: u64,
        ) -> Result<(), BoundaryError> {
            Ok(())
        }
    }

    #[test]
    fn organization_reviewer_authority_defaults_to_deny() {
        let principal = VerifiedPrincipal::test_support_from_verified_credential(
            "principal:reviewer",
            "issuer:test",
            "credential:test",
        );
        let tenant = TestTenant;
        let request = AuthorizationRequest {
            operation: Operation::DesignateReviewer,
            subject_ref: principal.subject().to_owned(),
            tenant_ref: tenant.tenant_ref().to_owned(),
            application_ref: tenant.application_ref().to_owned(),
            purpose: Purpose::OrganizationalContext,
            classification: Classification::Confidential,
            memory_id: None,
            recipient_refs: Vec::new(),
            correlation_ref: "trace:test".into(),
        };

        assert_eq!(
            CapabilityOnly.authorize_organization_scope(
                &principal,
                &tenant,
                "organization:test",
                &request,
                100,
            ),
            Err(BoundaryError::ReviewerNotAuthorized)
        );
    }

    struct RejectAudit;

    impl MemoryLifecycleAuditSink for RejectAudit {
        fn append_memory_event(
            &self,
            _event: &MemoryLifecycleEvent,
        ) -> Result<(), iroka_kernel::MemoryAuditError> {
            Err(iroka_kernel::MemoryAuditError::Unavailable)
        }
    }

    #[test]
    fn unavailable_g11_sink_fails_closed() {
        let event = MemoryLifecycleEvent::new(
            "event:test:1",
            "memory.created",
            "memory:test",
            "tenant:test",
            "principal:test",
            "TASK_CONTINUITY",
            1,
            "accepted",
            "trace:test",
            100,
        );

        assert_eq!(
            deliver_audit_event(&RejectAudit, &event),
            Err(BoundaryError::AuditUnavailable)
        );
    }
}
