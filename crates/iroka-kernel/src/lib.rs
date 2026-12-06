//! IROKA ZERO trusted-kernel foundation.
//! Deterministic policy evaluation plus explicit identity, governance and
//! assurance contracts. Concrete production adapters remain independently
//! reviewed trust-boundary components.

mod assurance;
mod audit_store;
mod decision;
#[cfg(test)]
mod governance;
mod identity;
mod identity_crypto;
mod igacms;
mod owner_approval;
mod policy;
mod request;
mod runtime_cell;
mod security_store;
mod service;
mod trust_lifecycle;

pub use assurance::{record_decision, AuditError, AuditEvent, AuditSink};
pub use audit_store::{AuditStoreError, SqliteAuditSink};
pub use decision::{Decision, DecisionCode, DecisionReason};
#[cfg(test)]
pub(crate) use governance::{
    validate_approval_scope, ApprovalError, ApprovalEvidence, ApprovalVerifier,
};
pub use identity::VerifiedPrincipal;
#[cfg(test)]
pub(crate) use identity::{authenticate, IdentityAssertion, IdentityError, IdentityVerifier};
#[cfg(any(test, feature = "dev-no-revocations"))]
pub use identity_crypto::NoRevocations;
pub use identity_crypto::{
    CredentialError, Ed25519CredentialVerifier, RevocationChecker, TrustConfigError, TrustStore,
    TrustedKey,
};
pub use igacms::{
    authorize_mutation, canonical_json, cross_chromosome_invariants, preserve_historical,
    sign_fingerprint, sign_genesis, sign_marker_assertion, validate_embedded_baseline,
    validate_genome, validate_marker_assertion, validate_marker_transition,
    verify_attestation_with_trust_roots, verify_attested_marker_assertion, verify_epoch_transition,
    verify_genesis_with_trust_roots, Attestation, Fingerprint, Genesis, HistoricalArtifact,
    IgacmsError, MarkerAssertion, MigrationEvidence, MutationClass, MutationEvidence,
    ValidatedGenome, VerifiedGenesis,
};
pub use owner_approval::{
    OwnerApprovalError, OwnerApprovalPayload, OwnerApprovalVerifier, OwnerSecurityAction,
    OwnerSecurityCommandPayload, SignedOwnerApproval, SignedOwnerSecurityCommand, TrustedOwnerKey,
};
pub use policy::{Policy, RiskLevel};
pub use request::AuthorizationRequest;
pub use runtime_cell::{
    ActualExecutionPlacement, CellFailure, CellResultEnvelope, CellTaskEnvelope, CellTaskStatus,
    DataClassification, ExecutionMode, GenomeDomain, IntelligenceProfile, ManifestValidationError,
    ModelAttribution, ResourceBudget, ResourceUsage, ResultValidationError, RuntimeCellManifest,
    TaskValidationError, TerminationReason, VerificationState,
};
pub use security_store::{SecurityStoreError, SqliteSecurityStore};
pub use service::authorize_authenticated_with_owner_approval;
pub use trust_lifecycle::{
    verify_and_install_trust_bundle, verify_and_install_trust_bundle_with_roots, SignedTrustBundle,
    TrustBundleError, TrustBundlePayload, TrustRoot, TrustRootSet, TrustSnapshotManager,
};

/// Low-level deterministic policy primitive. It does not authenticate subjects,
/// validate approval evidence or persist audit events. Prefer authorize().
pub fn evaluate(
    request: &AuthorizationRequest,
    policy: &Policy,
    emergency_stop_active: bool,
) -> Decision {
    if emergency_stop_active {
        return Decision::new(
            DecisionCode::Escalate,
            DecisionReason::EmergencyStopActive,
            policy.version(),
        );
    }
    if !request.is_well_formed() {
        return Decision::new(
            DecisionCode::Deny,
            DecisionReason::MalformedRequest,
            policy.version(),
        );
    }
    if !policy.allows_capability(request.capability()) {
        return Decision::new(
            DecisionCode::Deny,
            DecisionReason::CapabilityNotGranted,
            policy.version(),
        );
    }
    if request.risk() > policy.maximum_risk() {
        return Decision::new(
            DecisionCode::Escalate,
            DecisionReason::RiskExceedsPolicy,
            policy.version(),
        );
    }
    if policy.requires_approval(request.capability()) {
        return Decision::new(
            DecisionCode::RequireApproval,
            DecisionReason::HumanApprovalRequired,
            policy.version(),
        );
    }
    Decision::new(
        DecisionCode::Allow,
        DecisionReason::PolicySatisfied,
        policy.version(),
    )
}
