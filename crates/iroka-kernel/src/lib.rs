//! IROKA ZERO trusted-kernel foundation.
//! Deterministic policy evaluation plus explicit identity, governance and
//! assurance contracts. Concrete production adapters remain independently
//! reviewed trust-boundary components.

mod artifact_registry;
mod assurance;
mod audit_store;
mod checkpoint_lifecycle;
mod decision;
mod g11_attestation;
mod g11_checkpoint;
#[cfg(test)]
mod governance;
mod identity;
mod identity_crypto;
mod igacms;
mod owner_approval;
mod policy;
mod request;
mod security_store;
mod service;
mod trust_lifecycle;

pub use artifact_registry::{
    artifact_digest, ArtifactManifest, ArtifactResolutionReceipt, ArtifactResolveError,
    FilesystemArtifactResolver, G11TrustedClock, PinnedDependency, ResolvedArtifact,
};
pub use assurance::{record_decision, AuditError, AuditEvent, AuditSink};
pub use audit_store::{AuditStoreError, SqliteAuditSink};
pub use checkpoint_lifecycle::{
    CheckpointLifecycle, CheckpointLifecycleError, CheckpointPublicationState,
};
pub use decision::{Decision, DecisionCode, DecisionReason};
pub use g11_attestation::{
    issue_g11_nonce, verify_g11_attestation, G11AttestationClock, G11AttestationEnvelope,
    G11AttestationError, G11AttesterTrustSnapshot, G11ExpectedAttestation, G11NonceChallenge,
    G11NonceScope, G11NonceStore, G11TrustedAttesterKey, SqliteG11NonceStore,
};
pub use g11_checkpoint::{
    verify_checkpoint_continuity, verify_g11_checkpoint, ExternalCheckpointDestination,
    G11CheckpointClock, G11CheckpointEnvelope, G11CheckpointError, G11CheckpointTrustSnapshot,
    G11CheckpointTrustedKey, SqliteCheckpointOutbox,
};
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
pub use security_store::{SecurityStoreError, SqliteSecurityStore};
pub use service::authorize_authenticated_with_owner_approval;
#[cfg(test)]
pub(crate) use service::{authorize, authorize_authenticated};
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

#[cfg(test)]
mod tests {
    use super::*;

    struct TestIdentity;
    impl IdentityVerifier for TestIdentity {
        fn verify_credential(
            &self,
            _a: &IdentityAssertion,
            _now: u64,
        ) -> Result<(), IdentityError> {
            Ok(())
        }
    }

    struct TestApproval;
    impl ApprovalVerifier for TestApproval {
        fn verify_approval(
            &self,
            _e: &ApprovalEvidence,
            _p: &VerifiedPrincipal,
            _r: &AuthorizationRequest,
            _v: &str,
            _now: u64,
        ) -> Result<(), ApprovalError> {
            Ok(())
        }
    }

    struct TestAudit;
    impl AuditSink for TestAudit {
        fn append(&self, _event: &AuditEvent) -> Result<(), AuditError> {
            Ok(())
        }
    }

    struct FailedAudit;
    impl AuditSink for FailedAudit {
        fn append(&self, _event: &AuditEvent) -> Result<(), AuditError> {
            Err(AuditError::Unavailable)
        }
    }

    fn policy() -> Policy {
        Policy::new(
            "policy-v1",
            vec!["workspace.read".into(), "records.export".into()],
            vec!["records.export".into()],
            RiskLevel::High,
        )
    }

    fn assertion(subject: &str) -> IdentityAssertion {
        IdentityAssertion::new("test-issuer", subject, "iroka", 100, "test-credential")
    }

    #[test]
    fn low_level_evaluator_denies_emergency_stop_and_malformed_requests() {
        let policy = policy();
        let request = AuthorizationRequest::new("alice", "workspace.read", RiskLevel::Low);
        assert_eq!(evaluate(&request, &policy, true).code(), DecisionCode::Escalate);
        let malformed = AuthorizationRequest::new("", "workspace.read", RiskLevel::Low);
        assert_eq!(evaluate(&malformed, &policy, false).code(), DecisionCode::Deny);
    }

    #[test]
    fn low_level_evaluator_enforces_capability_risk_and_approval() {
        let policy = policy();
        let missing = AuthorizationRequest::new("alice", "unknown", RiskLevel::Low);
        assert_eq!(evaluate(&missing, &policy, false).code(), DecisionCode::Deny);
        let high = AuthorizationRequest::new("alice", "workspace.read", RiskLevel::Critical);
        assert_eq!(evaluate(&high, &policy, false).code(), DecisionCode::Escalate);
        let approval = AuthorizationRequest::new("alice", "records.export", RiskLevel::High);
        assert_eq!(
            evaluate(&approval, &policy, false).code(),
            DecisionCode::RequireApproval
        );
    }

    #[test]
    fn authenticated_authorization_requires_valid_identity() {
        let request = AuthorizationRequest::new("alice", "workspace.read", RiskLevel::Low);
        let result = authorize(&request, &policy(), &TestIdentity, &TestApproval, &TestAudit, 100);
        assert_eq!(result.code(), DecisionCode::Allow);
    }

    #[test]
    fn audit_failure_never_returns_allow() {
        let request = AuthorizationRequest::new("alice", "workspace.read", RiskLevel::Low);
        let result = authorize(&request, &policy(), &TestIdentity, &TestApproval, &FailedAudit, 100);
        assert_eq!(result.code(), DecisionCode::Escalate);
    }
}
