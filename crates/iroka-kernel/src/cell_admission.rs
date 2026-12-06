//! A3.2 RuntimeCell admission orchestration across G01/G02/G11/G12.
//!
//! This module defines the integration seam only. G02 policy and G12 artifact
//! authorities are injected trusted adapters; this crate does not invent either
//! authority or treat the A3.1 manifest declaration as permission or admission.

use crate::{
    record_decision, AuditEvent, AuditSink, Decision, DecisionCode, DecisionReason,
    ManifestValidationError, RuntimeCellManifest, VerifiedPrincipal,
};
use serde::Serialize;
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CellPolicyOutcome {
    Allow,
    Deny,
    RequireApproval,
    Escalate,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CellPolicyDecision {
    pub outcome: CellPolicyOutcome,
    pub policy_version: String,
}

impl CellPolicyDecision {
    pub fn new(outcome: CellPolicyOutcome, policy_version: impl Into<String>) -> Self {
        Self {
            outcome,
            policy_version: policy_version.into(),
        }
    }
}

/// G02 adapter contract. Implementations must resolve the authoritative tenant,
/// policy, risk and approval context; caller-supplied manifest declarations are
/// inputs to policy, never grants. This trait is a trusted integration boundary.
pub trait G02CellPolicyAuthority {
    fn authorize_cell_admission(
        &self,
        principal: &VerifiedPrincipal,
        manifest: &RuntimeCellManifest,
        manifest_digest: &str,
        now: u64,
    ) -> CellPolicyDecision;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CellArtifactAdmissionError {
    NotAdmitted,
    Revoked,
    DigestMismatch,
    IncompatibleArtifact,
    AuthorityUnavailable,
}

/// G12 adapter contract. Implementations must establish canonical signed
/// artifact admission, compatibility and revocation from G12-owned state.
/// A valid IGACMS genome genesis alone is not proof that this cell manifest
/// has been admitted.
pub trait G12CellArtifactAuthority {
    fn verify_admitted_manifest(
        &self,
        manifest: &RuntimeCellManifest,
        manifest_digest: &str,
        now: u64,
    ) -> Result<(), CellArtifactAdmissionError>;
}

/// SHA-256 over RFC 8785 canonical JSON for the complete typed manifest.
pub fn runtime_cell_manifest_digest(
    manifest: &RuntimeCellManifest,
) -> Result<String, ManifestDigestError> {
    let canonical = serde_jcs::to_vec(manifest).map_err(|_| ManifestDigestError::Canonicalization)?;
    let digest = Sha256::digest(canonical);
    Ok(digest.iter().map(|byte| format!("{byte:02x}")).collect())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManifestDigestError {
    Canonicalization,
}

/// Evaluate the admission boundary in authority order:
/// G01 verified principal (required input), G12 artifact admission, G02 policy,
/// then G11 durable audit. An audit failure always downgrades ALLOW to ESCALATE.
pub fn admit_runtime_cell<G02, G12, S>(
    principal: &VerifiedPrincipal,
    manifest: &RuntimeCellManifest,
    policy_authority: &G02,
    artifact_authority: &G12,
    audit_sink: &S,
    now: u64,
    event_id: &str,
    correlation_id: &str,
) -> Decision
where
    G02: G02CellPolicyAuthority,
    G12: G12CellArtifactAuthority,
    S: AuditSink,
{
    let (decision, policy_version, digest) = match manifest.validate() {
        Err(_) => (
            Decision::new(
                DecisionCode::Deny,
                DecisionReason::MalformedRequest,
                "not-evaluated",
            ),
            "not-evaluated".to_owned(),
            "unavailable".to_owned(),
        ),
        Ok(()) => match runtime_cell_manifest_digest(manifest) {
            Err(_) => (
                Decision::new(
                    DecisionCode::Escalate,
                    DecisionReason::ConstitutionalValidationFailed,
                    "not-evaluated",
                ),
                "not-evaluated".to_owned(),
                "unavailable".to_owned(),
            ),
            Ok(digest) => match artifact_authority.verify_admitted_manifest(manifest, &digest, now) {
                Err(_) => (
                    Decision::new(
                        DecisionCode::Escalate,
                        DecisionReason::ConstitutionalValidationFailed,
                        "not-evaluated",
                    ),
                    "not-evaluated".to_owned(),
                    digest,
                ),
                Ok(()) => {
                    let policy = policy_authority.authorize_cell_admission(
                        principal,
                        manifest,
                        &digest,
                        now,
                    );
                    if policy.policy_version.trim().is_empty() {
                        (
                            Decision::new(
                                DecisionCode::Escalate,
                                DecisionReason::MalformedRequest,
                                "not-evaluated",
                            ),
                            "not-evaluated".to_owned(),
                            digest,
                        )
                    } else {
                        let result = match policy.outcome {
                            CellPolicyOutcome::Allow => Decision::new(
                                DecisionCode::Allow,
                                DecisionReason::PolicySatisfied,
                                &policy.policy_version,
                            ),
                            CellPolicyOutcome::Deny => Decision::new(
                                DecisionCode::Deny,
                                DecisionReason::CapabilityNotGranted,
                                &policy.policy_version,
                            ),
                            CellPolicyOutcome::RequireApproval => Decision::new(
                                DecisionCode::RequireApproval,
                                DecisionReason::HumanApprovalRequired,
                                &policy.policy_version,
                            ),
                            CellPolicyOutcome::Escalate => Decision::new(
                                DecisionCode::Escalate,
                                DecisionReason::RiskExceedsPolicy,
                                &policy.policy_version,
                            ),
                        };
                        (result, policy.policy_version, digest)
                    }
                }
            },
        },
    };

    let resource = format!(
        "runtime-cell:{}:sha256:{}",
        manifest.cell_id, digest
    );
    let event = AuditEvent::new(
        event_id,
        correlation_id,
        principal.subject(),
        "runtime_cell.admit",
        resource,
        policy_version,
        decision.code(),
        now,
    );
    record_decision(audit_sink, &event, decision)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        DataClassification, ExecutionMode, GenomeDomain, IntelligenceProfile, ResourceBudget,
    };
    use std::cell::Cell;

    fn manifest() -> RuntimeCellManifest {
        RuntimeCellManifest {
            manifest_version: "1.0.0".into(),
            cell_id: "cell.test.admission".into(),
            cell_version: "1.0.0".into(),
            owner_domain: GenomeDomain::G03,
            parent_composition_ref: "composition.test.v1".into(),
            responsibility: "Test-only cell".into(),
            supported_task_classes: vec!["test.run".into()],
            input_schema_ref: "schema:test-input:v1".into(),
            output_schema_ref: "schema:test-output:v1".into(),
            declared_capabilities: vec!["test.run".into()],
            allowed_data_classifications: vec![DataClassification::Public],
            intelligence_profile: IntelligenceProfile::Deterministic,
            execution_modes: vec![ExecutionMode::InProcess],
            resource_budget: ResourceBudget {
                cpu_millis: 100,
                memory_bytes: 1024,
                max_concurrency: 1,
                timeout_ms: 1000,
                max_iterations: 1,
                max_cost_microunits: 0,
            },
        }
    }

    struct AllowPolicy;
    impl G02CellPolicyAuthority for AllowPolicy {
        fn authorize_cell_admission(
            &self,
            _principal: &VerifiedPrincipal,
            _manifest: &RuntimeCellManifest,
            _digest: &str,
            _now: u64,
        ) -> CellPolicyDecision {
            CellPolicyDecision::new(CellPolicyOutcome::Allow, "policy-test-v1")
        }
    }

    struct DenyPolicy;
    impl G02CellPolicyAuthority for DenyPolicy {
        fn authorize_cell_admission(
            &self,
            _principal: &VerifiedPrincipal,
            _manifest: &RuntimeCellManifest,
            _digest: &str,
            _now: u64,
        ) -> CellPolicyDecision {
            CellPolicyDecision::new(CellPolicyOutcome::Deny, "policy-test-v1")
        }
    }

    struct AllowArtifact;
    impl G12CellArtifactAuthority for AllowArtifact {
        fn verify_admitted_manifest(
            &self,
            _manifest: &RuntimeCellManifest,
            digest: &str,
            _now: u64,
        ) -> Result<(), CellArtifactAdmissionError> {
            assert_eq!(digest.len(), 64);
            Ok(())
        }
    }

    struct RejectArtifact;
    impl G12CellArtifactAuthority for RejectArtifact {
        fn verify_admitted_manifest(
            &self,
            _manifest: &RuntimeCellManifest,
            _digest: &str,
            _now: u64,
        ) -> Result<(), CellArtifactAdmissionError> {
            Err(CellArtifactAdmissionError::NotAdmitted)
        }
    }

    struct CountingPolicy(Cell<bool>);
    impl G02CellPolicyAuthority for CountingPolicy {
        fn authorize_cell_admission(
            &self,
            _principal: &VerifiedPrincipal,
            _manifest: &RuntimeCellManifest,
            _digest: &str,
            _now: u64,
        ) -> CellPolicyDecision {
            self.0.set(true);
            CellPolicyDecision::new(CellPolicyOutcome::Allow, "policy-test-v1")
        }
    }

    struct GoodAudit;
    impl AuditSink for GoodAudit {
        fn append(&self, _event: &AuditEvent) -> Result<(), crate::AuditError> {
            Ok(())
        }
    }

    struct FailedAudit;
    impl AuditSink for FailedAudit {
        fn append(&self, _event: &AuditEvent) -> Result<(), crate::AuditError> {
            Err(crate::AuditError::Unavailable)
        }
    }

    fn principal() -> VerifiedPrincipal {
        VerifiedPrincipal::from_verified_credential(
            "workload:cell-admission-test".into(),
            "issuer:test".into(),
            "credential:test".into(),
        )
    }

    fn admit<G02: G02CellPolicyAuthority, G12: G12CellArtifactAuthority, S: AuditSink>(
        policy: &G02,
        artifact: &G12,
        audit: &S,
        manifest: &RuntimeCellManifest,
    ) -> Decision {
        admit_runtime_cell(
            &principal(),
            manifest,
            policy,
            artifact,
            audit,
            1_800_000_000,
            "event:cell-admission-test",
            "correlation:cell-admission-test",
        )
    }

    #[test]
    fn manifest_digest_is_stable_and_content_sensitive() {
        let original = manifest();
        let digest = runtime_cell_manifest_digest(&original).unwrap();
        assert_eq!(digest.len(), 64);
        assert_eq!(digest, runtime_cell_manifest_digest(&original).unwrap());
        let mut changed = original;
        changed.responsibility = "Different responsibility".into();
        assert_ne!(digest, runtime_cell_manifest_digest(&changed).unwrap());
    }

    #[test]
    fn admission_requires_g12_before_g02() {
        let policy = CountingPolicy(Cell::new(false));
        let result = admit(&policy, &RejectArtifact, &GoodAudit, &manifest());
        assert_eq!(result.code(), DecisionCode::Escalate);
        assert!(!policy.0.get());
    }

    #[test]
    fn g02_denial_is_not_overridden_by_manifest_declarations() {
        let result = admit(&DenyPolicy, &AllowArtifact, &GoodAudit, &manifest());
        assert_eq!(result.code(), DecisionCode::Deny);
        assert_eq!(result.reason(), DecisionReason::CapabilityNotGranted);
    }

    #[test]
    fn g11_audit_failure_prevents_positive_admission() {
        let result = admit(&AllowPolicy, &AllowArtifact, &FailedAudit, &manifest());
        assert_eq!(result.code(), DecisionCode::Escalate);
        assert_eq!(result.reason(), DecisionReason::AuditUnavailable);
    }

    #[test]
    fn admission_allows_only_after_g12_g02_and_g11() {
        let result = admit(&AllowPolicy, &AllowArtifact, &GoodAudit, &manifest());
        assert_eq!(result.code(), DecisionCode::Allow);
        assert_eq!(result.policy_version(), "policy-test-v1");
    }
}
