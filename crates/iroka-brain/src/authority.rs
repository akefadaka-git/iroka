//! D5.2 G01/G02/G07 authority composition boundary.
//! G01 and G02 use the existing IROKA Kernel. G07 is an explicit trusted
//! verifier boundary; there is no permissive default implementation.

use iroka_kernel::{
    authorize_authenticated_with_owner_approval, AuditSink, AuthorizationRequest, CredentialError,
    Decision, Ed25519CredentialVerifier, OwnerApprovalVerifier, Policy, RevocationChecker,
    SignedOwnerApproval, VerifiedGenesis, VerifiedPrincipal,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;
/// Authenticate an untrusted compact credential through G01. Revocation
/// infrastructure errors propagate as failures and never produce a principal.
pub fn authenticate_g01<R: RevocationChecker>(
    verifier: &Ed25519CredentialVerifier<R>,
    compact_credential: &str,
    expected_audience: &str,
    trusted_now: u64,
) -> Result<VerifiedPrincipal, CredentialError> {
    verifier.authenticate(compact_credential, expected_audience, trusted_now)
}

/// G02 direct Owner approval. This decides and audits; it never executes.
#[allow(clippy::too_many_arguments)]
pub fn authorize_g02_owner_approval<S: AuditSink>(
    request: &AuthorizationRequest,
    principal: &VerifiedPrincipal,
    verified_genesis: &VerifiedGenesis,
    approval: Option<&SignedOwnerApproval>,
    owner_verifier: &OwnerApprovalVerifier,
    audit_sink: &S,
    policy: &Policy,
    trusted_now: u64,
    emergency_stop_active: bool,
    event_id: &str,
    correlation_id: &str,
) -> Decision {
    authorize_authenticated_with_owner_approval(
        request,
        principal,
        verified_genesis,
        approval,
        owner_verifier,
        audit_sink,
        policy,
        trusted_now,
        emergency_stop_active,
        event_id,
        correlation_id,
    )
}

/// G07 v1.0.0 input. expires_at uses canonical decimal Unix seconds in this
/// implementation; all other fields retain the owner-approved schema shape.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DelegationInput {
    pub delegator_id: String,
    pub delegate_id: String,
    pub capability_subset: Vec<String>,
    pub expires_at: String,
    pub delegation_proof: String,
    pub provenance: Value,
    pub version_bound_evidence: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DelegationEvidence {
    pub provenance: Value,
    pub version_bound_evidence: Value,
}

/// Claims returned by a reviewed cryptographic G07 proof verifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegationProofClaims {
    pub delegation_id: String,
    pub delegator_id: String,
    pub delegate_id: String,
    pub capability_subset: Vec<String>,
    pub expires_at: u64,
    pub chain_digest: String,
}

impl DelegationProofClaims {
    /// This constructor does not verify a proof; call only inside the trusted
    /// G07 verifier after signature, chain and revocation checks have passed.
    pub fn from_verified_verifier(
        delegation_id: impl Into<String>,
        delegator_id: impl Into<String>,
        delegate_id: impl Into<String>,
        capability_subset: Vec<String>,
        expires_at: u64,
        chain_digest: impl Into<String>,
    ) -> Self {
        Self {
            delegation_id: delegation_id.into(),
            delegator_id: delegator_id.into(),
            delegate_id: delegate_id.into(),
            capability_subset,
            expires_at,
            chain_digest: chain_digest.into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DelegationOutput {
    pub delegation_id: String,
    pub accepted: bool,
    pub effective_capabilities: Vec<String>,
    pub expiry: String,
    pub chain_digest: String,
    pub evidence: DelegationEvidence,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DelegationError {
    Malformed,
    PrincipalMismatch,
    InvalidProof,
    Expired,
    ScopeMismatch,
    CapabilityEscalation,
    AuthorityUnavailable,
}

/// Trusted G07 verifier contract. It must cryptographically verify the proof
/// and resolve current delegator capabilities from authoritative state. It
/// must not trust caller-provided capability lists or stale authority caches.
pub trait G07DelegationVerifier: Send + Sync {
    fn verify_proof(
        &self,
        input: &DelegationInput,
        trusted_now: u64,
    ) -> Result<DelegationProofClaims, DelegationError>;

    fn current_capabilities(
        &self,
        delegator_id: &str,
        trusted_now: u64,
    ) -> Result<Vec<String>, DelegationError>;
}

/// Return only the intersection of the proof-bound subset and the delegator's
/// live authority. Missing verifier, invalid proof or authority lookup failure
/// blocks the delegation; no identity or capability is inferred from input.
pub fn evaluate_g07_delegation<V: G07DelegationVerifier>(
    input: &DelegationInput,
    delegator: &VerifiedPrincipal,
    delegate: &VerifiedPrincipal,
    verifier: &V,
    trusted_now: u64,
) -> Result<DelegationOutput, DelegationError> {
    evaluate_g07_delegation_for_subjects(
        input,
        delegator.subject(),
        delegate.subject(),
        verifier,
        trusted_now,
    )
}

fn evaluate_g07_delegation_for_subjects<V: G07DelegationVerifier>(
    input: &DelegationInput,
    delegator_id: &str,
    delegate_id: &str,
    verifier: &V,
    trusted_now: u64,
) -> Result<DelegationOutput, DelegationError> {
    if input.delegator_id.trim().is_empty()
        || input.delegate_id.trim().is_empty()
        || input.delegation_proof.trim().is_empty()
        || input.capability_subset.is_empty()
        || input.capability_subset.iter().any(|c| c.trim().is_empty())
        || input
            .capability_subset
            .iter()
            .collect::<BTreeSet<_>>()
            .len()
            != input.capability_subset.len()
        || !nonempty_object(&input.provenance)
        || !nonempty_object(&input.version_bound_evidence)
    {
        return Err(DelegationError::Malformed);
    }
    if input.delegator_id != delegator_id || input.delegate_id != delegate_id {
        return Err(DelegationError::PrincipalMismatch);
    }
    let expiry = input
        .expires_at
        .parse::<u64>()
        .map_err(|_| DelegationError::Malformed)?;
    if expiry.to_string() != input.expires_at {
        return Err(DelegationError::Malformed);
    }
    if expiry <= trusted_now {
        return Err(DelegationError::Expired);
    }

    let proof = verifier.verify_proof(input, trusted_now)?;
    if proof.delegation_id.trim().is_empty()
        || proof.delegator_id != delegator_id
        || proof.delegate_id != delegate_id
        || proof.expires_at != expiry
        || !valid_sha256_digest(&proof.chain_digest)
        || proof.capability_subset.is_empty()
        || proof.capability_subset.iter().any(|c| c.trim().is_empty())
        || proof
            .capability_subset
            .iter()
            .collect::<BTreeSet<_>>()
            .len()
            != proof.capability_subset.len()
    {
        return Err(DelegationError::InvalidProof);
    }
    if proof
        .capability_subset
        .iter()
        .collect::<BTreeSet<_>>()
        != input
            .capability_subset
            .iter()
            .collect::<BTreeSet<_>>()
    {
        return Err(DelegationError::ScopeMismatch);
    }

    let live = verifier.current_capabilities(delegator_id, trusted_now)?;
    if live.iter().any(|c| c.trim().is_empty())
        || live.iter().collect::<BTreeSet<_>>().len() != live.len()
    {
        return Err(DelegationError::AuthorityUnavailable);
    }
    let live_set: BTreeSet<&str> = live.iter().map(String::as_str).collect();
    let effective_capabilities: Vec<String> = proof
        .capability_subset
        .iter()
        .filter(|capability| live_set.contains(capability.as_str()))
        .cloned()
        .collect();
    if effective_capabilities.is_empty() {
        return Err(DelegationError::CapabilityEscalation);
    }

    Ok(DelegationOutput {
        delegation_id: proof.delegation_id,
        accepted: true,
        effective_capabilities,
        expiry: input.expires_at.clone(),
        chain_digest: proof.chain_digest,
        evidence: DelegationEvidence {
            provenance: input.provenance.clone(),
            version_bound_evidence: input.version_bound_evidence.clone(),
        },
    })
}

fn nonempty_object(value: &Value) -> bool {
    value.as_object().is_some_and(|object| !object.is_empty())
}

fn valid_sha256_digest(value: &str) -> bool {
    value
        .strip_prefix("sha256:")
        .is_some_and(|hex| hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FixtureVerifier {
        claims: DelegationProofClaims,
        live: Vec<String>,
    }

    impl G07DelegationVerifier for FixtureVerifier {
        fn verify_proof(
            &self,
            _: &DelegationInput,
            _: u64,
        ) -> Result<DelegationProofClaims, DelegationError> {
            Ok(self.claims.clone())
        }

        fn current_capabilities(&self, _: &str, _: u64) -> Result<Vec<String>, DelegationError> {
            Ok(self.live.clone())
        }
    }

    fn input() -> DelegationInput {
        DelegationInput {
            delegator_id: "principal:delegator".into(),
            delegate_id: "principal:delegate".into(),
            capability_subset: vec!["reasoning".into(), "planning".into()],
            expires_at: "2000".into(),
            delegation_proof: "signed-proof-reference".into(),
            provenance: serde_json::json!({"source":"owner-approved"}),
            version_bound_evidence: serde_json::json!({"policy":"v1"}),
        }
    }

    fn verifier() -> FixtureVerifier {
        FixtureVerifier {
            claims: DelegationProofClaims::from_verified_verifier(
                "delegation:1",
                "principal:delegator",
                "principal:delegate",
                vec!["reasoning".into(), "planning".into()],
                2000,
                format!("sha256:{}", "a".repeat(64)),
            ),
            live: vec!["reasoning".into()],
        }
    }

    fn evaluate(
        request: &DelegationInput,
        verifier: &FixtureVerifier,
    ) -> Result<DelegationOutput, DelegationError> {
        evaluate_g07_delegation_for_subjects(
            request,
            "principal:delegator",
            "principal:delegate",
            verifier,
            1000,
        )
    }

    #[test]
    fn intersects_signed_subset_with_live_authority() {
        let output = evaluate(&input(), &verifier()).expect("valid delegation");
        assert!(output.accepted);
        assert_eq!(output.effective_capabilities, vec!["reasoning"]);
        assert_eq!(output.expiry, "2000");
    }

    #[test]
    fn rejects_principal_substitution_and_expiry() {
        let mut bad = input();
        bad.delegate_id = "principal:attacker".into();
        assert_eq!(
            evaluate(&bad, &verifier()),
            Err(DelegationError::PrincipalMismatch)
        );

        let mut expired = input();
        expired.expires_at = "1000".into();
        assert_eq!(
            evaluate(&expired, &verifier()),
            Err(DelegationError::Expired)
        );
    }

    #[test]
    fn rejects_duplicate_capabilities_empty_evidence_and_noncanonical_expiry() {
        let mut bad = input();
        bad.capability_subset.push("reasoning".into());
        assert_eq!(evaluate(&bad, &verifier()), Err(DelegationError::Malformed));

        bad = input();
        bad.provenance = serde_json::json!({});
        assert_eq!(evaluate(&bad, &verifier()), Err(DelegationError::Malformed));

        bad = input();
        bad.version_bound_evidence = serde_json::json!({});
        assert_eq!(evaluate(&bad, &verifier()), Err(DelegationError::Malformed));

        bad = input();
        bad.expires_at = "02000".into();
        assert_eq!(evaluate(&bad, &verifier()), Err(DelegationError::Malformed));
    }

    #[test]
    fn rejects_proof_identity_digest_and_subset_mismatch() {
        let mut bad_verifier = verifier();
        bad_verifier.claims.delegate_id = "principal:attacker".into();
        assert_eq!(
            evaluate(&input(), &bad_verifier),
            Err(DelegationError::InvalidProof)
        );

        bad_verifier = verifier();
        bad_verifier.claims.chain_digest = "invalid".into();
        assert_eq!(
            evaluate(&input(), &bad_verifier),
            Err(DelegationError::InvalidProof)
        );

        bad_verifier = verifier();
        bad_verifier.claims.capability_subset = vec!["reasoning".into()];
        assert_eq!(
            evaluate(&input(), &bad_verifier),
            Err(DelegationError::ScopeMismatch)
        );
    }

    #[test]
    fn rejects_empty_live_intersection_and_malformed_live_authority() {
        let mut bad_verifier = verifier();
        bad_verifier.live.clear();
        assert_eq!(
            evaluate(&input(), &bad_verifier),
            Err(DelegationError::CapabilityEscalation)
        );

        bad_verifier.live = vec!["reasoning".into(), "reasoning".into()];
        assert_eq!(
            evaluate(&input(), &bad_verifier),
            Err(DelegationError::AuthorityUnavailable)
        );
    }
}
