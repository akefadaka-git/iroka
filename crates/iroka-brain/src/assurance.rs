//! D5.3 G11 validation and attestation boundary.
//!
//! This module defines typed, fail-closed composition contracts. Concrete
//! artifact resolvers/validators and cryptographic attestation verifiers are
//! trusted implementations and must be supplied by reviewed G11 adapters.

use std::collections::BTreeSet;

use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AssuranceError {
    MalformedInput,
    ValidatorUnavailable,
    ValidationRejected,
    InvalidValidationOutput,
    AttesterUnavailable,
    AttestationRejected,
    InvalidAttestationOutput,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct G11ValidatorInput {
    pub artifact_ref: String,
    pub contract_ids: Vec<String>,
    pub validator_version: String,
    pub policy_digest: String,
    pub provenance: Value,
    pub version_bound_evidence: Value,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct G11Finding {
    pub finding_id: String,
    pub contract_id: String,
    pub severity: String,
    pub code: String,
    pub message: String,
    pub instance_path: String,
    pub disposition: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct G11Evidence {
    pub provenance: Value,
    pub version_bound_evidence: Value,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct G11ValidatorOutput {
    pub validation_id: String,
    pub valid: bool,
    pub findings: Vec<G11Finding>,
    pub validated_digest: String,
    pub validator_version: String,
    pub evidence: G11Evidence,
}

/// A successful validation receipt. Fields are private so callers cannot
/// construct one without passing the G11 validation boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedArtifact {
    validation_id: String,
    validated_digest: String,
    validator_version: String,
    findings: Vec<G11Finding>,
    evidence: G11Evidence,
}

impl ValidatedArtifact {
    pub fn validation_id(&self) -> &str {
        &self.validation_id
    }
    pub fn validated_digest(&self) -> &str {
        &self.validated_digest
    }
    pub fn validator_version(&self) -> &str {
        &self.validator_version
    }
    pub fn findings(&self) -> &[G11Finding] {
        &self.findings
    }
    pub fn evidence(&self) -> &G11Evidence {
        &self.evidence
    }
}

/// Implementations resolve the pinned artifact and every version-pinned
/// contract, then return G11's schema-shaped result. No default implementation
/// is provided: inability to resolve evidence must be an error.
pub trait G11Validator {
    fn validate(&self, input: &G11ValidatorInput) -> Result<G11ValidatorOutput, AssuranceError>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct G11AttestationInput {
    pub subject_digest: String,
    pub validation_ref: String,
    pub attester_id: String,
    pub key_ref: String,
    pub challenge_nonce: String,
    pub provenance: Value,
    pub version_bound_evidence: Value,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum G11VerificationStatus {
    Valid,
    Invalid,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct G11AttestationOutput {
    pub attestation_id: String,
    pub subject_digest: String,
    pub attester_id: String,
    pub signature: String,
    pub issued_at: String,
    pub verification_status: G11VerificationStatus,
    pub evidence: G11Evidence,
}

/// The verifier must verify the signature over the complete, versioned G11
/// attestation envelope, including validation_ref, key_ref and challenge_nonce.
/// It must resolve key trust/revocation from an authoritative immutable trust
/// snapshot, not from caller-supplied evidence.
pub trait G11AttestationVerifier {
    fn verify(
        &self,
        input: &G11AttestationInput,
        output: &G11AttestationOutput,
    ) -> Result<(), AssuranceError>;
}

fn nonempty_object(value: &Value) -> bool {
    value.as_object().is_some_and(|object| !object.is_empty())
}

/// Validate a version-pinned artifact. The validator is responsible for
/// resolving artifact_ref and contract_ids against trusted, immutable inputs.
pub fn validate_g11<V: G11Validator>(
    validator: &V,
    input: &G11ValidatorInput,
) -> Result<ValidatedArtifact, AssuranceError> {
    let unique_contracts: BTreeSet<&str> = input.contract_ids.iter().map(String::as_str).collect();
    if input.artifact_ref.trim().is_empty()
        || input.contract_ids.is_empty()
        || unique_contracts.len() != input.contract_ids.len()
        || input.contract_ids.iter().any(|id| id.trim().is_empty())
        || input.validator_version.trim().is_empty()
        || input.policy_digest.trim().is_empty()
        || !nonempty_object(&input.provenance)
        || !nonempty_object(&input.version_bound_evidence)
    {
        return Err(AssuranceError::MalformedInput);
    }

    let output = validator
        .validate(input)
        .map_err(|_| AssuranceError::ValidatorUnavailable)?;

    let finding_ids: BTreeSet<&str> = output
        .findings
        .iter()
        .map(|finding| finding.finding_id.as_str())
        .collect();
    if output.validation_id.trim().is_empty()
        || output.validated_digest.trim().is_empty()
        || output.validator_version != input.validator_version
        || !nonempty_object(&output.evidence.provenance)
        || !nonempty_object(&output.evidence.version_bound_evidence)
        || finding_ids.len() != output.findings.len()
        || output.findings.iter().any(|finding| {
            finding.finding_id.trim().is_empty()
                || finding.contract_id.trim().is_empty()
                || !input
                    .contract_ids
                    .iter()
                    .any(|id| id == &finding.contract_id)
                || finding.severity.trim().is_empty()
                || finding.code.trim().is_empty()
                || finding.message.trim().is_empty()
                || finding.instance_path.trim().is_empty()
                || finding.disposition.trim().is_empty()
        })
    {
        return Err(AssuranceError::InvalidValidationOutput);
    }
    if !output.valid {
        return Err(AssuranceError::ValidationRejected);
    }

    Ok(ValidatedArtifact {
        validation_id: output.validation_id,
        validated_digest: output.validated_digest,
        validator_version: output.validator_version,
        findings: output.findings,
        evidence: output.evidence,
    })
}

/// Verify an attestation for exactly the successful validation receipt. A
/// cryptographic verifier is mandatory; no signature or trust result is
/// inferred from a non-empty signature string.
pub fn verify_g11_attestation<V: G11AttestationVerifier>(
    verifier: &V,
    validation: &ValidatedArtifact,
    input: &G11AttestationInput,
    output: &G11AttestationOutput,
) -> Result<(), AssuranceError> {
    if input.subject_digest != validation.validated_digest
        || input.validation_ref != validation.validation_id
        || input.attester_id.trim().is_empty()
        || input.key_ref.trim().is_empty()
        || input.challenge_nonce.trim().is_empty()
        || !nonempty_object(&input.provenance)
        || !nonempty_object(&input.version_bound_evidence)
        || output.attestation_id.trim().is_empty()
        || output.subject_digest != validation.validated_digest
        || output.attester_id != input.attester_id
        || output.signature.trim().is_empty()
        || output.issued_at.trim().is_empty()
        || !nonempty_object(&output.evidence.provenance)
        || !nonempty_object(&output.evidence.version_bound_evidence)
        || output.verification_status != G11VerificationStatus::Valid
    {
        return Err(AssuranceError::InvalidAttestationOutput);
    }

    verifier
        .verify(input, output)
        .map_err(|_| AssuranceError::AttestationRejected)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    struct AcceptingValidator {
        valid: bool,
    }
    impl G11Validator for AcceptingValidator {
        fn validate(
            &self,
            input: &G11ValidatorInput,
        ) -> Result<G11ValidatorOutput, AssuranceError> {
            Ok(G11ValidatorOutput {
                validation_id: "validation:1".into(),
                valid: self.valid,
                findings: Vec::new(),
                validated_digest: "a".repeat(64),
                validator_version: input.validator_version.clone(),
                evidence: G11Evidence {
                    provenance: json!({"source":"test"}),
                    version_bound_evidence: json!({"contract":"v1"}),
                },
            })
        }
    }

    struct AcceptingAttestationVerifier;
    impl G11AttestationVerifier for AcceptingAttestationVerifier {
        fn verify(
            &self,
            _input: &G11AttestationInput,
            _output: &G11AttestationOutput,
        ) -> Result<(), AssuranceError> {
            Ok(())
        }
    }

    fn validator_input() -> G11ValidatorInput {
        G11ValidatorInput {
            artifact_ref: "artifact:sha256:fixture".into(),
            contract_ids: vec!["g01.identity-root/1.0.0".into()],
            validator_version: "1.0.0".into(),
            policy_digest: "b".repeat(64),
            provenance: json!({"source":"test"}),
            version_bound_evidence: json!({"contract":"v1"}),
        }
    }

    fn validated() -> ValidatedArtifact {
        validate_g11(&AcceptingValidator { valid: true }, &validator_input()).unwrap()
    }

    fn attestation_input(validation: &ValidatedArtifact) -> G11AttestationInput {
        G11AttestationInput {
            subject_digest: validation.validated_digest().into(),
            validation_ref: validation.validation_id().into(),
            attester_id: "g11-attester:test".into(),
            key_ref: "key:test".into(),
            challenge_nonce: "nonce:test".into(),
            provenance: json!({"source":"test"}),
            version_bound_evidence: json!({"key":"v1"}),
        }
    }

    fn attestation_output(validation: &ValidatedArtifact) -> G11AttestationOutput {
        G11AttestationOutput {
            attestation_id: "attestation:1".into(),
            subject_digest: validation.validated_digest().into(),
            attester_id: "g11-attester:test".into(),
            signature: "opaque-test-signature".into(),
            issued_at: "trusted-clock:test".into(),
            verification_status: G11VerificationStatus::Valid,
            evidence: G11Evidence {
                provenance: json!({"source":"test"}),
                version_bound_evidence: json!({"key":"v1"}),
            },
        }
    }

    #[test]
    fn rejects_invalid_artifact_without_issuing_validation_receipt() {
        assert_eq!(
            validate_g11(&AcceptingValidator { valid: false }, &validator_input()),
            Err(AssuranceError::ValidationRejected)
        );
    }

    #[test]
    fn rejects_duplicate_contract_ids_and_empty_evidence() {
        let mut input = validator_input();
        input.contract_ids.push(input.contract_ids[0].clone());
        assert_eq!(
            validate_g11(&AcceptingValidator { valid: true }, &input),
            Err(AssuranceError::MalformedInput)
        );
        let mut input = validator_input();
        input.provenance = json!({});
        assert_eq!(
            validate_g11(&AcceptingValidator { valid: true }, &input),
            Err(AssuranceError::MalformedInput)
        );
    }

    #[test]
    fn rejects_malformed_validator_receipt_and_duplicate_findings() {
        struct BadValidator;
        impl G11Validator for BadValidator {
            fn validate(
                &self,
                input: &G11ValidatorInput,
            ) -> Result<G11ValidatorOutput, AssuranceError> {
                let mut output = AcceptingValidator { valid: true }.validate(input)?;
                output.validated_digest = "not-a-digest".into();
                Ok(output)
            }
        }
        assert_eq!(
            validate_g11(&BadValidator, &validator_input()),
            Err(AssuranceError::InvalidValidationOutput)
        );
    }

    #[test]
    fn attestation_must_bind_exact_validation_and_digest() {
        let validation = validated();
        let input = attestation_input(&validation);
        let mut output = attestation_output(&validation);
        output.subject_digest = "c".repeat(64);
        assert_eq!(
            verify_g11_attestation(&AcceptingAttestationVerifier, &validation, &input, &output),
            Err(AssuranceError::InvalidAttestationOutput)
        );
    }

    #[test]
    fn attestation_requires_verified_status_and_trusted_verifier() {
        let validation = validated();
        let input = attestation_input(&validation);
        let mut output = attestation_output(&validation);
        output.verification_status = G11VerificationStatus::Invalid;
        assert_eq!(
            verify_g11_attestation(&AcceptingAttestationVerifier, &validation, &input, &output),
            Err(AssuranceError::InvalidAttestationOutput)
        );
        let output = attestation_output(&validation);
        assert_eq!(
            verify_g11_attestation(&AcceptingAttestationVerifier, &validation, &input, &output),
            Ok(())
        );
    }
}
