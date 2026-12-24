//! D5 fail-closed invocation composition for G01/G02/G07/G11.
//!
//! G01 and G02 are executed by the trusted Kernel APIs. G07 and G11 are
//! explicit required service interfaces; there is no permissive default.
//! A production composition must bind these interfaces to the owner-governed
//! G07 delegation and G11 validation/attestation services.
//!
//! This path does not access G05 or G10. INGA-internal MemoryClass labels are
//! computational metadata only; they are never mapped to G05's three classes
//! or treated as memory authorization.

use iroka_kernel::{
    authorize_authenticated_with_owner_approval_at, record_authentication_failure_at, AuditSink,
    CredentialError, DecisionCode, Ed25519CredentialVerifier, OwnerApprovalVerifier, Policy,
    RevocationChecker, RiskLevel, SignedOwnerApproval, TrustedClock, TrustedTimeObservation,
    VerifiedGenesis,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::{
    inga_adapter::{not_invoked, run_with_inga_v2},
    AdapterRequest, ExecutionControl, PinnedIngaAdapter, ResultEnvelopeV2, TaskEnvelope,
    CIRCUIT_MANIFEST_BLOB, D1_ADAPTER_ID, D1_CIRCUIT_ID, D1_CONTRACT_ID, D1_CONTRACT_VERSION,
    INGA_BUILD_DIGEST, INGA_SOURCE_COMMIT, RESULT_V2_CONTRACT_VERSION, RESULT_V2_SCHEMA_ID,
};

pub const BRAIN_ADAPTER_INVOKE_CAPABILITY: &str = "brain.neural_adapter.invoke";
pub const G11_VALIDATOR_SCHEMA_VERSION: &str = "1.0.0";
pub const D4_INTEGRATION_SPEC_VERSION: &str = "0.1.0";
pub const BRAIN_INTEGRATION_BASE_SHA: &str = "5c551a7ab023b05adf98022903cdc0ea8640ae02";

fn invocation_event_id(task: &TaskEnvelope, request: &AdapterRequest, gate: &str) -> String {
    format!(
        "brain-inga-invocation:{}:{}:{gate}",
        task.task_id, request.request_id
    )
}

/// Exact G02 resource string that Owner approvals must bind to for this adapter.
pub fn brain_adapter_resource() -> String {
    format!(
        "adapter:{}@{}/circuit:{}",
        D1_ADAPTER_ID, D1_CONTRACT_VERSION, D1_CIRCUIT_ID
    )
}

const PINNED_CONTRACT_IDS: &[&str] = &[
    "iroka.brain.neural-model-adapter@1.0.0",
    "g01.identity-contract@0.2",
    "https://iroka.dev/schemas/genes/g01.identity-root/input/1.0.0",
    "https://iroka.dev/schemas/genes/g01.identity-root/output/1.0.0",
    "g02.owner-governance@1.0.0",
    "g07.delegation-boundary@1.0.0",
    "g11.validator@1.0.0",
    "g11.attestation@1.0.0",
    "iroka.brain.result.v2@2.0",
    "https://iroka.dev/schemas/genes/g02.owner-governance/input/1.0.0",
    "https://iroka.dev/schemas/genes/g02.owner-governance/output/1.0.0",
    "https://iroka.dev/schemas/genes/g07.delegation-boundary/input/1.0.0",
    "https://iroka.dev/schemas/genes/g07.delegation-boundary/output/1.0.0",
    "https://iroka.dev/schemas/genes/g11.validator/input/1.0.0",
    "https://iroka.dev/schemas/genes/g11.validator/output/1.0.0",
    "https://iroka.dev/schemas/genes/g11.attestation/input/1.0.0",
    "https://iroka.dev/schemas/genes/g11.attestation/output/1.0.0",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmergencyStopUnavailable {
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum D5AuditSinkError {
    Unavailable,
}

/// Production audit boundary for D5. Test or volatile sinks must not implement it.
///
/// # Implementation contract
/// Implementations must provide durable append-only G11 audit, integrity-chain
/// verification and externally checkpointed state. ensure_integrity must fail
/// closed if any of those guarantees cannot be established.
pub trait D5DurableAuditSink: AuditSink + Send + Sync {
    fn ensure_integrity(&self, time: &TrustedTimeObservation) -> Result<(), D5AuditSinkError>;
}

/// Must read the live owner-governed emergency-stop coordinator on every call.
/// An unavailable state is a hard failure; callers must never default to false.
///
/// # Implementation contract
/// Implementations must report the authoritative live emergency-stop state and
/// return an error whenever that state cannot be established.
pub trait EmergencyStopState: Send + Sync {
    fn is_active(&self) -> Result<bool, EmergencyStopUnavailable>;
}

/// Trusted G01/G02 composition. The policy, emergency-stop provider, genesis,
/// trust verifier, Owner verifier and audit sink must be loaded by the trusted
/// application composition root, never from a request.
pub struct KernelD5Authority<'a, R, S: D5DurableAuditSink> {
    credential_verifier: &'a Ed25519CredentialVerifier<R>,
    owner_approval_verifier: &'a OwnerApprovalVerifier,
    genesis: &'a VerifiedGenesis,
    audit_sink: &'a S,
    policy: &'a Policy,
    expected_audience: &'a str,
    emergency_stop: &'a dyn EmergencyStopState,
}

impl<'a, R: RevocationChecker, S: D5DurableAuditSink> KernelD5Authority<'a, R, S> {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        credential_verifier: &'a Ed25519CredentialVerifier<R>,
        owner_approval_verifier: &'a OwnerApprovalVerifier,
        genesis: &'a VerifiedGenesis,
        audit_sink: &'a S,
        policy: &'a Policy,
        expected_audience: &'a str,
        emergency_stop: &'a dyn EmergencyStopState,
    ) -> Self {
        Self {
            credential_verifier,
            owner_approval_verifier,
            genesis,
            audit_sink,
            policy,
            expected_audience,
            emergency_stop,
        }
    }

    fn authorize(
        &self,
        compact_credential: &str,
        approval: Option<&SignedOwnerApproval>,
        time: &TrustedTimeObservation,
        task: &TaskEnvelope,
        request: &AdapterRequest,
    ) -> Result<String, D5AuthorizationFailure> {
        if self.expected_audience.trim().is_empty() || self.policy.version().trim().is_empty() {
            return Err(D5AuthorizationFailure::InvalidConfiguration);
        }
        self.audit_sink
            .ensure_integrity(time)
            .map_err(|_| D5AuthorizationFailure::AuditUnavailable)?;
        let identity_event_id = invocation_event_id(task, request, "g01-authentication");
        let authorization_event_id = invocation_event_id(task, request, "g02-authorization");
        let resource = brain_adapter_resource();
        let emergency_stop_active = self
            .emergency_stop
            .is_active()
            .map_err(|_| D5AuthorizationFailure::EmergencyStopUnavailable)?;
        let principal = match self.credential_verifier.authenticate_at(
            compact_credential,
            self.expected_audience,
            time,
        ) {
            Ok(principal) => principal,
            Err(error) => {
                let decision = record_authentication_failure_at(
                    self.audit_sink,
                    self.policy,
                    time,
                    &identity_event_id,
                    &task.correlation_id,
                    BRAIN_ADAPTER_INVOKE_CAPABILITY,
                    &resource,
                );
                if decision.code() == DecisionCode::Escalate {
                    return Err(D5AuthorizationFailure::Decision(DecisionCode::Escalate));
                }
                self.audit_sink
                    .ensure_integrity(time)
                    .map_err(|_| D5AuthorizationFailure::AuditUnavailable)?;
                return Err(D5AuthorizationFailure::Credential(error));
            }
        };
        let authorization_request = iroka_kernel::AuthorizationRequest::new(
            principal.subject(),
            BRAIN_ADAPTER_INVOKE_CAPABILITY,
            &resource,
            RiskLevel::High,
        );
        let decision = authorize_authenticated_with_owner_approval_at(
            &authorization_request,
            &principal,
            self.genesis,
            approval,
            self.owner_approval_verifier,
            self.audit_sink,
            self.policy,
            time,
            emergency_stop_active,
            &authorization_event_id,
            &task.correlation_id,
        );
        self.audit_sink
            .ensure_integrity(time)
            .map_err(|_| D5AuthorizationFailure::AuditUnavailable)?;
        match decision.code() {
            DecisionCode::Allow => Ok(principal.subject().to_owned()),
            code => Err(D5AuthorizationFailure::Decision(code)),
        }
    }

    fn policy_digest(&self) -> Result<String, iroka_kernel::PolicyDigestError> {
        self.policy.digest()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum D5AuthorizationFailure {
    Credential(CredentialError),
    Decision(DecisionCode),
    EmergencyStopUnavailable,
    InvalidConfiguration,
    AuditUnavailable,
}

fn authorization_failure_reason(error: D5AuthorizationFailure) -> &'static str {
    match error {
        D5AuthorizationFailure::Credential(CredentialError::RevocationUnavailable) => {
            "AUTHORITY_SERVICE_FAILURE"
        }
        D5AuthorizationFailure::Credential(_) => "G01_IDENTITY_REJECTED",
        D5AuthorizationFailure::Decision(DecisionCode::Deny) => "EXPLICIT_POLICY_DENIAL",
        D5AuthorizationFailure::Decision(DecisionCode::RequireApproval) => {
            "MISSING_REQUIRED_APPROVAL"
        }
        D5AuthorizationFailure::Decision(DecisionCode::Escalate) => "AUTHORITY_ESCALATION",
        D5AuthorizationFailure::Decision(DecisionCode::Allow)
        | D5AuthorizationFailure::EmergencyStopUnavailable
        | D5AuthorizationFailure::InvalidConfiguration
        | D5AuthorizationFailure::AuditUnavailable => "AUTHORITY_SERVICE_FAILURE",
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct G07DelegationInput {
    pub delegator_id: String,
    pub delegate_id: String,
    pub capability_subset: Vec<String>,
    pub expires_at: String,
    pub delegation_proof: String,
    pub provenance: Value,
    pub version_bound_evidence: Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct G07DelegationOutput {
    pub delegation_id: String,
    pub accepted: bool,
    pub effective_capabilities: Vec<String>,
    pub expiry: String,
    pub chain_digest: String,
    pub evidence: Value,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum G07DelegationError {
    Rejected,
    Unavailable,
}

/// # Implementation contract
/// Implementations must enforce the owner-approved G07 proof, chain, attenuation,
/// expiry and revocation rules and durably audit each decision before return.
pub trait G07DelegationVerifier: Send + Sync {
    /// Exact supported G07 gene contract version.
    fn contract_version(&self) -> &str;

    /// Must validate the exact G07 v1.0.0 input, current delegator authority,
    /// proof chain, capability attenuation, revocation and expiry using time.
    /// It must reject stale time observations and append the decision to the G11 audit sink before returning;
    /// audit failure is Unavailable and must never produce accepted=true.
    fn verify(
        &self,
        input: &G07DelegationInput,
        time: &TrustedTimeObservation,
        audit_sink: &dyn D5DurableAuditSink,
        event_id: &str,
        correlation_id: &str,
    ) -> Result<G07DelegationOutput, G07DelegationError>;
}

fn valid_gene_evidence(evidence: &Value) -> bool {
    evidence.is_object()
        && evidence.get("provenance").is_some_and(|value| {
            value.is_object() && !value.as_object().is_some_and(|map| map.is_empty())
        })
        && evidence.get("version_bound_evidence").is_some_and(|value| {
            value.is_object() && !value.as_object().is_some_and(|map| map.is_empty())
        })
}

fn has_unique_nonempty_values(values: &[String]) -> bool {
    let mut seen = std::collections::HashSet::with_capacity(values.len());
    values
        .iter()
        .all(|value| !value.trim().is_empty() && seen.insert(value.as_str()))
}

fn valid_delegation(
    input: &G07DelegationInput,
    output: &G07DelegationOutput,
    authenticated_delegate: &str,
) -> bool {
    input.delegate_id == authenticated_delegate
        && has_unique_nonempty_values(&input.capability_subset)
        && input
            .capability_subset
            .iter()
            .any(|capability| capability == BRAIN_ADAPTER_INVOKE_CAPABILITY)
        && input.provenance.is_object()
        && !input
            .provenance
            .as_object()
            .is_some_and(|map| map.is_empty())
        && input.version_bound_evidence.is_object()
        && !input
            .version_bound_evidence
            .as_object()
            .is_some_and(|map| map.is_empty())
        && output.accepted
        && !output.delegation_id.trim().is_empty()
        && !output.expiry.trim().is_empty()
        && !output.chain_digest.trim().is_empty()
        && valid_gene_evidence(&output.evidence)
        && has_unique_nonempty_values(&output.effective_capabilities)
        && output
            .effective_capabilities
            .iter()
            .all(|capability| input.capability_subset.contains(capability))
        && output
            .effective_capabilities
            .iter()
            .any(|capability| capability == BRAIN_ADAPTER_INVOKE_CAPABILITY)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct G11ValidatorInput {
    pub artifact_ref: String,
    pub contract_ids: Vec<String>,
    pub validator_version: String,
    pub policy_digest: String,
    pub provenance: Value,
    pub version_bound_evidence: Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct G11ValidatorOutput {
    pub validation_id: String,
    pub valid: bool,
    pub findings: Vec<Value>,
    pub validated_digest: String,
    pub validator_version: String,
    pub evidence: Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct G11AttestationInput {
    pub subject_digest: String,
    pub validation_ref: String,
    pub attester_id: String,
    pub key_ref: String,
    pub challenge_nonce: String,
    pub provenance: Value,
    pub version_bound_evidence: Value,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum G11VerificationStatus {
    Valid,
    Invalid,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct G11AttestationOutput {
    pub attestation_id: String,
    pub subject_digest: String,
    pub attester_id: String,
    pub signature: String,
    pub issued_at: String,
    pub verification_status: G11VerificationStatus,
    pub evidence: Value,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum G11AssuranceError {
    Rejected,
    Unavailable,
}

/// # Implementation contract
/// Implementations must call the authoritative G11 validator/attester, verify
/// the attestation independently, and durably audit both outcomes before return.
pub trait G11AssuranceProvider: Send + Sync {
    /// Version of the deployed G11 validator implementation, not its schema.
    fn validator_version(&self) -> &str;

    /// Execute the G11 validator gene against the exact artifact and contract pins.
    /// The provider must reject stale time observations and append a content-free
    /// G11 audit event using the supplied event_id/correlation_id before returning;
    /// audit failure is Unavailable.
    fn validate(
        &self,
        input: &G11ValidatorInput,
        time: &TrustedTimeObservation,
        audit_sink: &dyn D5DurableAuditSink,
        event_id: &str,
        correlation_id: &str,
    ) -> Result<G11ValidatorOutput, G11AssuranceError>;

    /// Create the schema-bound attestation request with a configured attester,
    /// key reference and fresh challenge nonce. Caller data cannot choose keys.
    fn prepare_attestation(
        &self,
        subject_digest: &str,
        validation_ref: &str,
        provenance: &Value,
        version_bound_evidence: &Value,
        time: &TrustedTimeObservation,
    ) -> Result<G11AttestationInput, G11AssuranceError>;

    /// Sign and independently verify the G11 attestation through the G11 owner.
    /// The provider must reject stale time observations and append the attestation
    /// outcome to G11 audit before return.
    fn attest(
        &self,
        input: &G11AttestationInput,
        time: &TrustedTimeObservation,
        audit_sink: &dyn D5DurableAuditSink,
        event_id: &str,
        correlation_id: &str,
    ) -> Result<G11AttestationOutput, G11AssuranceError>;
}

fn valid_validator_output(input: &G11ValidatorInput, output: &G11ValidatorOutput) -> bool {
    output.valid
        // Until the G11 finding disposition policy is separately pinned, fail
        // closed on any finding rather than guessing which severities block.
        && output.findings.is_empty()
        && !output.validation_id.trim().is_empty()
        && output.validated_digest == input.artifact_ref
        && output.validator_version == input.validator_version
        && valid_gene_evidence(&output.evidence)
}

fn valid_attestation_input(
    input: &G11AttestationInput,
    subject_digest: &str,
    validation_ref: &str,
) -> bool {
    input.subject_digest == subject_digest
        && input.validation_ref == validation_ref
        && !input.attester_id.trim().is_empty()
        && !input.key_ref.trim().is_empty()
        && !input.challenge_nonce.trim().is_empty()
        && input.provenance.is_object()
        && !input
            .provenance
            .as_object()
            .is_some_and(|map| map.is_empty())
        && input.version_bound_evidence.is_object()
        && !input
            .version_bound_evidence
            .as_object()
            .is_some_and(|map| map.is_empty())
}

fn valid_attestation_output(input: &G11AttestationInput, output: &G11AttestationOutput) -> bool {
    !output.attestation_id.trim().is_empty()
        && output.subject_digest == input.subject_digest
        && output.attester_id == input.attester_id
        && !output.signature.trim().is_empty()
        && !output.issued_at.trim().is_empty()
        && output.verification_status == G11VerificationStatus::Valid
        && valid_gene_evidence(&output.evidence)
}

/// Execute the D1 adapter only after G01, G02, optional G07, and mandatory G11
/// gates have succeeded. One Kernel-issued time observation is reused throughout.
#[allow(clippy::too_many_arguments)]
pub fn run_with_inga_v2_authorized<R, S, D, A>(
    task: &TaskEnvelope,
    request: &AdapterRequest,
    adapter: &PinnedIngaAdapter,
    control: &ExecutionControl,
    compact_credential: &str,
    owner_approval: Option<&SignedOwnerApproval>,
    delegation: Option<&G07DelegationInput>,
    authority: &KernelD5Authority<'_, R, S>,
    delegation_verifier: &D,
    assurance_provider: &A,
) -> ResultEnvelopeV2
where
    R: RevocationChecker,
    S: D5DurableAuditSink,
    D: G07DelegationVerifier,
    A: G11AssuranceProvider,
{
    if control.stop_reason().is_some() {
        return run_with_inga_v2(task, request, adapter, control);
    }
    if !control.deadline_within(std::time::Duration::from_secs(30)) {
        return not_invoked(task, "EXECUTION_LIMIT_UNAVAILABLE");
    }

    let time = match TrustedClock::observe() {
        Ok(time) => time,
        Err(_) => return not_invoked(task, "AUTHORITY_SERVICE_FAILURE"),
    };

    let authorization =
        authority.authorize(compact_credential, owner_approval, &time, task, request);
    if control.stop_reason().is_some() {
        return run_with_inga_v2(task, request, adapter, control);
    }
    let authenticated_subject = match authorization {
        Ok(subject) => subject,
        Err(error) => return not_invoked(task, authorization_failure_reason(error)),
    };

    if !time.is_fresh() {
        return not_invoked(task, "AUTHORITY_SERVICE_FAILURE");
    }
    if let Some(delegation_input) = delegation {
        if delegation_verifier.contract_version() != "1.0.0" {
            return not_invoked(task, "DELEGATION_REJECTED");
        }
        if delegation_input.delegator_id.trim().is_empty()
            || delegation_input.delegate_id.trim().is_empty()
            || !has_unique_nonempty_values(&delegation_input.capability_subset)
            || !delegation_input
                .capability_subset
                .iter()
                .any(|capability| capability == BRAIN_ADAPTER_INVOKE_CAPABILITY)
            || !delegation_input.provenance.is_object()
            || delegation_input
                .provenance
                .as_object()
                .is_some_and(|map| map.is_empty())
            || !delegation_input.version_bound_evidence.is_object()
            || delegation_input
                .version_bound_evidence
                .as_object()
                .is_some_and(|map| map.is_empty())
            || delegation_input.delegation_proof.trim().is_empty()
            || delegation_input.expires_at.trim().is_empty()
        {
            return not_invoked(task, "DELEGATION_REJECTED");
        }
        let delegation_event_id = invocation_event_id(task, request, "g07-delegation");
        let delegation_result = delegation_verifier.verify(
            delegation_input,
            &time,
            authority.audit_sink,
            &delegation_event_id,
            &task.correlation_id,
        );
        if control.stop_reason().is_some() {
            return run_with_inga_v2(task, request, adapter, control);
        }
        if authority.audit_sink.ensure_integrity(&time).is_err() {
            return not_invoked(task, "AUTHORITY_SERVICE_FAILURE");
        }
        let delegation_output = match delegation_result {
            Ok(output) => output,
            Err(G07DelegationError::Rejected) => return not_invoked(task, "DELEGATION_REJECTED"),
            Err(G07DelegationError::Unavailable) => {
                return not_invoked(task, "AUTHORITY_SERVICE_FAILURE")
            }
        };
        if control.stop_reason().is_some() {
            return run_with_inga_v2(task, request, adapter, control);
        }
        if !valid_delegation(delegation_input, &delegation_output, &authenticated_subject) {
            return not_invoked(task, "DELEGATION_REJECTED");
        }
    }

    let provenance = adapter.provenance();
    if provenance.adapter_id != D1_ADAPTER_ID
        || provenance.contract_id != D1_CONTRACT_ID
        || provenance.contract_version != D1_CONTRACT_VERSION
        || provenance.inga_source_commit != INGA_SOURCE_COMMIT
        || provenance.inga_build_digest != INGA_BUILD_DIGEST
        || provenance.circuit_id != D1_CIRCUIT_ID
        || provenance.circuit_manifest_digest != CIRCUIT_MANIFEST_BLOB
    {
        return not_invoked(task, "REGISTRATION_SERVICE_FAILURE");
    }

    let policy_digest = match authority.policy_digest() {
        Ok(digest) => digest,
        Err(_) => return not_invoked(task, "ASSURANCE_SERVICE_FAILURE"),
    };
    let provenance_value = json!({
        "repository": "akefadaka-git/iroka",
        "adapter_id": provenance.adapter_id,
        "adapter_contract_id": provenance.contract_id,
        "adapter_contract_version": provenance.contract_version,
        "inga_source_commit": provenance.inga_source_commit,
        "inga_build_digest": provenance.inga_build_digest,
        "circuit_id": provenance.circuit_id,
        "circuit_manifest_digest": provenance.circuit_manifest_digest,
        "memory_access": false,
        "persistence": false,
        "training": false,
        "external_provider_execution": false,
        "protected_effects": false
    });
    let version_bound_evidence = json!({
        "d1_contract_id": D1_CONTRACT_ID,
        "d1_contract_version": D1_CONTRACT_VERSION,
        "d4_integration_spec_version": D4_INTEGRATION_SPEC_VERSION,
        "brain_base_sha": BRAIN_INTEGRATION_BASE_SHA,
        "circuit_manifest_source_commit": "71d34b017c307eae9186e29e25c4675f04c7bcbe",
        "inga_source_commit": INGA_SOURCE_COMMIT,
        "inga_build_digest": INGA_BUILD_DIGEST,
        "circuit_manifest_digest": CIRCUIT_MANIFEST_BLOB,
        "result_v2_schema_id": RESULT_V2_SCHEMA_ID,
        "result_v2_contract_version": RESULT_V2_CONTRACT_VERSION,
        "g11_validator_schema_version": G11_VALIDATOR_SCHEMA_VERSION,
        "g11_validator_implementation_version": assurance_provider.validator_version(),
        "pinned_contract_ids": PINNED_CONTRACT_IDS,
        "contract_docs_snapshot_commit": "0968221b55563a9aacbec4fa499fdac7679e9915",
        "authoritative_contract_blobs": {
            "g01_identity": "bb3786ba04b5163b39896d871a1447ec757759b7",
            "g01_credential_verification": "d64a33f360c23b737f1d3e775369d47219a26212",
            "g02_governance": "5bfdaab549b8879e2d3dabe46fa593fe6e412bae",
            "g11_assurance": "3373a0ac3ed2a1f6a17d128064150ef0f278d352",
            "g11_audit_integrity": "69aa4f5dd02255ff05f47a0b60fc8195c72ac060"
        },
        "gene_schema_snapshot_commit": "61354cfa06fb2b17d488c248e9cb6939e192097a",
        "owner_approved_gene_io_baseline": "df9df652e4d6e0f5b523f50b7016d06f31598e75",
        "gene_schema_blobs": {
            "g01_identity_root_input": "8ad605390250290a94784974bc7cb43f2535a0f4",
            "g01_identity_root_output": "896fce0d6265c0936dd5e41b6e182649e0758d23",
            "g02_owner_governance_input": "6740749eb5ba5179dd9800196dfaf50bd7748888",
            "g02_owner_governance_output": "266b841931d3901b950727ce57f9f922b1548c7c",
            "g07_delegation_boundary_input": "e997c10c79cb029004c153d4abe67968537c9257",
            "g07_delegation_boundary_output": "1c6220ad59a63a53b4b5c6507798f1e4525a528a",
            "g11_validator_input": "cbcaf37ce8858aab084a7478e8b694a3449ffc49",
            "g11_validator_output": "9ab64175faa162d78449267632c2f093eeef396c",
            "g11_attestation_input": "449cbc622c0b0b49145a8fce3e1b9e8163fc4ea1",
            "g11_attestation_output": "88ac9a17b91dd181fa607255c873f4e0b1dfbb5b"
        },
        "policy_version": authority.policy.version(),
        "policy_digest": policy_digest.clone(),
        "trusted_time_observation_max_age_seconds": 30,
        "max_execution_window_ms": 30_000,
        "g05_memory_access": false,
        "g05_classification_authority": "G05-only",
        "g10_learning_or_mutation": false
    });
    let validator_version = assurance_provider.validator_version();
    if validator_version.trim().is_empty() {
        return not_invoked(task, "ASSURANCE_SERVICE_FAILURE");
    }
    let validator_input = G11ValidatorInput {
        artifact_ref: INGA_BUILD_DIGEST.to_owned(),
        contract_ids: PINNED_CONTRACT_IDS
            .iter()
            .map(|id| (*id).to_owned())
            .collect(),
        validator_version: validator_version.to_owned(),
        policy_digest,
        provenance: provenance_value.clone(),
        version_bound_evidence: version_bound_evidence.clone(),
    };
    if !time.is_fresh() {
        return not_invoked(task, "ASSURANCE_SERVICE_FAILURE");
    }
    let validation_event_id = invocation_event_id(task, request, "g11-validator");
    let validation_result = assurance_provider.validate(
        &validator_input,
        &time,
        authority.audit_sink,
        &validation_event_id,
        &task.correlation_id,
    );
    if control.stop_reason().is_some() {
        return run_with_inga_v2(task, request, adapter, control);
    }
    if authority.audit_sink.ensure_integrity(&time).is_err() {
        return not_invoked(task, "ASSURANCE_SERVICE_FAILURE");
    }
    let validation = match validation_result {
        Ok(output) => output,
        Err(G11AssuranceError::Rejected) => return not_invoked(task, "MISSING_REQUIRED_ASSURANCE"),
        Err(G11AssuranceError::Unavailable) => {
            return not_invoked(task, "ASSURANCE_SERVICE_FAILURE")
        }
    };
    if control.stop_reason().is_some() {
        return run_with_inga_v2(task, request, adapter, control);
    }
    if !valid_validator_output(&validator_input, &validation) {
        return not_invoked(task, "MISSING_REQUIRED_ASSURANCE");
    }

    if !time.is_fresh() {
        return not_invoked(task, "ASSURANCE_SERVICE_FAILURE");
    }
    let attestation_input = match assurance_provider.prepare_attestation(
        &validation.validated_digest,
        &validation.validation_id,
        &provenance_value,
        &version_bound_evidence,
        &time,
    ) {
        Ok(input) => input,
        Err(G11AssuranceError::Rejected) => return not_invoked(task, "MISSING_REQUIRED_ASSURANCE"),
        Err(G11AssuranceError::Unavailable) => {
            return not_invoked(task, "ASSURANCE_SERVICE_FAILURE")
        }
    };
    if control.stop_reason().is_some() {
        return run_with_inga_v2(task, request, adapter, control);
    }
    if !valid_attestation_input(
        &attestation_input,
        &validation.validated_digest,
        &validation.validation_id,
    ) {
        return not_invoked(task, "MISSING_REQUIRED_ASSURANCE");
    }
    if !time.is_fresh() {
        return not_invoked(task, "ASSURANCE_SERVICE_FAILURE");
    }
    let attestation_event_id = invocation_event_id(task, request, "g11-attestation");
    let attestation_result = assurance_provider.attest(
        &attestation_input,
        &time,
        authority.audit_sink,
        &attestation_event_id,
        &task.correlation_id,
    );
    if control.stop_reason().is_some() {
        return run_with_inga_v2(task, request, adapter, control);
    }
    if authority.audit_sink.ensure_integrity(&time).is_err() {
        return not_invoked(task, "ASSURANCE_SERVICE_FAILURE");
    }
    let attestation = match attestation_result {
        Ok(output) => output,
        Err(G11AssuranceError::Rejected) => return not_invoked(task, "MISSING_REQUIRED_ASSURANCE"),
        Err(G11AssuranceError::Unavailable) => {
            return not_invoked(task, "ASSURANCE_SERVICE_FAILURE")
        }
    };
    if control.stop_reason().is_some() {
        return run_with_inga_v2(task, request, adapter, control);
    }
    if !valid_attestation_output(&attestation_input, &attestation) {
        return not_invoked(task, "MISSING_REQUIRED_ASSURANCE");
    }

    if !time.is_fresh() {
        return not_invoked(task, "AUTHORITY_SERVICE_FAILURE");
    }
    let mut envelope = run_with_inga_v2(task, request, adapter, control);
    if matches!(
        &envelope.adapter_invocation,
        crate::AdapterInvocation::Invoked { .. }
    ) {
        // This reference identifies the attested adapter artifact only; the
        // result itself remains NotVerified until separately verified.
        envelope.result.verification.assurance_ref = Some(attestation.attestation_id);
    }
    envelope
}

#[cfg(test)]
mod tests {
    use super::*;

    fn delegation_input() -> G07DelegationInput {
        G07DelegationInput {
            delegator_id: "principal:owner".to_owned(),
            delegate_id: "principal:delegate".to_owned(),
            capability_subset: vec![BRAIN_ADAPTER_INVOKE_CAPABILITY.to_owned()],
            expires_at: "2030-01-01T00:00:00Z".to_owned(),
            delegation_proof: "signed-proof".to_owned(),
            provenance: json!({"source":"g07"}),
            version_bound_evidence: json!({"schema":"g07.v1"}),
        }
    }

    fn delegation_output() -> G07DelegationOutput {
        G07DelegationOutput {
            delegation_id: "delegation:1".to_owned(),
            accepted: true,
            effective_capabilities: vec![BRAIN_ADAPTER_INVOKE_CAPABILITY.to_owned()],
            expiry: "2030-01-01T00:00:00Z".to_owned(),
            chain_digest: "sha256:chain".to_owned(),
            evidence: json!({"provenance":{"source":"g07"},"version_bound_evidence":{"schema":"g07.v1"}}),
        }
    }

    #[test]
    fn g07_result_must_bind_delegate_and_attenuate_capabilities() {
        let input = delegation_input();
        let output = delegation_output();
        assert!(valid_delegation(&input, &output, "principal:delegate"));
        assert!(!valid_delegation(&input, &output, "principal:other"));
        let mut overbroad = output.clone();
        overbroad
            .effective_capabilities
            .push("admin.root".to_owned());
        assert!(!valid_delegation(&input, &overbroad, "principal:delegate"));
    }

    #[test]
    fn g11_validator_result_must_match_exact_artifact_and_contract_version() {
        let input = G11ValidatorInput {
            artifact_ref: "git-blob-sha1:artifact".to_owned(),
            contract_ids: vec!["d1@1.0.0".to_owned()],
            validator_version: G11_VALIDATOR_SCHEMA_VERSION.to_owned(),
            policy_digest: "sha256:policy".to_owned(),
            provenance: json!({"adapter":"inga"}),
            version_bound_evidence: json!({"d4":"0.1.0"}),
        };
        let output = G11ValidatorOutput {
            validation_id: "validation:1".to_owned(),
            valid: true,
            findings: Vec::new(),
            validated_digest: input.artifact_ref.clone(),
            validator_version: input.validator_version.clone(),
            evidence: json!({"provenance":{"source":"g11-validator"},"version_bound_evidence":{"schema":"g11-validator.v1"}}),
        };
        assert!(valid_validator_output(&input, &output));
        let mut substituted = output;
        substituted.validated_digest = "git-blob-sha1:other".to_owned();
        assert!(!valid_validator_output(&input, &substituted));
    }

    #[test]
    fn g11_attestation_must_bind_validated_subject_and_verification() {
        let input = G11AttestationInput {
            subject_digest: "git-blob-sha1:artifact".to_owned(),
            validation_ref: "validation:1".to_owned(),
            attester_id: "g11-attester".to_owned(),
            key_ref: "key:g11".to_owned(),
            challenge_nonce: "nonce:1".to_owned(),
            provenance: json!({"source":"g11"}),
            version_bound_evidence: json!({"schema":"g11.v1"}),
        };
        let output = G11AttestationOutput {
            attestation_id: "attestation:1".to_owned(),
            subject_digest: input.subject_digest.clone(),
            attester_id: input.attester_id.clone(),
            signature: "opaque-signature".to_owned(),
            issued_at: "2026-12-24T00:00:00Z".to_owned(),
            verification_status: G11VerificationStatus::Valid,
            evidence: json!({"provenance":{"source":"g11-attestation"},"version_bound_evidence":{"schema":"g11-attestation.v1"}}),
        };
        assert!(valid_attestation_input(
            &input,
            "git-blob-sha1:artifact",
            "validation:1"
        ));
        assert!(valid_attestation_output(&input, &output));
        let mut invalid = output;
        invalid.verification_status = G11VerificationStatus::Invalid;
        assert!(!valid_attestation_output(&input, &invalid));
    }
}
