//! Version-pinned D1 adapter boundary for the deterministic INGA circuit.
//!
//! This adapter accepts explicit fixed-point values only. It does not encode
//! task text, access memory, learn, persist, call providers, or authorize effects.

use crate::neurogenetic::{
    ActivationFunction, BrainRegion, CellInput, CellKind, CellStatus, CircuitEvaluation,
    ComputationalCell, NetworkTopology, NeuralCircuit, NeuralNetwork, PlasticityPolicy, Synapse,
    SynapsePolarity, NEUROGENETIC_CONTRACT_VERSION, WEIGHT_SCALE,
};
use crate::{
    critique, validate_plan, AdapterInvocation, AdapterOutcome, Answer, CriticRecommendation,
    ExecutionControl, ModelAttribution, ModelOutput, ResourceUsage, ResultEnvelope,
    ResultEnvelopeV2, ResultStatus, TaskEnvelope, TerminationReason, Verification,
    VerificationStatus, RESULT_V2_CONTRACT_VERSION, RESULT_V2_SCHEMA_ID,
};
use serde::{Deserialize, Serialize};
use std::time::Instant;

pub const D1_ADAPTER_ID: &str = "inga.deterministic.fixed-point.v1";
pub const D1_CONTRACT_ID: &str = "iroka.brain.neural-model-adapter";
pub const D1_CONTRACT_VERSION: &str = "1.0.0";
pub const D1_REQUEST_SCHEMA_ID: &str = "iroka.inga.adapter.request.v1";
pub const D1_CIRCUIT_ID: &str = "inga.synthetic.two-input-one-output.v1";
pub const D1_NETWORK_ID: &str = "inga.synthetic.weighted-mean.v1";
pub const INGA_SOURCE_COMMIT: &str = "80ac0530bbe44065c7ab6a18d745f8dbd7f61e49";
pub const INGA_BUILD_DIGEST: &str = env!("IROKA_INGA_BUILD_DIGEST");
pub const CIRCUIT_MANIFEST_BLOB: &str = "git-blob-sha1:c4251e43a5575870b3114b7eed01dc14b5a83d82";
pub const CIRCUIT_MANIFEST_DIGEST: &str = env!("IROKA_CIRCUIT_MANIFEST_DIGEST");
const MAX_CELLS: usize = 3;
const MAX_SYNAPSES: usize = 2;
const INPUT_LEFT: &str = "input_left";
const INPUT_RIGHT: &str = "input_right";
const OUTPUT: &str = "output";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdapterNegotiationRequest {
    pub contract_id: String,
    pub requested_contract_version: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdapterCapabilities {
    pub contract_id: String,
    pub contract_version: String,
    pub deterministic: bool,
    pub fixed_point_scale: u32,
    pub input_cell_ids: Vec<String>,
    pub output_cell_ids: Vec<String>,
    pub maximum_cells: usize,
    pub maximum_synapses: usize,
    pub memory_access: bool,
    pub persistence: bool,
    pub training: bool,
    pub protected_effects: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterNegotiation {
    pub selected_contract_version: String,
    pub capabilities: AdapterCapabilities,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdapterNegotiationError {
    UnsupportedContract,
    UnsupportedMajorVersion,
    UnsupportedContractVersion,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdapterRequest {
    pub schema_id: String,
    pub contract_id: String,
    pub contract_version: String,
    pub request_id: String,
    pub task_id: String,
    pub correlation_id: String,
    pub circuit_id: String,
    pub inputs: Vec<CellInput>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdapterRequestError {
    UnsupportedSchema,
    UnsupportedContract,
    UnsupportedMajorVersion,
    UnsupportedContractVersion,
    MissingIdentifier,
    TaskBindingMismatch,
    UnsupportedCircuit,
    InvalidInputCount,
    DuplicateInput,
    UnknownInput,
    InputOutOfRange,
    InputTooLarge,
}

#[derive(Debug, Clone)]
pub struct ValidatedAdapterRequest {
    request_id: String,
    inputs: [CellInput; 2],
    input_bytes: usize,
    max_output_bytes: usize,
}

impl ValidatedAdapterRequest {
    pub fn request_id(&self) -> &str {
        &self.request_id
    }

    pub fn inputs(&self) -> &[CellInput; 2] {
        &self.inputs
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterProvenance {
    pub adapter_id: String,
    pub contract_id: String,
    pub contract_version: String,
    pub inga_source_commit: String,
    pub inga_build_digest: String,
    pub circuit_id: String,
    pub circuit_manifest_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterResourceUsage {
    pub input_bytes: usize,
    pub output_bytes: usize,
    pub cells_evaluated: usize,
    pub synapses_evaluated: usize,
    pub elapsed_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterResult {
    pub outcome: AdapterOutcome,
    pub output: Option<CircuitEvaluation>,
    pub error_code: Option<String>,
    pub provenance: AdapterProvenance,
    pub resource_usage: AdapterResourceUsage,
}

pub trait NeuralModelAdapter {
    fn negotiate(
        &self,
        request: &AdapterNegotiationRequest,
    ) -> Result<AdapterNegotiation, AdapterNegotiationError>;

    fn validate_request(
        &self,
        task: &TaskEnvelope,
        request: &AdapterRequest,
    ) -> Result<ValidatedAdapterRequest, AdapterRequestError>;

    fn execute(
        &self,
        request: &ValidatedAdapterRequest,
        control: &ExecutionControl,
    ) -> AdapterResult;
}

#[derive(Debug, Clone)]
pub struct PinnedIngaAdapter {
    network: NeuralNetwork,
    circuit: NeuralCircuit,
}

impl Default for PinnedIngaAdapter {
    fn default() -> Self {
        Self::new()
    }
}

impl PinnedIngaAdapter {
    pub fn new() -> Self {
        let cell = |cell_id: &str, kind: CellKind| ComputationalCell {
            cell_id: cell_id.to_owned(),
            kind,
            region: BrainRegion::SpatialRelational,
            status: CellStatus::StructurallyVerified,
            contract_version: NEUROGENETIC_CONTRACT_VERSION.to_owned(),
            activation: ActivationFunction::ClippedLinear,
        };
        let network = NeuralNetwork {
            network_id: D1_NETWORK_ID.to_owned(),
            topology: NetworkTopology::FeedForward,
            cells: vec![
                cell(INPUT_LEFT, CellKind::SensoryNeuron),
                cell(INPUT_RIGHT, CellKind::SensoryNeuron),
                cell(OUTPUT, CellKind::MotorNeuron),
            ],
            synapses: vec![
                Synapse {
                    synapse_id: "left-half".to_owned(),
                    source_cell_id: INPUT_LEFT.to_owned(),
                    destination_cell_id: OUTPUT.to_owned(),
                    weight_micros: WEIGHT_SCALE / 2,
                    polarity: SynapsePolarity::Excitatory,
                    plasticity: PlasticityPolicy::Frozen,
                },
                Synapse {
                    synapse_id: "right-half".to_owned(),
                    source_cell_id: INPUT_RIGHT.to_owned(),
                    destination_cell_id: OUTPUT.to_owned(),
                    weight_micros: WEIGHT_SCALE / 2,
                    polarity: SynapsePolarity::Excitatory,
                    plasticity: PlasticityPolicy::Frozen,
                },
            ],
        };
        let circuit = NeuralCircuit {
            circuit_id: D1_CIRCUIT_ID.to_owned(),
            contract_version: NEUROGENETIC_CONTRACT_VERSION.to_owned(),
            region: BrainRegion::SpatialRelational,
            network_id: D1_NETWORK_ID.to_owned(),
            input_cell_ids: vec![INPUT_LEFT.to_owned(), INPUT_RIGHT.to_owned()],
            output_cell_ids: vec![OUTPUT.to_owned()],
        };
        Self { network, circuit }
    }

    pub fn provenance(&self) -> AdapterProvenance {
        AdapterProvenance {
            adapter_id: D1_ADAPTER_ID.to_owned(),
            contract_id: D1_CONTRACT_ID.to_owned(),
            contract_version: D1_CONTRACT_VERSION.to_owned(),
            inga_source_commit: INGA_SOURCE_COMMIT.to_owned(),
            inga_build_digest: INGA_BUILD_DIGEST.to_owned(),
            circuit_id: D1_CIRCUIT_ID.to_owned(),
            circuit_manifest_digest: CIRCUIT_MANIFEST_DIGEST.to_owned(),
        }
    }

    fn validate_pinned_profile(&self) -> bool {
        self.network.network_id == D1_NETWORK_ID
            && self.network.cells.len() == MAX_CELLS
            && self.network.synapses.len() == MAX_SYNAPSES
            && self.circuit.circuit_id == D1_CIRCUIT_ID
            && self.circuit.validate(&self.network).is_ok()
            && self.network.cells.iter().all(|cell| {
                cell.status == CellStatus::StructurallyVerified
                    && cell.contract_version == NEUROGENETIC_CONTRACT_VERSION
            })
            && self.network.synapses.iter().all(|edge| {
                edge.plasticity == PlasticityPolicy::Frozen && edge.weight_micros <= WEIGHT_SCALE
            })
    }
}

impl NeuralModelAdapter for PinnedIngaAdapter {
    fn negotiate(
        &self,
        request: &AdapterNegotiationRequest,
    ) -> Result<AdapterNegotiation, AdapterNegotiationError> {
        if request.contract_id != D1_CONTRACT_ID {
            return Err(AdapterNegotiationError::UnsupportedContract);
        }
        let major = request
            .requested_contract_version
            .split('.')
            .next()
            .and_then(|part| part.parse::<u16>().ok());
        if major != Some(1) {
            return Err(AdapterNegotiationError::UnsupportedMajorVersion);
        }
        if request.requested_contract_version != D1_CONTRACT_VERSION {
            return Err(AdapterNegotiationError::UnsupportedContractVersion);
        }
        Ok(AdapterNegotiation {
            selected_contract_version: D1_CONTRACT_VERSION.to_owned(),
            capabilities: AdapterCapabilities {
                contract_id: D1_CONTRACT_ID.to_owned(),
                contract_version: D1_CONTRACT_VERSION.to_owned(),
                deterministic: true,
                fixed_point_scale: WEIGHT_SCALE,
                input_cell_ids: vec![INPUT_LEFT.to_owned(), INPUT_RIGHT.to_owned()],
                output_cell_ids: vec![OUTPUT.to_owned()],
                maximum_cells: MAX_CELLS,
                maximum_synapses: MAX_SYNAPSES,
                memory_access: false,
                persistence: false,
                training: false,
                protected_effects: false,
            },
        })
    }

    fn validate_request(
        &self,
        task: &TaskEnvelope,
        request: &AdapterRequest,
    ) -> Result<ValidatedAdapterRequest, AdapterRequestError> {
        if request.schema_id != D1_REQUEST_SCHEMA_ID {
            return Err(AdapterRequestError::UnsupportedSchema);
        }
        if request.contract_id != D1_CONTRACT_ID {
            return Err(AdapterRequestError::UnsupportedContract);
        }
        let major = request
            .contract_version
            .split('.')
            .next()
            .and_then(|part| part.parse::<u16>().ok());
        if major != Some(1) {
            return Err(AdapterRequestError::UnsupportedMajorVersion);
        }
        if request.contract_version != D1_CONTRACT_VERSION {
            return Err(AdapterRequestError::UnsupportedContractVersion);
        }
        if request.request_id.trim().is_empty()
            || request.task_id.trim().is_empty()
            || request.correlation_id.trim().is_empty()
        {
            return Err(AdapterRequestError::MissingIdentifier);
        }
        if request.task_id != task.task_id || request.correlation_id != task.correlation_id {
            return Err(AdapterRequestError::TaskBindingMismatch);
        }
        if request.circuit_id != D1_CIRCUIT_ID || !self.validate_pinned_profile() {
            return Err(AdapterRequestError::UnsupportedCircuit);
        }
        if request.inputs.len() != 2 {
            return Err(AdapterRequestError::InvalidInputCount);
        }
        let mut left = None;
        let mut right = None;
        for input in &request.inputs {
            if input.value_micros < -(WEIGHT_SCALE as i32)
                || input.value_micros > WEIGHT_SCALE as i32
            {
                return Err(AdapterRequestError::InputOutOfRange);
            }
            match input.cell_id.as_str() {
                INPUT_LEFT if left.is_none() => left = Some(input.clone()),
                INPUT_RIGHT if right.is_none() => right = Some(input.clone()),
                INPUT_LEFT | INPUT_RIGHT => return Err(AdapterRequestError::DuplicateInput),
                _ => return Err(AdapterRequestError::UnknownInput),
            }
        }
        let inputs = [
            left.ok_or(AdapterRequestError::InvalidInputCount)?,
            right.ok_or(AdapterRequestError::InvalidInputCount)?,
        ];
        let input_bytes = serde_json::to_vec(request)
            .map_err(|_| AdapterRequestError::InputTooLarge)?
            .len();
        if input_bytes > task.constraints.max_input_bytes {
            return Err(AdapterRequestError::InputTooLarge);
        }
        Ok(ValidatedAdapterRequest {
            request_id: request.request_id.clone(),
            inputs,
            input_bytes,
            max_output_bytes: task.constraints.max_output_tokens.saturating_mul(32),
        })
    }

    fn execute(
        &self,
        request: &ValidatedAdapterRequest,
        control: &ExecutionControl,
    ) -> AdapterResult {
        let started = Instant::now();
        let provenance = self.provenance();
        let result = |outcome, output, error_code, output_bytes| AdapterResult {
            outcome,
            output,
            error_code,
            provenance: provenance.clone(),
            resource_usage: AdapterResourceUsage {
                input_bytes: request.input_bytes,
                output_bytes,
                cells_evaluated: MAX_CELLS,
                synapses_evaluated: MAX_SYNAPSES,
                elapsed_ms: started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64,
            },
        };

        if let Err(error) = control.check() {
            let (outcome, code) = match error {
                crate::AdapterError::Cancelled => (AdapterOutcome::Cancelled, "ADAPTER_CANCELLED"),
                crate::AdapterError::TimedOut => (AdapterOutcome::TimedOut, "ADAPTER_TIMEOUT"),
                _ => (AdapterOutcome::Failed, "ADAPTER_CONTROL_FAILURE"),
            };
            return result(outcome, None, Some(code.to_owned()), 0);
        }

        let evaluated = self.circuit.evaluate(&self.network, &request.inputs);
        let output = match evaluated {
            Ok(output) => output,
            Err(_) => {
                return result(
                    AdapterOutcome::Failed,
                    None,
                    Some("CIRCUIT_EVALUATION_FAILED".to_owned()),
                    0,
                );
            }
        };

        if let Err(error) = control.check() {
            let (outcome, code) = match error {
                crate::AdapterError::Cancelled => (AdapterOutcome::Cancelled, "ADAPTER_CANCELLED"),
                crate::AdapterError::TimedOut => (AdapterOutcome::TimedOut, "ADAPTER_TIMEOUT"),
                _ => (AdapterOutcome::Failed, "ADAPTER_CONTROL_FAILURE"),
            };
            return result(outcome, None, Some(code.to_owned()), 0);
        }

        let output_bytes = serde_json::to_vec(&output).map_or(usize::MAX, |bytes| bytes.len());
        if output_bytes > request.max_output_bytes {
            return result(
                AdapterOutcome::Failed,
                None,
                Some("ADAPTER_OUTPUT_LIMIT_EXCEEDED".to_owned()),
                output_bytes,
            );
        }
        result(AdapterOutcome::Completed, Some(output), None, output_bytes)
    }
}

struct ResultDetails {
    status: ResultStatus,
    answer: Option<Answer>,
    termination: TerminationReason,
    input_units: usize,
    output_units: usize,
    elapsed_ms: u64,
    unresolved: Vec<String>,
}

fn base_result(task: &TaskEnvelope, details: ResultDetails) -> ResultEnvelope {
    ResultEnvelope {
        schema_id: RESULT_V2_SCHEMA_ID.to_owned(),
        contract_version: RESULT_V2_CONTRACT_VERSION.to_owned(),
        task_id: task.task_id.clone(),
        correlation_id: task.correlation_id.clone(),
        status: details.status,
        answer: details.answer,
        claims: Vec::new(),
        assumptions: vec![
            "The selected INGA circuit computes a deterministic weighted mean of two explicit fixed-point inputs.".to_owned(),
            "No natural-language encoding, semantic reasoning, memory access, learning, persistence or protected effect is performed.".to_owned(),
        ],
        unresolved_questions: details.unresolved,
        uncertainty: "Numeric output is deterministic within the pinned synthetic circuit; it is not a semantic or factual answer.".to_owned(),
        model_attribution: ModelAttribution {
            adapter_id: D1_ADAPTER_ID.to_owned(),
            model_id: D1_CIRCUIT_ID.to_owned(),
            model_version: INGA_BUILD_DIGEST.to_owned(),
        },
        termination: details.termination,
        resource_usage: ResourceUsage {
            input_units: details.input_units,
            output_units: details.output_units,
            elapsed_ms: details.elapsed_ms,
        },
        verification: Verification {
            status: VerificationStatus::NotVerified,
            assurance_ref: None,
        },
    }
}

fn not_invoked(task: &TaskEnvelope, reason_code: &str) -> ResultEnvelopeV2 {
    let (status, termination) = if reason_code == "CANCELLED_BEFORE_INVOCATION" {
        (ResultStatus::Cancelled, TerminationReason::Cancellation)
    } else if reason_code == "TIMED_OUT_BEFORE_INVOCATION" {
        (ResultStatus::TimedOut, TerminationReason::Timeout)
    } else if reason_code.starts_with("GOVERNANCE_ESCALATION")
        || reason_code.starts_with("ASSURANCE_REQUIRED")
    {
        (ResultStatus::Abstained, TerminationReason::Abstention)
    } else if reason_code.starts_with("AUTHORITY_SERVICE_FAILURE")
        || reason_code.starts_with("ASSURANCE_SERVICE_FAILURE")
        || reason_code == "BRAIN_RESULT_V2_VALIDATION_FAILED"
    {
        (ResultStatus::Failed, TerminationReason::ProviderError)
    } else {
        (ResultStatus::Denied, TerminationReason::ValidationError)
    };
    ResultEnvelopeV2 {
        result: base_result(
            task,
            ResultDetails {
                status,
                answer: None,
                termination,
                input_units: 0,
                output_units: 0,
                elapsed_ms: 0,
                unresolved: vec![reason_code.to_owned()],
            },
        ),
        adapter_invocation: AdapterInvocation::NotInvoked {
            reason_code: reason_code.to_owned(),
        },
    }
}

/// Run the D1 pinned adapter through BRAIN validation and critique.
/// The caller must supply exactly two explicit fixed-point values; task text is
/// never transformed into neural inputs.
/// Execute the adapter and enforce result-v2 validation in every build profile.
pub fn run_with_inga_v2(
    task: &TaskEnvelope,
    request: &AdapterRequest,
    adapter: &PinnedIngaAdapter,
    control: &ExecutionControl,
) -> ResultEnvelopeV2 {
    let envelope = run_with_inga_v2_inner(task, request, adapter, control);
    if envelope.validate().is_ok() {
        envelope
    } else {
        // Fail closed in release builds too; never return an invalid result envelope.
        not_invoked(task, "BRAIN_RESULT_V2_VALIDATION_FAILED")
    }
}

fn run_with_inga_v2_inner(
    task: &TaskEnvelope,
    request: &AdapterRequest,
    adapter: &PinnedIngaAdapter,
    control: &ExecutionControl,
) -> ResultEnvelopeV2 {
    if control.stop_reason().is_some() {
        let reason = match control.stop_reason() {
            Some(crate::ExecutionStop::Cancelled) => "CANCELLED_BEFORE_INVOCATION",
            Some(crate::ExecutionStop::TimedOut) => "TIMED_OUT_BEFORE_INVOCATION",
            None => "EXECUTION_STOPPED",
        };
        return not_invoked(task, reason);
    }
    if task.validate().is_err() {
        return not_invoked(task, "BRAIN_TASK_VALIDATION_REJECTED");
    }
    let plan = crate::build_plan(task);
    if !validate_plan(&plan) {
        return not_invoked(task, "BRAIN_PLAN_VALIDATION_REJECTED");
    }

    let negotiation = AdapterNegotiationRequest {
        contract_id: D1_CONTRACT_ID.to_owned(),
        requested_contract_version: request.contract_version.clone(),
    };
    if let Err(error) = adapter.negotiate(&negotiation) {
        let reason = match error {
            AdapterNegotiationError::UnsupportedContract => "UNSUPPORTED_ADAPTER_CONTRACT",
            AdapterNegotiationError::UnsupportedMajorVersion => "UNSUPPORTED_ADAPTER_MAJOR_VERSION",
            AdapterNegotiationError::UnsupportedContractVersion => {
                "UNSUPPORTED_ADAPTER_CONTRACT_VERSION"
            }
        };
        return not_invoked(task, reason);
    }
    let validated = match adapter.validate_request(task, request) {
        Ok(validated) => validated,
        Err(error) => {
            let reason = match error {
                AdapterRequestError::UnsupportedSchema => "UNSUPPORTED_REQUEST_SCHEMA",
                AdapterRequestError::UnsupportedContract => "UNSUPPORTED_ADAPTER_CONTRACT",
                AdapterRequestError::UnsupportedMajorVersion => "UNSUPPORTED_ADAPTER_MAJOR_VERSION",
                AdapterRequestError::UnsupportedContractVersion => {
                    "UNSUPPORTED_ADAPTER_CONTRACT_VERSION"
                }
                AdapterRequestError::MissingIdentifier => "MISSING_REQUEST_IDENTIFIER",
                AdapterRequestError::TaskBindingMismatch => "TASK_BINDING_MISMATCH",
                AdapterRequestError::UnsupportedCircuit => "UNSUPPORTED_OR_UNPINNED_CIRCUIT",
                AdapterRequestError::InvalidInputCount => "INVALID_INPUT_COUNT",
                AdapterRequestError::DuplicateInput => "DUPLICATE_INPUT",
                AdapterRequestError::UnknownInput => "UNKNOWN_INPUT_CELL",
                AdapterRequestError::InputOutOfRange => "INPUT_OUT_OF_RANGE",
                AdapterRequestError::InputTooLarge => "INPUT_LIMIT_EXCEEDED",
            };
            return not_invoked(task, reason);
        }
    };

    let adapter_result = adapter.execute(&validated, control);
    let invocation = AdapterInvocation::Invoked {
        identity: crate::AdapterIdentity {
            adapter_id: adapter_result.provenance.adapter_id.clone(),
            adapter_contract_id: adapter_result.provenance.contract_id.clone(),
            adapter_contract_version: adapter_result.provenance.contract_version.clone(),
            inga_build_digest: adapter_result.provenance.inga_build_digest.clone(),
            circuit_digest: adapter_result.provenance.circuit_manifest_digest.clone(),
        },
        outcome: adapter_result.outcome,
        error_code: adapter_result.error_code.clone(),
    };

    if adapter_result.outcome != AdapterOutcome::Completed {
        let (status, termination) = match adapter_result.outcome {
            AdapterOutcome::Rejected | AdapterOutcome::Unsupported => {
                (ResultStatus::Denied, TerminationReason::ValidationError)
            }
            AdapterOutcome::Failed => (ResultStatus::Failed, TerminationReason::ProviderError),
            AdapterOutcome::TimedOut => (ResultStatus::TimedOut, TerminationReason::Timeout),
            AdapterOutcome::Cancelled => (ResultStatus::Cancelled, TerminationReason::Cancellation),
            AdapterOutcome::Completed => unreachable!(),
        };
        let mut result = base_result(
            task,
            ResultDetails {
                status,
                answer: None,
                termination,
                input_units: adapter_result.resource_usage.input_bytes,
                output_units: 0,
                elapsed_ms: adapter_result.resource_usage.elapsed_ms,
                unresolved: adapter_result.error_code.iter().cloned().collect(),
            },
        );
        result.model_attribution.model_version = adapter_result.provenance.inga_build_digest;
        return ResultEnvelopeV2 {
            result,
            adapter_invocation: invocation,
        };
    }

    let Some(circuit_output) = adapter_result.output else {
        return ResultEnvelopeV2 {
            result: base_result(
                task,
                ResultDetails {
                    status: ResultStatus::Failed,
                    answer: None,
                    termination: TerminationReason::ProviderError,
                    input_units: adapter_result.resource_usage.input_bytes,
                    output_units: 0,
                    elapsed_ms: adapter_result.resource_usage.elapsed_ms,
                    unresolved: vec!["ADAPTER_COMPLETED_WITHOUT_OUTPUT".to_owned()],
                },
            ),
            adapter_invocation: AdapterInvocation::Invoked {
                identity: crate::AdapterIdentity {
                    adapter_id: D1_ADAPTER_ID.to_owned(),
                    adapter_contract_id: D1_CONTRACT_ID.to_owned(),
                    adapter_contract_version: D1_CONTRACT_VERSION.to_owned(),
                    inga_build_digest: INGA_BUILD_DIGEST.to_owned(),
                    circuit_digest: CIRCUIT_MANIFEST_BLOB.to_owned(),
                },
                outcome: AdapterOutcome::Failed,
                error_code: Some("ADAPTER_COMPLETED_WITHOUT_OUTPUT".to_owned()),
            },
        };
    };

    let content = serde_json::to_string(&circuit_output).unwrap_or_default();
    let model_output = ModelOutput {
        content: content.clone(),
        model_id: D1_CIRCUIT_ID.to_owned(),
        model_version: INGA_BUILD_DIGEST.to_owned(),
        input_units: adapter_result.resource_usage.input_bytes,
        output_units: adapter_result.resource_usage.output_bytes,
    };
    let critic = critique(task, &model_output);
    let (status, termination) = match critic.recommendation {
        CriticRecommendation::AcceptWithLimitations => {
            (ResultStatus::Completed, TerminationReason::Success)
        }
        CriticRecommendation::Revise => (ResultStatus::Partial, TerminationReason::Abstention),
        CriticRecommendation::Abstain | CriticRecommendation::Escalate => {
            (ResultStatus::Abstained, TerminationReason::Abstention)
        }
    };
    let answer = if status == ResultStatus::Abstained {
        None
    } else {
        Some(Answer {
            content,
            locale: task.locale.requested.clone(),
        })
    };
    let result = base_result(
        task,
        ResultDetails {
            status,
            answer,
            termination,
            input_units: adapter_result.resource_usage.input_bytes,
            output_units: adapter_result.resource_usage.output_bytes,
            elapsed_ms: adapter_result.resource_usage.elapsed_ms,
            unresolved: Vec::new(),
        },
    );
    let envelope = ResultEnvelopeV2 {
        result,
        adapter_invocation: invocation,
    };
    debug_assert!(envelope.validate().is_ok());
    envelope
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Capability, Constraints, Locale, Objective, RequiredEvidence, TaskClass, RESULT_SCHEMA_ID,
        TASK_SCHEMA_ID,
    };

    fn task() -> TaskEnvelope {
        TaskEnvelope {
            schema_id: TASK_SCHEMA_ID.to_owned(),
            contract_version: crate::CONTRACT_VERSION.to_owned(),
            task_id: "task-inga-1".to_owned(),
            correlation_id: "corr-inga-1".to_owned(),
            created_at: "synthetic-test-time".to_owned(),
            principal_ref: None,
            tenant_context_ref: None,
            policy_context_ref: None,
            objective: Objective {
                text: "Evaluate two explicit fixed-point inputs and return the numeric output"
                    .to_owned(),
                success_criteria: vec!["Return the deterministic circuit output".to_owned()],
            },
            task_class: TaskClass::Analysis,
            requested_capabilities: vec![Capability::Reasoning],
            input_refs: Vec::new(),
            locale: Locale {
                requested: "en".to_owned(),
                fallbacks: Vec::new(),
                calendar: None,
                timezone: None,
            },
            constraints: Constraints {
                max_input_bytes: 8192,
                max_output_tokens: 128,
                max_iterations: 1,
                deadline_at: None,
                allow_external_provider: false,
                allow_persistence: false,
                allow_agent_delegation: false,
                allow_protected_effects: false,
            },
            required_evidence: RequiredEvidence {
                citation_required: false,
                minimum_source_count: 0,
            },
            output_schema_id: RESULT_SCHEMA_ID.to_owned(),
        }
    }

    fn request(left: i32, right: i32) -> AdapterRequest {
        AdapterRequest {
            schema_id: D1_REQUEST_SCHEMA_ID.to_owned(),
            contract_id: D1_CONTRACT_ID.to_owned(),
            contract_version: D1_CONTRACT_VERSION.to_owned(),
            request_id: "request-inga-1".to_owned(),
            task_id: "task-inga-1".to_owned(),
            correlation_id: "corr-inga-1".to_owned(),
            circuit_id: D1_CIRCUIT_ID.to_owned(),
            inputs: vec![
                CellInput {
                    cell_id: INPUT_LEFT.to_owned(),
                    value_micros: left,
                },
                CellInput {
                    cell_id: INPUT_RIGHT.to_owned(),
                    value_micros: right,
                },
            ],
        }
    }

    #[test]
    fn negotiates_only_the_exact_d1_contract_version() {
        let adapter = PinnedIngaAdapter::new();
        let response = adapter
            .negotiate(&AdapterNegotiationRequest {
                contract_id: D1_CONTRACT_ID.to_owned(),
                requested_contract_version: D1_CONTRACT_VERSION.to_owned(),
            })
            .unwrap();
        assert_eq!(response.selected_contract_version, D1_CONTRACT_VERSION);
        assert!(response.capabilities.deterministic);
        assert!(!response.capabilities.memory_access);
        assert!(!response.capabilities.persistence);
        assert!(!response.capabilities.training);
        assert!(!response.capabilities.protected_effects);
    }

    #[test]
    fn rejects_unsupported_major_without_fallback() {
        let adapter = PinnedIngaAdapter::new();
        assert_eq!(
            adapter.negotiate(&AdapterNegotiationRequest {
                contract_id: D1_CONTRACT_ID.to_owned(),
                requested_contract_version: "2.0.0".to_owned(),
            }),
            Err(AdapterNegotiationError::UnsupportedMajorVersion)
        );
    }

    #[test]
    fn rejects_unknown_minor_patch_without_silent_fallback() {
        let adapter = PinnedIngaAdapter::new();
        assert_eq!(
            adapter.negotiate(&AdapterNegotiationRequest {
                contract_id: D1_CONTRACT_ID.to_owned(),
                requested_contract_version: "1.1.0".to_owned(),
            }),
            Err(AdapterNegotiationError::UnsupportedContractVersion)
        );
    }

    #[test]
    fn pinned_circuit_computes_two_input_weighted_mean() {
        let adapter = PinnedIngaAdapter::new();
        let validated = adapter
            .validate_request(&task(), &request(200_000, 600_000))
            .unwrap();
        let output = adapter.execute(&validated, &ExecutionControl::default());
        assert_eq!(output.outcome, AdapterOutcome::Completed);
        assert_eq!(
            output.output.unwrap().outputs,
            vec![crate::neurogenetic::CellActivation {
                cell_id: OUTPUT.to_owned(),
                value_micros: 400_000,
            }]
        );
    }

    #[test]
    fn pinned_circuit_is_deterministic_for_negative_and_positive_values() {
        let adapter = PinnedIngaAdapter::new();
        let validated = adapter
            .validate_request(&task(), &request(-600_000, 200_000))
            .unwrap();
        let first = adapter.execute(&validated, &ExecutionControl::default());
        let second = adapter.execute(&validated, &ExecutionControl::default());
        assert_eq!(first, second);
        assert_eq!(first.output.unwrap().outputs[0].value_micros, -200_000);
    }

    #[test]
    fn validation_rejects_duplicate_inputs_and_wrong_task_binding() {
        let adapter = PinnedIngaAdapter::new();
        let mut duplicate = request(1, 2);
        duplicate.inputs[1].cell_id = INPUT_LEFT.to_owned();
        assert_eq!(
            adapter.validate_request(&task(), &duplicate).unwrap_err(),
            AdapterRequestError::DuplicateInput
        );
        let mut mismatch = request(1, 2);
        mismatch.task_id = "other-task".to_owned();
        assert_eq!(
            adapter.validate_request(&task(), &mismatch).unwrap_err(),
            AdapterRequestError::TaskBindingMismatch
        );
    }

    #[test]
    fn validation_rejects_out_of_range_and_unrecognized_inputs() {
        let adapter = PinnedIngaAdapter::new();
        assert_eq!(
            adapter
                .validate_request(&task(), &request(1_000_001, 0))
                .unwrap_err(),
            AdapterRequestError::InputOutOfRange
        );
        let mut unknown = request(0, 0);
        unknown.inputs[0].cell_id = "task_text".to_owned();
        assert_eq!(
            adapter.validate_request(&task(), &unknown).unwrap_err(),
            AdapterRequestError::UnknownInput
        );
    }

    #[test]
    fn result_v2_preserves_invocation_identity_and_completed_outcome() {
        let result = run_with_inga_v2(
            &task(),
            &request(200_000, 600_000),
            &PinnedIngaAdapter::new(),
            &ExecutionControl::default(),
        );
        result.validate().unwrap();
        assert_eq!(
            result.adapter_invocation.state(),
            crate::AdapterInvocationState::Invoked
        );
        assert!(matches!(
            result.adapter_invocation,
            AdapterInvocation::Invoked {
                outcome: AdapterOutcome::Completed,
                ..
            }
        ));
        assert!(result.result.answer.unwrap().content.contains("400000"));
    }

    #[test]
    fn pre_invocation_rejection_is_not_misreported_as_adapter_outcome() {
        let mut invalid = request(0, 0);
        invalid.contract_version = "2.0.0".to_owned();
        let result = run_with_inga_v2(
            &task(),
            &invalid,
            &PinnedIngaAdapter::new(),
            &ExecutionControl::default(),
        );
        result.validate().unwrap();
        assert_eq!(
            result.adapter_invocation.state(),
            crate::AdapterInvocationState::NotInvoked
        );
    }

    #[test]
    fn cancellation_before_execution_keeps_adapter_not_invoked() {
        let cancellation = crate::CancellationToken::new();
        cancellation.cancel();
        let control = ExecutionControl::new(cancellation, None);
        let result = run_with_inga_v2(&task(), &request(0, 0), &PinnedIngaAdapter::new(), &control);
        result.validate().unwrap();
        assert_eq!(
            result.adapter_invocation.state(),
            crate::AdapterInvocationState::NotInvoked
        );
        assert_eq!(result.result.status, ResultStatus::Cancelled);
        assert_eq!(result.result.termination, TerminationReason::Cancellation);
    }

    #[test]
    fn deadline_before_invocation_maps_to_timed_out_not_denied() {
        let control = ExecutionControl::new(
            crate::CancellationToken::new(),
            Some(Instant::now() - std::time::Duration::from_millis(1)),
        );
        let result = run_with_inga_v2(&task(), &request(0, 0), &PinnedIngaAdapter::new(), &control);
        result.validate().unwrap();
        assert_eq!(
            result.adapter_invocation.state(),
            crate::AdapterInvocationState::NotInvoked
        );
        assert_eq!(result.result.status, ResultStatus::TimedOut);
        assert_eq!(result.result.termination, TerminationReason::Timeout);
    }

    #[test]
    fn rejects_a_different_contract_identifier() {
        let adapter = PinnedIngaAdapter::new();
        assert_eq!(
            adapter.negotiate(&AdapterNegotiationRequest {
                contract_id: "iroka.brain.other-contract".to_owned(),
                requested_contract_version: D1_CONTRACT_VERSION.to_owned(),
            }),
            Err(AdapterNegotiationError::UnsupportedContract)
        );
    }

    #[test]
    fn validated_request_is_immutable_and_detached_from_caller_input() {
        let adapter = PinnedIngaAdapter::new();
        let mut supplied = request(125_000, 875_000);
        let validated = adapter.validate_request(&task(), &supplied).unwrap();
        supplied.inputs[0].value_micros = -999_999;
        assert_eq!(validated.inputs()[0].value_micros, 125_000);
        assert_eq!(validated.inputs()[1].value_micros, 875_000);
    }

    #[test]
    fn input_and_output_byte_limits_fail_closed() {
        let adapter = PinnedIngaAdapter::new();
        let mut small_input_budget = task();
        small_input_budget.constraints.max_input_bytes = 1;
        assert_eq!(
            adapter
                .validate_request(&small_input_budget, &request(0, 0))
                .unwrap_err(),
            AdapterRequestError::InputTooLarge
        );

        let mut no_output_budget = task();
        no_output_budget.constraints.max_output_tokens = 0;
        let validated = adapter
            .validate_request(&no_output_budget, &request(0, 0))
            .unwrap();
        let result = adapter.execute(&validated, &ExecutionControl::default());
        assert_eq!(result.outcome, AdapterOutcome::Failed);
        assert_eq!(
            result.error_code.as_deref(),
            Some("ADAPTER_OUTPUT_LIMIT_EXCEEDED")
        );
    }

    #[test]
    fn adapter_resource_accounting_reports_pinned_bounded_work() {
        let adapter = PinnedIngaAdapter::new();
        let validated = adapter.validate_request(&task(), &request(10, 20)).unwrap();
        let result = adapter.execute(&validated, &ExecutionControl::default());
        assert_eq!(result.resource_usage.cells_evaluated, MAX_CELLS);
        assert_eq!(result.resource_usage.synapses_evaluated, MAX_SYNAPSES);
        assert!(result.resource_usage.input_bytes > 0);
        assert!(result.resource_usage.output_bytes > 0);
    }

    #[test]
    fn required_evidence_is_not_fabricated_by_numeric_circuit() {
        let mut evidence_task = task();
        evidence_task.required_evidence.citation_required = true;
        let result = run_with_inga_v2(
            &evidence_task,
            &request(0, 0),
            &PinnedIngaAdapter::new(),
            &ExecutionControl::default(),
        );
        result.validate().unwrap();
        assert_eq!(result.result.status, ResultStatus::Abstained);
        assert!(matches!(
            result.adapter_invocation,
            AdapterInvocation::Invoked {
                outcome: AdapterOutcome::Completed,
                ..
            }
        ));
    }
}
