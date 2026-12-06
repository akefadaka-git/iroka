//! Authority-neutral RuntimeCell contracts.
//! These types describe workload intent and outcomes. They do not authenticate
//! callers, admit artifacts, grant capabilities, schedule work, or execute effects.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GenomeDomain {
    G01,
    G02,
    G03,
    G04,
    G05,
    G06,
    G07,
    G08,
    G09,
    G10,
    G11,
    G12,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IntelligenceProfile {
    Deterministic,
    Adaptive,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExecutionMode {
    InProcess,
    IsolatedProcess,
    Distributed,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DataClassification {
    Public,
    Internal,
    Confidential,
    Restricted,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceBudget {
    pub cpu_millis: u64,
    pub memory_bytes: u64,
    pub max_concurrency: u32,
    pub timeout_ms: u64,
    pub max_iterations: u32,
    pub max_cost_microunits: u64,
}
impl ResourceBudget {
    fn is_nonzero(&self) -> bool {
        self.cpu_millis > 0
            && self.memory_bytes > 0
            && self.max_concurrency > 0
            && self.timeout_ms > 0
            && self.max_iterations > 0
    }
    fn fits_within(&self, max: &Self) -> bool {
        self.cpu_millis <= max.cpu_millis
            && self.memory_bytes <= max.memory_bytes
            && self.max_concurrency <= max.max_concurrency
            && self.timeout_ms <= max.timeout_ms
            && self.max_iterations <= max.max_iterations
            && self.max_cost_microunits <= max.max_cost_microunits
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeCellManifest {
    pub manifest_version: String,
    pub cell_id: String,
    pub cell_version: String,
    pub owner_domain: GenomeDomain,
    pub parent_composition_ref: String,
    pub responsibility: String,
    pub supported_task_classes: Vec<String>,
    pub input_schema_ref: String,
    pub output_schema_ref: String,
    /// Declared design capabilities only; this list grants no authority.
    pub declared_capabilities: Vec<String>,
    pub allowed_data_classifications: Vec<DataClassification>,
    pub intelligence_profile: IntelligenceProfile,
    pub execution_modes: Vec<ExecutionMode>,
    pub resource_budget: ResourceBudget,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManifestValidationError {
    EmptyRequiredField,
    InvalidManifestVersion,
    InvalidCellVersion,
    EmptyTaskClasses,
    DuplicateTaskClass,
    EmptyCapabilities,
    DuplicateCapability,
    EmptyDataClassifications,
    EmptyExecutionModes,
    InvalidResourceBudget,
}
impl RuntimeCellManifest {
    pub fn validate(&self) -> Result<(), ManifestValidationError> {
        let required = [
            self.cell_id.as_str(),
            self.parent_composition_ref.as_str(),
            self.responsibility.as_str(),
            self.input_schema_ref.as_str(),
            self.output_schema_ref.as_str(),
        ];
        if required.iter().any(|v| !is_nonempty(v)) {
            return Err(ManifestValidationError::EmptyRequiredField);
        }
        if !is_semver(&self.manifest_version) {
            return Err(ManifestValidationError::InvalidManifestVersion);
        }
        if !is_semver(&self.cell_version) {
            return Err(ManifestValidationError::InvalidCellVersion);
        }
        if self.supported_task_classes.is_empty() {
            return Err(ManifestValidationError::EmptyTaskClasses);
        }
        if !all_unique_nonempty(&self.supported_task_classes) {
            return Err(ManifestValidationError::DuplicateTaskClass);
        }
        if self.declared_capabilities.is_empty() {
            return Err(ManifestValidationError::EmptyCapabilities);
        }
        if !all_unique_nonempty(&self.declared_capabilities) {
            return Err(ManifestValidationError::DuplicateCapability);
        }
        if self.allowed_data_classifications.is_empty() {
            return Err(ManifestValidationError::EmptyDataClassifications);
        }
        if self.execution_modes.is_empty() {
            return Err(ManifestValidationError::EmptyExecutionModes);
        }
        if !self.resource_budget.is_nonzero() {
            return Err(ManifestValidationError::InvalidResourceBudget);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CellTaskEnvelope {
    pub task_contract_version: String,
    pub task_id: String,
    pub cell_id: String,
    pub manifest_version: String,
    pub task_class: String,
    /// Opaque reference supplied for G01 verification; never proof of identity.
    pub caller_workload_ref: String,
    /// Opaque server-derived context reference for G01/G02 integration.
    pub authenticated_context_ref: String,
    pub tenant_policy_context_ref: Option<String>,
    pub purpose: String,
    pub data_classification: DataClassification,
    pub input_schema_ref: String,
    pub output_schema_ref: String,
    pub input: Value,
    pub requested_capability: String,
    pub deadline_unix_ms: u64,
    pub cancellation_ref: Option<String>,
    pub resource_budget: ResourceBudget,
    pub idempotency_key: Option<String>,
    pub correlation_id: String,
    pub trace_id: String,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskValidationError {
    InvalidManifest,
    EmptyRequiredField,
    InvalidTaskContractVersion,
    CellMismatch,
    ManifestVersionMismatch,
    UnsupportedTaskClass,
    CapabilityNotDeclared,
    DataClassificationNotAllowed,
    InputSchemaMismatch,
    OutputSchemaMismatch,
    DeadlineExpired,
    DeadlineExceedsBudget,
    InvalidResourceBudget,
    ResourceBudgetExceedsManifest,
}
impl CellTaskEnvelope {
    /// Structural validation only. G01 must authenticate and G02 must authorize.
    pub fn validate_against(
        &self,
        manifest: &RuntimeCellManifest,
        now_unix_ms: u64,
    ) -> Result<(), TaskValidationError> {
        manifest
            .validate()
            .map_err(|_| TaskValidationError::InvalidManifest)?;
        let required = [
            self.task_id.as_str(),
            self.cell_id.as_str(),
            self.caller_workload_ref.as_str(),
            self.authenticated_context_ref.as_str(),
            self.purpose.as_str(),
            self.input_schema_ref.as_str(),
            self.requested_capability.as_str(),
            self.correlation_id.as_str(),
            self.trace_id.as_str(),
        ];
        if required.iter().any(|v| !is_nonempty(v)) {
            return Err(TaskValidationError::EmptyRequiredField);
        }
        if !is_semver(&self.task_contract_version) {
            return Err(TaskValidationError::InvalidTaskContractVersion);
        }
        if self.cell_id != manifest.cell_id {
            return Err(TaskValidationError::CellMismatch);
        }
        if self.manifest_version != manifest.manifest_version {
            return Err(TaskValidationError::ManifestVersionMismatch);
        }
        if !manifest.supported_task_classes.contains(&self.task_class) {
            return Err(TaskValidationError::UnsupportedTaskClass);
        }
        if !manifest
            .declared_capabilities
            .contains(&self.requested_capability)
        {
            return Err(TaskValidationError::CapabilityNotDeclared);
        }
        if !manifest
            .allowed_data_classifications
            .contains(&self.data_classification)
        {
            return Err(TaskValidationError::DataClassificationNotAllowed);
        }
        if self.input_schema_ref != manifest.input_schema_ref {
            return Err(TaskValidationError::InputSchemaMismatch);
        }
        if self.output_schema_ref != manifest.output_schema_ref {
            return Err(TaskValidationError::OutputSchemaMismatch);
        }
        if self.deadline_unix_ms <= now_unix_ms {
            return Err(TaskValidationError::DeadlineExpired);
        }
        if !self.resource_budget.is_nonzero() {
            return Err(TaskValidationError::InvalidResourceBudget);
        }
        if !self.resource_budget.fits_within(&manifest.resource_budget) {
            return Err(TaskValidationError::ResourceBudgetExceedsManifest);
        }
        if self.deadline_unix_ms - now_unix_ms > self.resource_budget.timeout_ms {
            return Err(TaskValidationError::DeadlineExceedsBudget);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CellTaskStatus {
    Succeeded,
    Failed,
    Denied,
    TimedOut,
    Cancelled,
    Abstained,
    Partial,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TerminationReason {
    Completed,
    ValidationFailed,
    PolicyDenied,
    ResourceLimit,
    DeadlineExceeded,
    Cancelled,
    InternalError,
    Abstained,
    Partial,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CellFailure {
    pub code: String,
    pub message: String,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModelAttribution {
    pub provider_ref: String,
    pub model_ref: String,
    pub strategy_ref: String,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum VerificationState {
    Unverified,
    LocallyChecked,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ActualExecutionPlacement {
    InProcess,
    IsolatedProcess,
    Distributed,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceUsage {
    pub cpu_millis: u64,
    pub memory_peak_bytes: u64,
    pub elapsed_ms: u64,
    pub iterations: u32,
    pub cost_microunits: u64,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CellResultEnvelope {
    pub task_id: String,
    pub cell_id: String,
    pub correlation_id: String,
    pub trace_id: String,
    pub output_schema_ref: String,
    pub status: CellTaskStatus,
    pub termination_reason: TerminationReason,
    pub output: Option<Value>,
    pub error: Option<CellFailure>,
    pub provenance_refs: Vec<String>,
    pub confidence: Option<f64>,
    pub model_attribution: Option<ModelAttribution>,
    pub resource_usage: ResourceUsage,
    pub execution_placement: ActualExecutionPlacement,
    /// A cell cannot self-certify independent assurance by setting this field.
    pub verification_state: VerificationState,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResultValidationError {
    TaskMismatch,
    OutputSchemaMismatch,
    EmptyRequiredField,
    EmptyProvenanceReference,
    InvalidConfidence,
    InvalidStatusAndTermination,
    MissingOutput,
    UnexpectedOutput,
    MissingError,
    UnexpectedError,
    InvalidModelAttribution,
}
impl CellResultEnvelope {
    /// Checks correlation and envelope consistency, not truth or independent assurance.
    pub fn validate_for(&self, task: &CellTaskEnvelope) -> Result<(), ResultValidationError> {
        if self.task_id != task.task_id
            || self.cell_id != task.cell_id
            || self.correlation_id != task.correlation_id
            || self.trace_id != task.trace_id
        {
            return Err(ResultValidationError::TaskMismatch);
        }
        if self.output_schema_ref != task.output_schema_ref {
            return Err(ResultValidationError::OutputSchemaMismatch);
        }
        if !is_nonempty(&self.task_id) || !is_nonempty(&self.cell_id) {
            return Err(ResultValidationError::EmptyRequiredField);
        }
        if self.provenance_refs.iter().any(|v| !is_nonempty(v)) {
            return Err(ResultValidationError::EmptyProvenanceReference);
        }
        if self
            .confidence
            .is_some_and(|v| !v.is_finite() || !(0.0..=1.0).contains(&v))
        {
            return Err(ResultValidationError::InvalidConfidence);
        }
        if let Some(model) = &self.model_attribution {
            if !is_nonempty(&model.provider_ref)
                || !is_nonempty(&model.model_ref)
                || !is_nonempty(&model.strategy_ref)
            {
                return Err(ResultValidationError::InvalidModelAttribution);
            }
        }
        match (self.status, self.termination_reason) {
            (CellTaskStatus::Succeeded, TerminationReason::Completed) => {
                if self.output.is_none() {
                    return Err(ResultValidationError::MissingOutput);
                }
                if self.error.is_some() {
                    return Err(ResultValidationError::UnexpectedError);
                }
            }
            (
                CellTaskStatus::Failed,
                TerminationReason::ValidationFailed
                | TerminationReason::ResourceLimit
                | TerminationReason::InternalError,
            )
            | (CellTaskStatus::Denied, TerminationReason::PolicyDenied)
            | (CellTaskStatus::TimedOut, TerminationReason::DeadlineExceeded)
            | (CellTaskStatus::Cancelled, TerminationReason::Cancelled)
            | (CellTaskStatus::Abstained, TerminationReason::Abstained) => {
                if self.error.is_none() {
                    return Err(ResultValidationError::MissingError);
                }
                if self.output.is_some() {
                    return Err(ResultValidationError::UnexpectedOutput);
                }
            }
            (CellTaskStatus::Partial, TerminationReason::Partial) => {
                if self.output.is_none() {
                    return Err(ResultValidationError::MissingOutput);
                }
                if self.error.is_none() {
                    return Err(ResultValidationError::MissingError);
                }
            }
            _ => return Err(ResultValidationError::InvalidStatusAndTermination),
        }
        if self
            .error
            .as_ref()
            .is_some_and(|e| !is_nonempty(&e.code) || !is_nonempty(&e.message))
        {
            return Err(ResultValidationError::MissingError);
        }
        Ok(())
    }
}

fn is_nonempty(value: &str) -> bool {
    !value.trim().is_empty() && !value.chars().any(char::is_control)
}
fn all_unique_nonempty(values: &[String]) -> bool {
    let mut seen = HashSet::with_capacity(values.len());
    values
        .iter()
        .all(|value| is_nonempty(value) && seen.insert(value))
}
fn is_semver(value: &str) -> bool {
    let mut parts = value.split('.');
    let valid = |part: Option<&str>| {
        part.is_some_and(|number| {
            !number.is_empty()
                && number.bytes().all(|byte| byte.is_ascii_digit())
                && (number == "0" || !number.starts_with('0'))
        })
    };
    valid(parts.next()) && valid(parts.next()) && valid(parts.next()) && parts.next().is_none()
}

#[cfg(test)]
mod tests {
    use super::*;
    fn manifest() -> RuntimeCellManifest {
        RuntimeCellManifest {
            manifest_version: "1.0.0".into(),
            cell_id: "cell.text.classifier".into(),
            cell_version: "1.2.0".into(),
            owner_domain: GenomeDomain::G03,
            parent_composition_ref: "composition.analysis.v1".into(),
            responsibility: "Classify normalized text".into(),
            supported_task_classes: vec!["text.classify".into()],
            input_schema_ref: "schema:text-input:v1".into(),
            output_schema_ref: "schema:text-output:v1".into(),
            declared_capabilities: vec!["text.classify".into()],
            allowed_data_classifications: vec![
                DataClassification::Public,
                DataClassification::Internal,
            ],
            intelligence_profile: IntelligenceProfile::Adaptive,
            execution_modes: vec![ExecutionMode::InProcess, ExecutionMode::IsolatedProcess],
            resource_budget: ResourceBudget {
                cpu_millis: 2_000,
                memory_bytes: 16_000_000,
                max_concurrency: 2,
                timeout_ms: 5_000,
                max_iterations: 3,
                max_cost_microunits: 0,
            },
        }
    }
    fn task() -> CellTaskEnvelope {
        CellTaskEnvelope {
            task_contract_version: "1.0.0".into(),
            task_id: "task:1".into(),
            cell_id: "cell.text.classifier".into(),
            manifest_version: "1.0.0".into(),
            task_class: "text.classify".into(),
            caller_workload_ref: "g01-workload-ref:caller".into(),
            authenticated_context_ref: "g01-g02-context:opaque".into(),
            tenant_policy_context_ref: Some("tenant-policy-context:opaque".into()),
            purpose: "classify submitted text".into(),
            data_classification: DataClassification::Internal,
            input_schema_ref: "schema:text-input:v1".into(),
            output_schema_ref: "schema:text-output:v1".into(),
            input: serde_json::json!({"text":"hello"}),
            requested_capability: "text.classify".into(),
            deadline_unix_ms: 4_000,
            cancellation_ref: None,
            resource_budget: ResourceBudget {
                cpu_millis: 500,
                memory_bytes: 4_000_000,
                max_concurrency: 1,
                timeout_ms: 2_000,
                max_iterations: 1,
                max_cost_microunits: 0,
            },
            idempotency_key: Some("idem:1".into()),
            correlation_id: "corr:1".into(),
            trace_id: "trace:1".into(),
        }
    }
    #[test]
    fn manifest_accepts_bounded_adaptive_cell() {
        assert_eq!(manifest().validate(), Ok(()));
    }
    #[test]
    fn manifest_rejects_non_semver_versions() {
        let mut value = manifest();
        value.cell_version = "01.2.0".into();
        assert_eq!(
            value.validate(),
            Err(ManifestValidationError::InvalidCellVersion)
        );
    }
    #[test]
    fn task_shape_validation_is_not_authorization() {
        assert_eq!(task().validate_against(&manifest(), 2_000), Ok(()));
    }
    #[test]
    fn task_rejects_undeclared_capability() {
        let mut value = task();
        value.requested_capability = "filesystem.write".into();
        assert_eq!(
            value.validate_against(&manifest(), 2_000),
            Err(TaskValidationError::CapabilityNotDeclared)
        );
    }
    #[test]
    fn task_rejects_budget_escalation() {
        let mut value = task();
        value.resource_budget.memory_bytes = 32_000_000;
        assert_eq!(
            value.validate_against(&manifest(), 2_000),
            Err(TaskValidationError::ResourceBudgetExceedsManifest)
        );
    }
    #[test]
    fn result_must_correlate_and_have_consistent_status() {
        let request = task();
        let result = CellResultEnvelope {
            task_id: request.task_id.clone(),
            cell_id: request.cell_id.clone(),
            correlation_id: request.correlation_id.clone(),
            trace_id: request.trace_id.clone(),
            output_schema_ref: request.output_schema_ref.clone(),
            status: CellTaskStatus::Succeeded,
            termination_reason: TerminationReason::Completed,
            output: Some(serde_json::json!({"label":"greeting"})),
            error: None,
            provenance_refs: vec!["input:sha256:abc".into()],
            confidence: Some(0.95),
            model_attribution: None,
            resource_usage: ResourceUsage {
                cpu_millis: 20,
                memory_peak_bytes: 1_000_000,
                elapsed_ms: 100,
                iterations: 1,
                cost_microunits: 0,
            },
            execution_placement: ActualExecutionPlacement::InProcess,
            verification_state: VerificationState::LocallyChecked,
        };
        assert_eq!(result.validate_for(&request), Ok(()));
        let mut mismatched = result;
        mismatched.trace_id = "trace:other".into();
        assert_eq!(
            mismatched.validate_for(&request),
            Err(ResultValidationError::TaskMismatch)
        );
    }
    #[test]
    fn result_cannot_claim_success_without_output() {
        let request = task();
        let result = CellResultEnvelope {
            task_id: request.task_id.clone(),
            cell_id: request.cell_id.clone(),
            correlation_id: request.correlation_id.clone(),
            trace_id: request.trace_id.clone(),
            output_schema_ref: request.output_schema_ref.clone(),
            status: CellTaskStatus::Succeeded,
            termination_reason: TerminationReason::Completed,
            output: None,
            error: None,
            provenance_refs: vec![],
            confidence: None,
            model_attribution: None,
            resource_usage: ResourceUsage {
                cpu_millis: 1,
                memory_peak_bytes: 1,
                elapsed_ms: 1,
                iterations: 1,
                cost_microunits: 0,
            },
            execution_placement: ActualExecutionPlacement::InProcess,
            verification_state: VerificationState::Unverified,
        };
        assert_eq!(
            result.validate_for(&request),
            Err(ResultValidationError::MissingOutput)
        );
    }
}
