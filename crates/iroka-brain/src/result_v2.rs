//! Versioned BRAIN result-v2 envelope for lossless D1 adapter outcomes.
//!
//! This is additive: the existing result-v1 contract remains unchanged.

use crate::{ResultEnvelope, ResultStatus};
use serde::{Deserialize, Serialize};

pub const RESULT_V2_SCHEMA_ID: &str = "iroka.brain.result.v2";
pub const RESULT_V2_CONTRACT_VERSION: &str = "2.0";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdapterOutcome {
    Completed,
    Rejected,
    Failed,
    TimedOut,
    Cancelled,
    Unsupported,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdapterInvocationState {
    NotInvoked,
    Invoked,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterIdentity {
    pub adapter_id: String,
    pub adapter_contract_id: String,
    pub adapter_contract_version: String,
    pub inga_build_digest: String,
    pub circuit_digest: String,
}

impl AdapterIdentity {
    fn is_complete(&self) -> bool {
        !self.adapter_id.trim().is_empty()
            && !self.adapter_contract_id.trim().is_empty()
            && !self.adapter_contract_version.trim().is_empty()
            && !self.inga_build_digest.trim().is_empty()
            && !self.circuit_digest.trim().is_empty()
    }
}

/// Tagged state prevents a pre-invocation rejection from being confused with
/// an adapter-produced terminal outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum AdapterInvocation {
    NotInvoked {
        reason_code: String,
    },
    Invoked {
        identity: AdapterIdentity,
        outcome: AdapterOutcome,
        error_code: Option<String>,
    },
}

impl AdapterInvocation {
    pub fn state(&self) -> AdapterInvocationState {
        match self {
            Self::NotInvoked { .. } => AdapterInvocationState::NotInvoked,
            Self::Invoked { .. } => AdapterInvocationState::Invoked,
        }
    }

    pub fn validate(&self) -> Result<(), ResultV2ValidationError> {
        match self {
            Self::NotInvoked { reason_code } => {
                if reason_code.trim().is_empty() {
                    return Err(ResultV2ValidationError::MissingPreInvocationReason);
                }
                if expected_pre_invocation_status(reason_code).is_none() {
                    return Err(ResultV2ValidationError::UnknownPreInvocationReason);
                }
            }
            Self::Invoked {
                identity,
                outcome,
                error_code,
            } => {
                if !identity.is_complete() {
                    return Err(ResultV2ValidationError::IncompleteAdapterIdentity);
                }
                match outcome {
                    AdapterOutcome::Completed => {
                        if error_code.is_some() {
                            return Err(ResultV2ValidationError::UnexpectedErrorCode);
                        }
                    }
                    _ => {
                        if error_code
                            .as_ref()
                            .map_or(true, |code| code.trim().is_empty())
                        {
                            return Err(ResultV2ValidationError::MissingAdapterErrorCode);
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

/// Result-v2 reuses the stable result payload while changing the outer schema
/// identity and adding a mandatory, typed adapter invocation record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultEnvelopeV2 {
    #[serde(flatten)]
    pub result: ResultEnvelope,
    pub adapter_invocation: AdapterInvocation,
}

impl ResultEnvelopeV2 {
    pub fn validate(&self) -> Result<(), ResultV2ValidationError> {
        if self.result.schema_id != RESULT_V2_SCHEMA_ID
            || self.result.contract_version != RESULT_V2_CONTRACT_VERSION
        {
            return Err(ResultV2ValidationError::UnsupportedResultVersion);
        }
        self.adapter_invocation.validate()?;

        match &self.adapter_invocation {
            AdapterInvocation::NotInvoked { reason_code } => {
                let expected = expected_pre_invocation_status(reason_code)
                    .ok_or(ResultV2ValidationError::UnknownPreInvocationReason)?;
                if self.result.status != expected {
                    return Err(ResultV2ValidationError::InvalidPreInvocationStatus);
                }
                if self.result.answer.is_some()
                    || !self.result.claims.is_empty()
                    || self.result.resource_usage.input_units != 0
                    || self.result.resource_usage.output_units != 0
                    || self.result.resource_usage.elapsed_ms != 0
                    || self.result.model_attribution.adapter_id != "not-invoked"
                    || self.result.model_attribution.model_id != "not-invoked"
                    || self.result.model_attribution.model_version != "not-invoked"
                {
                    return Err(ResultV2ValidationError::InvalidPreInvocationPayload);
                }
            }
            AdapterInvocation::Invoked { outcome, .. } => {
                let compatible = match outcome {
                    AdapterOutcome::Completed => matches!(
                        self.result.status,
                        ResultStatus::Completed
                            | ResultStatus::Partial
                            | ResultStatus::Abstained
                            | ResultStatus::BudgetExhausted
                    ),
                    AdapterOutcome::Rejected | AdapterOutcome::Unsupported => {
                        self.result.status == ResultStatus::Denied
                    }
                    AdapterOutcome::Failed => self.result.status == ResultStatus::Failed,
                    AdapterOutcome::TimedOut => self.result.status == ResultStatus::TimedOut,
                    AdapterOutcome::Cancelled => self.result.status == ResultStatus::Cancelled,
                };
                if !compatible {
                    return Err(ResultV2ValidationError::IncompatibleBrainStatus);
                }
            }
        }
        if self.result.task_id.trim().is_empty() || self.result.correlation_id.trim().is_empty() {
            return Err(ResultV2ValidationError::TaskCorrelationMismatch);
        }
        Ok(())
    }

    /// Validate the envelope against the immutable registration and trusted
    /// execution context selected before invocation.
    pub fn validate_against(
        &self,
        context: &ResultV2ValidationContext<'_>,
    ) -> Result<(), ResultV2ValidationError> {
        self.validate()?;
        if self.result.task_id != context.task_id
            || self.result.correlation_id != context.correlation_id
        {
            return Err(ResultV2ValidationError::TaskCorrelationMismatch);
        }
        if let AdapterInvocation::Invoked { identity, .. } = &self.adapter_invocation {
            if identity != context.expected_identity {
                return Err(ResultV2ValidationError::PinnedIdentityMismatch);
            }
            if self.result.model_attribution.adapter_id != context.expected_identity.adapter_id
                || self.result.model_attribution.model_id != context.expected_model_id
                || self.result.model_attribution.model_version
                    != context.expected_identity.inga_build_digest
            {
                return Err(ResultV2ValidationError::ModelAttributionMismatch);
            }
        }
        let usage = &self.result.resource_usage;
        if usage.input_units > context.max_input_units
            || usage.output_units > context.max_output_units
            || context
                .max_elapsed_ms
                .is_some_and(|limit| usage.elapsed_ms > limit)
        {
            return Err(ResultV2ValidationError::ResourceLimitExceeded);
        }
        Ok(())
    }
}

/// Immutable facts against which a produced envelope is checked.
pub struct ResultV2ValidationContext<'a> {
    pub expected_identity: &'a AdapterIdentity,
    pub expected_model_id: &'a str,
    pub task_id: &'a str,
    pub correlation_id: &'a str,
    pub max_input_units: usize,
    pub max_output_units: usize,
    pub max_elapsed_ms: Option<u64>,
}

fn expected_pre_invocation_status(reason_code: &str) -> Option<ResultStatus> {
    match reason_code {
        "BRAIN_TASK_VALIDATION_REJECTED"
        | "BRAIN_PLAN_VALIDATION_REJECTED"
        | "UNSUPPORTED_ADAPTER_CONTRACT"
        | "UNSUPPORTED_ADAPTER_MAJOR_VERSION"
        | "UNSUPPORTED_ADAPTER_CONTRACT_VERSION"
        | "UNSUPPORTED_REQUEST_SCHEMA"
        | "MISSING_REQUEST_IDENTIFIER"
        | "TASK_BINDING_MISMATCH"
        | "UNSUPPORTED_OR_UNPINNED_CIRCUIT"
        | "INVALID_INPUT_COUNT"
        | "DUPLICATE_INPUT"
        | "UNKNOWN_INPUT_CELL"
        | "INPUT_OUT_OF_RANGE"
        | "INPUT_LIMIT_EXCEEDED"
        | "EXPLICIT_POLICY_DENIAL"
        | "G01_IDENTITY_REJECTED"
        | "DELEGATION_REJECTED" => Some(ResultStatus::Denied),
        "MISSING_REQUIRED_APPROVAL" | "MISSING_REQUIRED_ASSURANCE" | "AUTHORITY_ESCALATION" => {
            Some(ResultStatus::Abstained)
        }
        "CANCELLED_BEFORE_INVOCATION" => Some(ResultStatus::Cancelled),
        "TIMED_OUT_BEFORE_INVOCATION" => Some(ResultStatus::TimedOut),
        "REGISTRATION_SERVICE_FAILURE"
        | "AUTHORITY_SERVICE_FAILURE"
        | "ASSURANCE_SERVICE_FAILURE"
        | "EXECUTION_LIMIT_UNAVAILABLE"
        | "EXECUTION_STOPPED" => Some(ResultStatus::Failed),
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResultV2ValidationError {
    UnsupportedResultVersion,
    MissingPreInvocationReason,
    UnknownPreInvocationReason,
    InvalidPreInvocationStatus,
    InvalidPreInvocationPayload,
    IncompleteAdapterIdentity,
    MissingAdapterErrorCode,
    UnexpectedErrorCode,
    IncompatibleBrainStatus,
    TaskCorrelationMismatch,
    PinnedIdentityMismatch,
    ModelAttributionMismatch,
    ResourceLimitExceeded,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Answer, ModelAttribution, ResourceUsage, TerminationReason, Verification,
        VerificationStatus,
    };

    fn base_result(status: ResultStatus) -> ResultEnvelope {
        ResultEnvelope {
            schema_id: RESULT_V2_SCHEMA_ID.to_owned(),
            contract_version: RESULT_V2_CONTRACT_VERSION.to_owned(),
            task_id: "task-v2".to_owned(),
            correlation_id: "corr-v2".to_owned(),
            status,
            answer: Some(Answer {
                content: "synthetic".to_owned(),
                locale: "en".to_owned(),
            }),
            claims: Vec::new(),
            assumptions: Vec::new(),
            unresolved_questions: Vec::new(),
            uncertainty: "bounded".to_owned(),
            model_attribution: ModelAttribution {
                adapter_id: "inga-d1".to_owned(),
                model_id: "inga".to_owned(),
                model_version: "build-pinned".to_owned(),
            },
            termination: TerminationReason::Success,
            resource_usage: ResourceUsage {
                input_units: 1,
                output_units: 1,
                elapsed_ms: 1,
            },
            verification: Verification {
                status: VerificationStatus::NotVerified,
                assurance_ref: None,
            },
        }
    }

    fn identity() -> AdapterIdentity {
        AdapterIdentity {
            adapter_id: "inga-d1".to_owned(),
            adapter_contract_id: "iroka.brain.neural-model-adapter".to_owned(),
            adapter_contract_version: "1.0.0".to_owned(),
            inga_build_digest: "sha256:build".to_owned(),
            circuit_digest: "sha256:circuit".to_owned(),
        }
    }

    #[test]
    fn all_six_d1_terminal_outcomes_round_trip_without_loss() {
        let cases = [
            (AdapterOutcome::Completed, ResultStatus::Completed, None),
            (
                AdapterOutcome::Rejected,
                ResultStatus::Denied,
                Some("ADAPTER_REJECTED"),
            ),
            (
                AdapterOutcome::Failed,
                ResultStatus::Failed,
                Some("ADAPTER_FAILED"),
            ),
            (
                AdapterOutcome::TimedOut,
                ResultStatus::TimedOut,
                Some("ADAPTER_TIMEOUT"),
            ),
            (
                AdapterOutcome::Cancelled,
                ResultStatus::Cancelled,
                Some("ADAPTER_CANCELLED"),
            ),
            (
                AdapterOutcome::Unsupported,
                ResultStatus::Denied,
                Some("ADAPTER_UNSUPPORTED"),
            ),
        ];

        for (outcome, status, error_code) in cases {
            let envelope = ResultEnvelopeV2 {
                result: base_result(status),
                adapter_invocation: AdapterInvocation::Invoked {
                    identity: identity(),
                    outcome,
                    error_code: error_code.map(str::to_owned),
                },
            };
            envelope.validate().unwrap();
            let encoded = serde_json::to_string(&envelope).unwrap();
            let decoded: ResultEnvelopeV2 = serde_json::from_str(&encoded).unwrap();
            assert_eq!(decoded, envelope);
            assert!(encoded.contains(&format!(
                "\"outcome\":\"{}\"",
                match outcome {
                    AdapterOutcome::Completed => "completed",
                    AdapterOutcome::Rejected => "rejected",
                    AdapterOutcome::Failed => "failed",
                    AdapterOutcome::TimedOut => "timed_out",
                    AdapterOutcome::Cancelled => "cancelled",
                    AdapterOutcome::Unsupported => "unsupported",
                }
            )));
        }
    }

    #[test]
    fn pre_invocation_rejection_is_distinct_from_adapter_rejection() {
        let mut result = base_result(ResultStatus::Denied);
        result.answer = None;
        result.resource_usage = ResourceUsage {
            input_units: 0,
            output_units: 0,
            elapsed_ms: 0,
        };
        result.model_attribution = ModelAttribution {
            adapter_id: "not-invoked".to_owned(),
            model_id: "not-invoked".to_owned(),
            model_version: "not-invoked".to_owned(),
        };
        let envelope = ResultEnvelopeV2 {
            result,
            adapter_invocation: AdapterInvocation::NotInvoked {
                reason_code: "UNSUPPORTED_ADAPTER_CONTRACT_VERSION".to_owned(),
            },
        };
        envelope.validate().unwrap();
        let encoded = serde_json::to_string(&envelope).unwrap();
        assert!(encoded.contains("\"state\":\"not_invoked\""));
        assert!(!encoded.contains("\"outcome\""));
    }

    #[test]
    fn non_completed_adapter_outcome_requires_stable_error_code() {
        let envelope = ResultEnvelopeV2 {
            result: base_result(ResultStatus::Failed),
            adapter_invocation: AdapterInvocation::Invoked {
                identity: identity(),
                outcome: AdapterOutcome::Failed,
                error_code: None,
            },
        };
        assert_eq!(
            envelope.validate(),
            Err(ResultV2ValidationError::MissingAdapterErrorCode)
        );
    }

    #[test]
    fn adapter_failure_cannot_be_promoted_to_brain_success() {
        let envelope = ResultEnvelopeV2 {
            result: base_result(ResultStatus::Completed),
            adapter_invocation: AdapterInvocation::Invoked {
                identity: identity(),
                outcome: AdapterOutcome::Failed,
                error_code: Some("ADAPTER_FAILED".to_owned()),
            },
        };
        assert_eq!(
            envelope.validate(),
            Err(ResultV2ValidationError::IncompatibleBrainStatus)
        );
    }

    #[test]
    fn incomplete_pinned_identity_is_rejected() {
        let mut incomplete = identity();
        incomplete.circuit_digest.clear();
        let envelope = ResultEnvelopeV2 {
            result: base_result(ResultStatus::Completed),
            adapter_invocation: AdapterInvocation::Invoked {
                identity: incomplete,
                outcome: AdapterOutcome::Completed,
                error_code: None,
            },
        };
        assert_eq!(
            envelope.validate(),
            Err(ResultV2ValidationError::IncompleteAdapterIdentity)
        );
    }

    #[test]
    fn completed_outcome_accepts_only_the_four_d4_brain_statuses() {
        for status in [
            ResultStatus::Completed,
            ResultStatus::Partial,
            ResultStatus::Abstained,
            ResultStatus::BudgetExhausted,
        ] {
            let envelope = ResultEnvelopeV2 {
                result: base_result(status),
                adapter_invocation: AdapterInvocation::Invoked {
                    identity: identity(),
                    outcome: AdapterOutcome::Completed,
                    error_code: None,
                },
            };
            assert!(envelope.validate().is_ok());
        }
        let invalid = ResultEnvelopeV2 {
            result: base_result(ResultStatus::Denied),
            adapter_invocation: AdapterInvocation::Invoked {
                identity: identity(),
                outcome: AdapterOutcome::Completed,
                error_code: None,
            },
        };
        assert_eq!(
            invalid.validate(),
            Err(ResultV2ValidationError::IncompatibleBrainStatus)
        );
    }

    #[test]
    fn completed_outcome_rejects_even_an_empty_error_code() {
        let envelope = ResultEnvelopeV2 {
            result: base_result(ResultStatus::Completed),
            adapter_invocation: AdapterInvocation::Invoked {
                identity: identity(),
                outcome: AdapterOutcome::Completed,
                error_code: Some(String::new()),
            },
        };
        assert_eq!(
            envelope.validate(),
            Err(ResultV2ValidationError::UnexpectedErrorCode)
        );
    }

    #[test]
    fn pre_invocation_statuses_are_reason_bound_and_fail_closed() {
        let cases = [
            ("UNSUPPORTED_ADAPTER_CONTRACT_VERSION", ResultStatus::Denied),
            ("MISSING_REQUIRED_APPROVAL", ResultStatus::Abstained),
            ("MISSING_REQUIRED_ASSURANCE", ResultStatus::Abstained),
            ("AUTHORITY_ESCALATION", ResultStatus::Abstained),
            ("CANCELLED_BEFORE_INVOCATION", ResultStatus::Cancelled),
            ("TIMED_OUT_BEFORE_INVOCATION", ResultStatus::TimedOut),
            ("AUTHORITY_SERVICE_FAILURE", ResultStatus::Failed),
        ];
        for (reason, status) in cases {
            let mut result = base_result(status);
            result.answer = None;
            result.model_attribution = ModelAttribution {
                adapter_id: "not-invoked".to_owned(),
                model_id: "not-invoked".to_owned(),
                model_version: "not-invoked".to_owned(),
            };
            result.resource_usage = ResourceUsage {
                input_units: 0,
                output_units: 0,
                elapsed_ms: 0,
            };
            let envelope = ResultEnvelopeV2 {
                result,
                adapter_invocation: AdapterInvocation::NotInvoked {
                    reason_code: reason.to_owned(),
                },
            };
            assert!(envelope.validate().is_ok(), "{reason}");
        }
    }

    #[test]
    fn pre_invocation_cannot_claim_invocation_identity_or_resources() {
        let mut result = base_result(ResultStatus::Cancelled);
        result.answer = None;
        result.resource_usage = ResourceUsage {
            input_units: 0,
            output_units: 0,
            elapsed_ms: 0,
        };
        let envelope = ResultEnvelopeV2 {
            result,
            adapter_invocation: AdapterInvocation::NotInvoked {
                reason_code: "CANCELLED_BEFORE_INVOCATION".to_owned(),
            },
        };
        assert_eq!(
            envelope.validate(),
            Err(ResultV2ValidationError::InvalidPreInvocationPayload)
        );
    }

    #[test]
    fn unknown_pre_invocation_reason_is_rejected() {
        let mut result = base_result(ResultStatus::Denied);
        result.answer = None;
        result.resource_usage = ResourceUsage {
            input_units: 0,
            output_units: 0,
            elapsed_ms: 0,
        };
        result.model_attribution = ModelAttribution {
            adapter_id: "not-invoked".to_owned(),
            model_id: "not-invoked".to_owned(),
            model_version: "not-invoked".to_owned(),
        };
        let envelope = ResultEnvelopeV2 {
            result,
            adapter_invocation: AdapterInvocation::NotInvoked {
                reason_code: "UNRECOGNIZED_REASON".to_owned(),
            },
        };
        assert_eq!(
            envelope.validate(),
            Err(ResultV2ValidationError::UnknownPreInvocationReason)
        );
    }

    #[test]
    fn validate_against_binds_pinned_identity_and_resource_limits() {
        let expected = identity();
        let context = ResultV2ValidationContext {
            expected_identity: &expected,
            expected_model_id: "inga",
            task_id: "task-v2",
            correlation_id: "corr-v2",
            max_input_units: 0,
            max_output_units: 100,
            max_elapsed_ms: Some(10),
        };
        let envelope = ResultEnvelopeV2 {
            result: {
                let mut result = base_result(ResultStatus::Completed);
                result.model_attribution.model_id = "inga".to_owned();
                result.model_attribution.model_version = expected.inga_build_digest.clone();
                result
            },
            adapter_invocation: AdapterInvocation::Invoked {
                identity: expected.clone(),
                outcome: AdapterOutcome::Completed,
                error_code: None,
            },
        };
        assert_eq!(
            envelope.validate_against(&context),
            Err(ResultV2ValidationError::ResourceLimitExceeded)
        );
        let wrong_identity = AdapterIdentity {
            circuit_digest: "sha256:other".to_owned(),
            ..expected.clone()
        };
        let wrong = ResultEnvelopeV2 {
            result: envelope.result.clone(),
            adapter_invocation: AdapterInvocation::Invoked {
                identity: wrong_identity,
                outcome: AdapterOutcome::Completed,
                error_code: None,
            },
        };
        let generous = ResultV2ValidationContext {
            max_input_units: usize::MAX,
            max_output_units: usize::MAX,
            max_elapsed_ms: None,
            ..context
        };
        assert_eq!(
            wrong.validate_against(&generous),
            Err(ResultV2ValidationError::PinnedIdentityMismatch)
        );
    }

    #[test]
    fn legacy_result_v1_is_not_redefined_by_v2_contract() {
        let legacy = base_result(ResultStatus::Completed);
        let mut legacy = legacy;
        legacy.schema_id = crate::RESULT_SCHEMA_ID.to_owned();
        legacy.contract_version = crate::CONTRACT_VERSION.to_owned();
        let encoded = serde_json::to_string(&legacy).unwrap();
        let decoded: ResultEnvelope = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, legacy);
    }
}
