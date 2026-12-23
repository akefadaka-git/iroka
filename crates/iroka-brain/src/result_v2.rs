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
                        if error_code
                            .as_ref()
                            .is_some_and(|code| !code.trim().is_empty())
                        {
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

        if let AdapterInvocation::Invoked { outcome, .. } = &self.adapter_invocation {
            let compatible = match outcome {
                AdapterOutcome::Completed => true,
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
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResultV2ValidationError {
    UnsupportedResultVersion,
    MissingPreInvocationReason,
    IncompleteAdapterIdentity,
    MissingAdapterErrorCode,
    UnexpectedErrorCode,
    IncompatibleBrainStatus,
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
                "\\"outcome\\":\\"{}\\"",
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
        let envelope = ResultEnvelopeV2 {
            result: base_result(ResultStatus::Denied),
            adapter_invocation: AdapterInvocation::NotInvoked {
                reason_code: "UNSUPPORTED_ADAPTER_VERSION".to_owned(),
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
