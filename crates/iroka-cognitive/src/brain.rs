//! Bounded BRAIN task-state machine.
//!
//! This module coordinates cognitive work as typed, traceable state transitions.
//! It does not authenticate principals, make governance decisions, access memory,
//! invoke providers, execute tools, or perform protected side effects. The final
//! cognitive stage is GovernancePending: G02 and the trusted Kernel remain the
//! only authority for any protected operation, and G09 must independently
//! authorize effects at their execution boundary.

pub const TASK_SCHEMA_VERSION: &str = "1.0.0";
pub const MAX_TASK_TRANSITIONS: u16 = 32;
const MAX_REFERENCE_BYTES: usize = 128;
const MAX_RESOURCE_BYTES: usize = 512;
const MAX_PURPOSE_BYTES: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskClassification {
    Public,
    Internal,
    Confidential,
    Restricted,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskEnvelope {
    pub schema_version: String,
    pub task_id: String,
    pub request_id: String,
    pub correlation_id: String,
    pub causation_id: Option<String>,
    pub principal_ref: String,
    pub tenant_ref: String,
    pub capability: String,
    pub resource_ref: String,
    pub classification: TaskClassification,
    pub purpose: String,
    /// Exclusive Unix-time deadline. The task expires when now >= deadline_unix.
    pub deadline_unix: u64,
    /// Maximum number of forward cognitive-stage transitions.
    pub transition_budget: u16,
}

impl TaskEnvelope {
    pub fn validate(&self, now_unix: u64) -> Result<(), TaskError> {
        if self.schema_version != TASK_SCHEMA_VERSION {
            return Err(TaskError::UnsupportedSchemaVersion);
        }
        if !valid_text(&self.task_id, MAX_REFERENCE_BYTES)
            || !valid_text(&self.request_id, MAX_REFERENCE_BYTES)
            || !valid_text(&self.correlation_id, MAX_REFERENCE_BYTES)
            || !valid_text(&self.principal_ref, MAX_REFERENCE_BYTES)
            || !valid_text(&self.tenant_ref, MAX_REFERENCE_BYTES)
            || !valid_text(&self.capability, MAX_REFERENCE_BYTES)
            || !valid_text(&self.resource_ref, MAX_RESOURCE_BYTES)
            || !valid_text(&self.purpose, MAX_PURPOSE_BYTES)
            || self
                .causation_id
                .as_ref()
                .is_some_and(|value| !valid_text(value, MAX_REFERENCE_BYTES))
        {
            return Err(TaskError::InvalidEnvelope);
        }
        if self.deadline_unix <= now_unix {
            return Err(TaskError::DeadlineNotFuture);
        }
        if self.transition_budget == 0 || self.transition_budget > MAX_TASK_TRANSITIONS {
            return Err(TaskError::InvalidEnvelope);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskStage {
    Accepted,
    Normalized,
    Perceived,
    Interpreted,
    ContextRequested,
    Attended,
    Reasoned,
    Predicted,
    Planned,
    GovernancePending,
    Cancelled,
    Failed,
    DeadlineExceeded,
}

impl TaskStage {
    fn next(self) -> Option<Self> {
        match self {
            Self::Accepted => Some(Self::Normalized),
            Self::Normalized => Some(Self::Perceived),
            Self::Perceived => Some(Self::Interpreted),
            Self::Interpreted => Some(Self::ContextRequested),
            Self::ContextRequested => Some(Self::Attended),
            Self::Attended => Some(Self::Reasoned),
            Self::Reasoned => Some(Self::Predicted),
            Self::Predicted => Some(Self::Planned),
            Self::Planned => Some(Self::GovernancePending),
            Self::GovernancePending | Self::Cancelled | Self::Failed | Self::DeadlineExceeded => {
                None
            }
        }
    }

    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Cancelled | Self::Failed | Self::DeadlineExceeded
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskTransition {
    pub sequence: u16,
    pub from: TaskStage,
    pub to: TaskStage,
    pub occurred_at_unix: u64,
    pub correlation_id: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskError {
    InvalidEnvelope,
    UnsupportedSchemaVersion,
    DeadlineNotFuture,
    DeadlineExceeded,
    InvalidTransition,
    TransitionBudgetExhausted,
    TerminalState,
    NonMonotonicTime,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CognitiveTask {
    envelope: TaskEnvelope,
    stage: TaskStage,
    started_at_unix: u64,
    forward_transitions: u16,
    transitions: Vec<TaskTransition>,
}

impl CognitiveTask {
    pub fn new(envelope: TaskEnvelope, now_unix: u64) -> Result<Self, TaskError> {
        envelope.validate(now_unix)?;
        Ok(Self {
            envelope,
            stage: TaskStage::Accepted,
            started_at_unix: now_unix,
            forward_transitions: 0,
            transitions: Vec::new(),
        })
    }

    pub fn envelope(&self) -> &TaskEnvelope {
        &self.envelope
    }

    pub fn stage(&self) -> TaskStage {
        self.stage
    }

    pub fn transitions(&self) -> &[TaskTransition] {
        &self.transitions
    }

    pub fn is_terminal(&self) -> bool {
        self.stage.is_terminal()
    }

    /// Advances exactly one legal cognitive phase. GovernancePending is the
    /// final stage exposed here; it is not an authorization or execution grant.
    pub fn advance(&mut self, next: TaskStage, now_unix: u64) -> Result<(), TaskError> {
        self.ensure_live_and_monotonic(now_unix)?;
        // Reject an illegal transition before checking the forward budget. Invalid edges
        // stay InvalidTransition even after all valid forward transitions are consumed.
        // In particular, GovernancePending has no outgoing cognitive transition;
        // exhausting the budget must never obscure that authority boundary.
        if self.stage.next() != Some(next) {
            return Err(TaskError::InvalidTransition);
        }
        if self.forward_transitions >= self.envelope.transition_budget {
            return Err(TaskError::TransitionBudgetExhausted);
        }
        self.record_transition(next, now_unix);
        self.forward_transitions += 1;
        Ok(())
    }

    /// Cancellation is a safety transition and remains available after the
    /// forward-transition budget is exhausted.
    pub fn cancel(&mut self, now_unix: u64) -> Result<(), TaskError> {
        self.ensure_live_and_monotonic(now_unix)?;
        self.record_transition(TaskStage::Cancelled, now_unix);
        Ok(())
    }

    /// Expires the task at or after its exclusive deadline.
    pub fn enforce_deadline(&mut self, now_unix: u64) -> Result<(), TaskError> {
        if self.stage.is_terminal() {
            return Err(TaskError::TerminalState);
        }
        self.ensure_monotonic(now_unix)?;
        if now_unix < self.envelope.deadline_unix {
            return Ok(());
        }
        self.record_transition(TaskStage::DeadlineExceeded, now_unix);
        Err(TaskError::DeadlineExceeded)
    }

    fn ensure_live_and_monotonic(&mut self, now_unix: u64) -> Result<(), TaskError> {
        if self.stage.is_terminal() {
            return Err(TaskError::TerminalState);
        }
        self.ensure_monotonic(now_unix)?;
        if now_unix >= self.envelope.deadline_unix {
            self.record_transition(TaskStage::DeadlineExceeded, now_unix);
            return Err(TaskError::DeadlineExceeded);
        }
        Ok(())
    }

    fn ensure_monotonic(&self, now_unix: u64) -> Result<(), TaskError> {
        let last = self
            .transitions
            .last()
            .map_or(self.started_at_unix, |transition| {
                transition.occurred_at_unix
            });
        if now_unix < last {
            return Err(TaskError::NonMonotonicTime);
        }
        Ok(())
    }

    fn record_transition(&mut self, next: TaskStage, now_unix: u64) {
        let from = self.stage;
        let sequence = u16::try_from(self.transitions.len() + 1)
            .expect("transition history is bounded by the task budget");
        self.transitions.push(TaskTransition {
            sequence,
            from,
            to: next,
            occurred_at_unix: now_unix,
            correlation_id: self.envelope.correlation_id.clone(),
        });
        self.stage = next;
    }
}

fn valid_text(value: &str, max_bytes: usize) -> bool {
    !value.trim().is_empty() && value.len() <= max_bytes && !value.chars().any(char::is_control)
}
