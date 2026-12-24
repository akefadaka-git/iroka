//! Provider-independent G11 Profile C checkpoint publication lifecycle.
//!
//! This module models local workflow state only. It does not establish external
//! immutability, independent administration, or production assurance. Callers
//! may advance to Published only after an immutable put and exact-byte readback;
//! they may advance to Verified only after an authenticated enumeration and
//! complete signature/chain reconciliation against a trusted snapshot.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckpointPublicationState {
    Queued,
    Publishing,
    RetryableFailure,
    Published,
    Verified,
    PermanentFailure,
    ReconciliationRequired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckpointLifecycleError {
    InvalidTransition,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckpointLifecycle {
    state: CheckpointPublicationState,
}

impl CheckpointLifecycle {
    /// A checkpoint enters the outbox in Queued state.
    pub const fn queued() -> Self {
        Self {
            state: CheckpointPublicationState::Queued,
        }
    }

    pub const fn state(&self) -> CheckpointPublicationState {
        self.state
    }

    /// Begin or retry an idempotent publication attempt.
    pub fn begin_publication(&mut self) -> Result<(), CheckpointLifecycleError> {
        match self.state {
            CheckpointPublicationState::Queued
            | CheckpointPublicationState::RetryableFailure => {
                self.state = CheckpointPublicationState::Publishing;
                Ok(())
            }
            _ => Err(CheckpointLifecycleError::InvalidTransition),
        }
    }

    /// Record success only after destination readback exactly matches bytes.
    /// This is a caller-enforced evidence precondition, not proof supplied by
    /// this state machine or a substitute for destination immutability.
    pub fn record_exact_readback(&mut self) -> Result<(), CheckpointLifecycleError> {
        self.transition_from(
            CheckpointPublicationState::Publishing,
            CheckpointPublicationState::Published,
        )
    }

    /// Record success only after authenticated enumeration, signature checks,
    /// trusted-key checks, and full chain reconciliation have succeeded.
    pub fn record_verified_reconciliation(&mut self) -> Result<(), CheckpointLifecycleError> {
        match self.state {
            CheckpointPublicationState::Published
            | CheckpointPublicationState::ReconciliationRequired => {
                self.state = CheckpointPublicationState::Verified;
                Ok(())
            }
            _ => Err(CheckpointLifecycleError::InvalidTransition),
        }
    }

    pub fn record_retryable_failure(&mut self) -> Result<(), CheckpointLifecycleError> {
        self.transition_from(
            CheckpointPublicationState::Publishing,
            CheckpointPublicationState::RetryableFailure,
        )
    }

    pub fn record_permanent_failure(&mut self) -> Result<(), CheckpointLifecycleError> {
        match self.state {
            CheckpointPublicationState::Publishing
            | CheckpointPublicationState::RetryableFailure => {
                self.state = CheckpointPublicationState::PermanentFailure;
                Ok(())
            }
            _ => Err(CheckpointLifecycleError::InvalidTransition),
        }
    }

    /// A discrepancy or ambiguous outcome invalidates the positive state.
    pub fn require_reconciliation(&mut self) -> Result<(), CheckpointLifecycleError> {
        match self.state {
            CheckpointPublicationState::Publishing
            | CheckpointPublicationState::RetryableFailure
            | CheckpointPublicationState::Published
            | CheckpointPublicationState::Verified => {
                self.state = CheckpointPublicationState::ReconciliationRequired;
                Ok(())
            }
            _ => Err(CheckpointLifecycleError::InvalidTransition),
        }
    }

    fn transition_from(
        &mut self,
        expected: CheckpointPublicationState,
        next: CheckpointPublicationState,
    ) -> Result<(), CheckpointLifecycleError> {
        if self.state != expected {
            return Err(CheckpointLifecycleError::InvalidTransition);
        }
        self.state = next;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lifecycle_requires_ordered_publication_and_verification() {
        let mut lifecycle = CheckpointLifecycle::queued();
        assert_eq!(lifecycle.state(), CheckpointPublicationState::Queued);
        assert_eq!(
            lifecycle.record_exact_readback(),
            Err(CheckpointLifecycleError::InvalidTransition)
        );
        lifecycle.begin_publication().unwrap();
        lifecycle.record_exact_readback().unwrap();
        assert_eq!(lifecycle.state(), CheckpointPublicationState::Published);
        lifecycle.record_verified_reconciliation().unwrap();
        assert_eq!(lifecycle.state(), CheckpointPublicationState::Verified);
    }

    #[test]
    fn retryable_failure_can_retry_but_permanent_failure_cannot() {
        let mut lifecycle = CheckpointLifecycle::queued();
        lifecycle.begin_publication().unwrap();
        lifecycle.record_retryable_failure().unwrap();
        lifecycle.begin_publication().unwrap();
        lifecycle.record_permanent_failure().unwrap();
        assert_eq!(
            lifecycle.state(),
            CheckpointPublicationState::PermanentFailure
        );
        assert_eq!(
            lifecycle.begin_publication(),
            Err(CheckpointLifecycleError::InvalidTransition)
        );
    }

    #[test]
    fn discrepancies_demote_positive_states_to_reconciliation() {
        let mut lifecycle = CheckpointLifecycle::queued();
        lifecycle.begin_publication().unwrap();
        lifecycle.record_exact_readback().unwrap();
        lifecycle.record_verified_reconciliation().unwrap();
        lifecycle.require_reconciliation().unwrap();
        assert_eq!(
            lifecycle.state(),
            CheckpointPublicationState::ReconciliationRequired
        );
        lifecycle.record_verified_reconciliation().unwrap();
        assert_eq!(lifecycle.state(), CheckpointPublicationState::Verified);
    }

    #[test]
    fn queued_and_terminal_states_reject_invalid_transitions() {
        let mut queued = CheckpointLifecycle::queued();
        assert_eq!(
            queued.record_permanent_failure(),
            Err(CheckpointLifecycleError::InvalidTransition)
        );
        let mut terminal = CheckpointLifecycle::queued();
        terminal.begin_publication().unwrap();
        terminal.record_permanent_failure().unwrap();
        assert_eq!(
            terminal.record_verified_reconciliation(),
            Err(CheckpointLifecycleError::InvalidTransition)
        );
    }
}
