use iroka_cognitive::brain::{
    CognitiveTask, TaskClassification, TaskEnvelope, TaskError, TaskStage, MAX_TASK_TRANSITIONS,
    TASK_SCHEMA_VERSION,
};

fn envelope(now: u64) -> TaskEnvelope {
    TaskEnvelope {
        schema_version: TASK_SCHEMA_VERSION.into(),
        task_id: "task-001".into(),
        request_id: "request-001".into(),
        correlation_id: "correlation-001".into(),
        causation_id: Some("cause-000".into()),
        principal_ref: "principal:opaque".into(),
        tenant_ref: "tenant:opaque".into(),
        capability: "cognition.assist".into(),
        resource_ref: "resource:opaque".into(),
        classification: TaskClassification::Internal,
        purpose: "answer the user's question".into(),
        deadline_unix: now + 100,
        transition_budget: 9,
    }
}

fn advance_to_governance(task: &mut CognitiveTask) {
    let stages = [
        TaskStage::Normalized,
        TaskStage::Perceived,
        TaskStage::Interpreted,
        TaskStage::ContextRequested,
        TaskStage::Attended,
        TaskStage::Reasoned,
        TaskStage::Predicted,
        TaskStage::Planned,
        TaskStage::GovernancePending,
    ];
    for (index, stage) in stages.into_iter().enumerate() {
        task.advance(stage, 11 + index as u64)
            .expect("the declared BRAIN transition order is valid");
    }
}

#[test]
fn task_follows_the_typed_bounded_path_to_governance_submission() {
    let mut task = CognitiveTask::new(envelope(10), 10).unwrap();
    advance_to_governance(&mut task);

    assert_eq!(task.stage(), TaskStage::GovernancePending);
    assert!(!task.is_terminal());
    assert_eq!(task.transitions().len(), 9);
    assert!(task.transitions().iter().all(|event| {
        event.correlation_id == "correlation-001"
            && event.sequence > 0
            && event.occurred_at_unix < task.envelope().deadline_unix
    }));
}

#[test]
fn task_rejects_skipped_or_reordered_cognitive_phases() {
    let mut task = CognitiveTask::new(envelope(10), 10).unwrap();

    assert_eq!(
        task.advance(TaskStage::Reasoned, 11),
        Err(TaskError::InvalidTransition)
    );
    assert_eq!(task.stage(), TaskStage::Accepted);
    assert!(task.transitions().is_empty());
}

#[test]
fn task_enforces_forward_transition_budget() {
    let mut request = envelope(10);
    request.transition_budget = 1;
    let mut task = CognitiveTask::new(request, 10).unwrap();

    task.advance(TaskStage::Normalized, 11).unwrap();
    assert_eq!(
        task.advance(TaskStage::Perceived, 12),
        Err(TaskError::TransitionBudgetExhausted)
    );
    assert_eq!(task.stage(), TaskStage::Normalized);
}

#[test]
fn task_expires_at_the_exclusive_deadline_and_cannot_resume() {
    let mut request = envelope(10);
    request.deadline_unix = 12;
    let mut task = CognitiveTask::new(request, 10).unwrap();

    assert_eq!(
        task.advance(TaskStage::Normalized, 12),
        Err(TaskError::DeadlineExceeded)
    );
    assert_eq!(task.stage(), TaskStage::DeadlineExceeded);
    assert!(task.is_terminal());
    assert_eq!(
        task.advance(TaskStage::Perceived, 13),
        Err(TaskError::TerminalState)
    );
}

#[test]
fn task_can_be_cancelled_and_cannot_resume() {
    let mut task = CognitiveTask::new(envelope(10), 10).unwrap();
    task.advance(TaskStage::Normalized, 11).unwrap();
    task.cancel(12).unwrap();

    assert_eq!(task.stage(), TaskStage::Cancelled);
    assert!(task.is_terminal());
    assert_eq!(task.cancel(13), Err(TaskError::TerminalState));
}

#[test]
fn task_rejects_non_monotonic_transition_timestamps() {
    let mut task = CognitiveTask::new(envelope(10), 10).unwrap();
    task.advance(TaskStage::Normalized, 12).unwrap();

    assert_eq!(
        task.advance(TaskStage::Perceived, 11),
        Err(TaskError::NonMonotonicTime)
    );
    assert_eq!(task.stage(), TaskStage::Normalized);
}

#[test]
fn task_validates_schema_references_and_bounded_budget() {
    let mut unsupported = envelope(10);
    unsupported.schema_version = "2.0.0".into();
    assert_eq!(
        CognitiveTask::new(unsupported, 10).err(),
        Some(TaskError::UnsupportedSchemaVersion)
    );

    let mut invalid_reference = envelope(10);
    invalid_reference.principal_ref = " ".into();
    assert_eq!(
        CognitiveTask::new(invalid_reference, 10).err(),
        Some(TaskError::InvalidEnvelope)
    );

    let mut excessive_budget = envelope(10);
    excessive_budget.transition_budget = MAX_TASK_TRANSITIONS + 1;
    assert_eq!(
        CognitiveTask::new(excessive_budget, 10).err(),
        Some(TaskError::InvalidEnvelope)
    );
}

#[test]
fn governance_pending_does_not_become_a_tool_or_execution_grant() {
    let mut task = CognitiveTask::new(envelope(10), 10).unwrap();
    advance_to_governance(&mut task);

    // The BRAIN state machine exposes no execution transition or authority token.
    assert_eq!(task.stage(), TaskStage::GovernancePending);
    assert_eq!(
        task.advance(TaskStage::Failed, 30),
        Err(TaskError::InvalidTransition)
    );
    // The rejected transition cannot mutate the terminal handoff marker or history.
    assert_eq!(task.stage(), TaskStage::GovernancePending);
    assert_eq!(task.transitions().len(), 9);
}
