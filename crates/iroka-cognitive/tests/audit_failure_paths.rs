use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Mutex,
};

use iroka_cognitive::{
    CognitiveRuntime, DataClassification, EmergencyStopError, GovernanceOutcome, GovernancePort,
    ModelProvider, ModelRequest, ModelResponse, PrincipalAuthenticator, PrincipalContext,
    ProviderDispatchPermit, ProviderFailure, ProviderKind, RuntimeAudit, RuntimeAuditError,
    RuntimeAuditEvent, RuntimeAuditPhase, RuntimeError, RuntimeRequest,
};
use iroka_kernel::{AuthorizationRequest, RiskLevel, SignedOwnerApproval};

struct Principal;
impl PrincipalContext for Principal {
    fn subject(&self) -> &str {
        "principal:audit-test"
    }
}

struct Auth;
impl PrincipalAuthenticator for Auth {
    type Principal = Principal;

    fn authenticate(
        &self,
        credential: &str,
        _audience: &str,
        _now: u64,
    ) -> Result<Self::Principal, RuntimeError> {
        if credential == "valid" {
            Ok(Principal)
        } else {
            Err(RuntimeError::InvalidCredential)
        }
    }
}

struct NoopDispatchPermit;
impl ProviderDispatchPermit for NoopDispatchPermit {}

struct Governance(GovernanceOutcome);
impl GovernancePort<Principal> for Governance {
    fn emergency_stop_active(&self) -> Result<bool, EmergencyStopError> {
        Ok(false)
    }

    fn acquire_provider_dispatch_permit(
        &self,
    ) -> Result<Box<dyn ProviderDispatchPermit + '_>, EmergencyStopError> {
        Ok(Box::new(NoopDispatchPermit))
    }

    fn authorize(
        &self,
        _principal: &Principal,
        _request: &AuthorizationRequest,
        _approval: Option<&SignedOwnerApproval>,
        _request_id: &str,
        _correlation_id: &str,
        _now: u64,
    ) -> GovernanceOutcome {
        self.0
    }
}

struct FailingAudit {
    fail_on_append: usize,
    calls: AtomicUsize,
    events: Mutex<Vec<RuntimeAuditEvent>>,
}
impl FailingAudit {
    fn new(fail_on_append: usize) -> Self {
        Self {
            fail_on_append,
            calls: AtomicUsize::new(0),
            events: Mutex::new(Vec::new()),
        }
    }

    fn phases(&self) -> Vec<RuntimeAuditPhase> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .map(|event| event.phase)
            .collect()
    }
}
impl RuntimeAudit for FailingAudit {
    fn append(&self, event: &RuntimeAuditEvent) -> Result<(), RuntimeAuditError> {
        let call = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
        if call == self.fail_on_append {
            return Err(RuntimeAuditError::Unavailable);
        }
        self.events.lock().unwrap().push(event.clone());
        Ok(())
    }
}

struct Provider {
    kind: ProviderKind,
    failure: Option<ProviderFailure>,
    calls: AtomicUsize,
}
impl ModelProvider for Provider {
    fn provider_id(&self) -> &str {
        "audit-test-provider"
    }

    fn model_id(&self) -> &str {
        "audit-test-model"
    }

    fn kind(&self) -> ProviderKind {
        self.kind
    }

    fn complete(&self, request: &ModelRequest) -> Result<ModelResponse, ProviderFailure> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if let Some(failure) = self.failure {
            return Err(failure);
        }
        Ok(ModelResponse {
            provider_id: self.provider_id().into(),
            model_id: self.model_id().into(),
            content: format!("draft: {}", request.user_prompt),
            citations: Vec::new(),
        })
    }
}

fn request() -> RuntimeRequest {
    RuntimeRequest::new(
        "audit:req-1",
        "audit:trace-1",
        "valid",
        "iroka-app",
        "study.exposition",
        "sermon:draft-1",
        RiskLevel::Low,
        DataClassification::Internal,
        "Explain the selected passage.",
        1_700_000_000,
    )
}

fn execute(
    audit: &FailingAudit,
    governance: GovernanceOutcome,
    provider: &Provider,
    request: &RuntimeRequest,
) -> Result<iroka_cognitive::RuntimeResult, RuntimeError> {
    let auth = Auth;
    let governance = Governance(governance);
    let runtime = CognitiveRuntime {
        authenticator: &auth,
        governance: &governance,
        audit,
        expected_audience: "iroka-app",
    };
    runtime.run(request, provider, None)
}

fn provider(kind: ProviderKind, failure: Option<ProviderFailure>) -> Provider {
    Provider {
        kind,
        failure,
        calls: AtomicUsize::new(0),
    }
}

#[test]
fn audit_store_failure_on_malformed_request_rejection_fails_closed() {
    let audit = FailingAudit::new(1);
    let provider = provider(ProviderKind::Local, None);
    let mut request = request();
    request.prompt = "  ".into();

    assert_eq!(
        execute(&audit, GovernanceOutcome::Allow, &provider, &request),
        Err(RuntimeError::AuditUnavailable)
    );
    assert_eq!(provider.calls.load(Ordering::SeqCst), 0);
    assert!(audit.phases().is_empty());
}

#[test]
fn audit_store_failure_on_unauthenticated_rejection_fails_closed() {
    let audit = FailingAudit::new(1);
    let provider = provider(ProviderKind::Local, None);
    let mut request = request();
    request.bearer_credential = "invalid".into();

    assert_eq!(
        execute(&audit, GovernanceOutcome::Allow, &provider, &request),
        Err(RuntimeError::AuditUnavailable)
    );
    assert_eq!(provider.calls.load(Ordering::SeqCst), 0);
}

#[test]
fn audit_store_failure_on_governance_rejection_fails_closed() {
    let audit = FailingAudit::new(1);
    let provider = provider(ProviderKind::Local, None);

    assert_eq!(
        execute(&audit, GovernanceOutcome::Deny, &provider, &request()),
        Err(RuntimeError::AuditUnavailable)
    );
    assert_eq!(provider.calls.load(Ordering::SeqCst), 0);
}

#[test]
fn audit_store_failure_on_provider_policy_rejection_fails_closed() {
    let audit = FailingAudit::new(1);
    let provider = provider(ProviderKind::External, None);

    assert_eq!(
        execute(&audit, GovernanceOutcome::Allow, &provider, &request()),
        Err(RuntimeError::AuditUnavailable)
    );
    assert_eq!(provider.calls.load(Ordering::SeqCst), 0);
}

#[test]
fn audit_store_failure_before_provider_execution_prevents_the_call() {
    let audit = FailingAudit::new(1);
    let provider = provider(ProviderKind::Local, None);

    assert_eq!(
        execute(&audit, GovernanceOutcome::Allow, &provider, &request()),
        Err(RuntimeError::AuditUnavailable)
    );
    assert_eq!(provider.calls.load(Ordering::SeqCst), 0);
}

#[test]
fn audit_store_failure_recording_provider_failure_returns_audit_unavailable() {
    let audit = FailingAudit::new(2);
    let provider = provider(ProviderKind::Local, Some(ProviderFailure::Unavailable));

    assert_eq!(
        execute(&audit, GovernanceOutcome::Allow, &provider, &request()),
        Err(RuntimeError::AuditUnavailable)
    );
    assert_eq!(provider.calls.load(Ordering::SeqCst), 1);
    assert_eq!(audit.phases(), vec![RuntimeAuditPhase::RequestAccepted]);
}

#[test]
fn audit_store_failure_recording_provider_completion_returns_audit_unavailable() {
    let audit = FailingAudit::new(2);
    let provider = provider(ProviderKind::Local, None);

    assert_eq!(
        execute(&audit, GovernanceOutcome::Allow, &provider, &request()),
        Err(RuntimeError::AuditUnavailable)
    );
    assert_eq!(provider.calls.load(Ordering::SeqCst), 1);
    assert_eq!(audit.phases(), vec![RuntimeAuditPhase::RequestAccepted]);
}

struct StopAfterFirstCheck {
    checks: AtomicUsize,
}

impl GovernancePort<Principal> for StopAfterFirstCheck {
    fn emergency_stop_active(&self) -> Result<bool, EmergencyStopError> {
        Ok(self.checks.fetch_add(1, Ordering::SeqCst) >= 1)
    }

    fn acquire_provider_dispatch_permit(
        &self,
    ) -> Result<Box<dyn ProviderDispatchPermit + '_>, EmergencyStopError> {
        Err(EmergencyStopError::Active)
    }

    fn authorize(
        &self,
        _principal: &Principal,
        _request: &AuthorizationRequest,
        _approval: Option<&SignedOwnerApproval>,
        _request_id: &str,
        _correlation_id: &str,
        _now: u64,
    ) -> GovernanceOutcome {
        GovernanceOutcome::Allow
    }
}

#[test]
fn audit_store_failure_when_stop_activates_after_acceptance_prevents_dispatch() {
    let audit = FailingAudit::new(2);
    let provider = provider(ProviderKind::Local, None);
    let auth = Auth;
    let governance = StopAfterFirstCheck {
        checks: AtomicUsize::new(0),
    };
    let runtime = CognitiveRuntime {
        authenticator: &auth,
        governance: &governance,
        audit: &audit,
        expected_audience: "iroka-app",
    };

    assert_eq!(
        runtime.run(&request(), &provider, None),
        Err(RuntimeError::AuditUnavailable)
    );
    assert_eq!(provider.calls.load(Ordering::SeqCst), 0);
    assert_eq!(audit.phases(), vec![RuntimeAuditPhase::RequestAccepted]);
}
