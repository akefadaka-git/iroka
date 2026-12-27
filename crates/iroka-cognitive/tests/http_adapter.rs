use std::sync::{
    atomic::{AtomicU32, Ordering},
    Arc,
};

use iroka_cognitive::{
    http::{AssistRequestV1, BackendError, CognitiveHttpBackend},
    http_adapter::{RuntimeHttpBackend, UnixClock},
    CitationVerification, EmergencyStopError, GovernanceOutcome, GovernancePort, ModelProvider,
    ModelRequest, ModelResponse, PrincipalAuthenticator, PrincipalContext, ProviderCitation,
    ProviderDispatchPermit, ProviderFailure, ProviderKind, RuntimeAudit, RuntimeAuditError,
    RuntimeAuditEvent, RuntimeError,
};
use iroka_kernel::{AuthorizationRequest, SignedOwnerApproval};

struct Principal;
impl PrincipalContext for Principal {
    fn subject(&self) -> &str {
        "principal:test"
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
    ) -> Result<Principal, RuntimeError> {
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
        _: &Principal,
        _: &AuthorizationRequest,
        _: Option<&SignedOwnerApproval>,
        _: &str,
        _: &str,
        _: u64,
    ) -> GovernanceOutcome {
        self.0
    }
}
struct Audit;
impl RuntimeAudit for Audit {
    fn append(&self, _: &RuntimeAuditEvent) -> Result<(), RuntimeAuditError> {
        Ok(())
    }
}
struct Provider {
    kind: ProviderKind,
    calls: AtomicU32,
}
impl ModelProvider for Provider {
    fn provider_id(&self) -> &str {
        "local-test"
    }
    fn model_id(&self) -> &str {
        "model-test"
    }
    fn kind(&self) -> ProviderKind {
        self.kind
    }
    fn complete(&self, request: &ModelRequest) -> Result<ModelResponse, ProviderFailure> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(ModelResponse {
            provider_id: self.provider_id().into(),
            model_id: self.model_id().into(),
            content: format!("Draft: {}", request.user_prompt),
            citations: vec![ProviderCitation {
                source_id: "source:test".into(),
                locator: "section 1".into(),
                excerpt: None,
                verification: CitationVerification::Unverified,
            }],
        })
    }
}
struct Clock;
impl UnixClock for Clock {
    fn now(&self) -> u64 {
        1_700_000_000
    }
}

fn backend(
    outcome: GovernanceOutcome,
    kind: ProviderKind,
) -> (
    RuntimeHttpBackend<Auth, Governance, Audit, Provider, Clock>,
    Arc<Provider>,
) {
    let provider = Arc::new(Provider {
        kind,
        calls: AtomicU32::new(0),
    });
    let backend = RuntimeHttpBackend::new_for_test(
        Arc::new(Auth),
        Arc::new(Governance(outcome)),
        Arc::new(Audit),
        "iroka",
        provider.clone(),
        Arc::new(Clock),
    );
    (backend, provider)
}

fn request(classification: &str) -> AssistRequestV1 {
    AssistRequestV1 {
        api_version: "v1".into(),
        capability: "study.assist".into(),
        resource: "sermon:123".into(),
        risk: "low".into(),
        classification: classification.into(),
        prompt: "Explain this passage".into(),
        provider_preference: "local_only".into(),
    }
}

#[test]
fn concrete_adapter_returns_reviewable_draft_and_unverified_citations() {
    let (backend, provider) = backend(GovernanceOutcome::Allow, ProviderKind::Local);
    let response = backend
        .assist("valid", "req-1", "corr-1", request("internal"))
        .unwrap();
    assert_eq!(response.origin, "IROKA_MODEL_DRAFT");
    assert!(response.requires_human_review);
    assert_eq!(response.citations[0].verification, "unverified");
    assert_eq!(response.request_id, "req-1");
    assert_eq!(provider.calls.load(Ordering::SeqCst), 1);
}

#[test]
fn concrete_adapter_rejects_invalid_credentials_before_provider_call() {
    let (backend, provider) = backend(GovernanceOutcome::Allow, ProviderKind::Local);
    assert!(matches!(
        backend.assist("bad", "req-2", "corr-2", request("public")),
        Err(BackendError::InvalidCredential)
    ));
    assert_eq!(provider.calls.load(Ordering::SeqCst), 0);
}

#[test]
fn concrete_adapter_rejects_external_provider_configuration_on_local_only_http_contract() {
    let (backend, provider) = backend(GovernanceOutcome::Allow, ProviderKind::External);
    assert!(matches!(
        backend.assist("valid", "req-3", "corr-3", request("confidential")),
        Err(BackendError::InvalidRequest)
    ));
    assert_eq!(provider.calls.load(Ordering::SeqCst), 0);
}

#[test]
fn concrete_adapter_preserves_kernel_denial_without_provider_execution() {
    let (backend, provider) = backend(GovernanceOutcome::Deny, ProviderKind::Local);
    assert!(matches!(
        backend.assist("valid", "req-4", "corr-4", request("public")),
        Err(BackendError::GovernanceDenied)
    ));
    assert_eq!(provider.calls.load(Ordering::SeqCst), 0);
}

#[test]
fn concrete_adapter_accepts_openapi_medium_risk_value() {
    let (backend, provider) = backend(GovernanceOutcome::Allow, ProviderKind::Local);
    let mut req = request("internal");
    req.risk = "medium".into();
    assert!(backend
        .assist("valid", "req-medium", "corr-medium", req)
        .is_ok());
    assert_eq!(provider.calls.load(Ordering::SeqCst), 1);
}


#[test]
fn concrete_adapter_requires_kernel_approval_before_provider_execution() {
    let (backend, provider) = backend(GovernanceOutcome::RequireApproval, ProviderKind::Local);
    assert!(matches!(
        backend.assist("valid", "req-approval", "corr-approval", request("public")),
        Err(BackendError::ApprovalRequired)
    ));
    assert_eq!(
        provider.calls.load(Ordering::SeqCst),
        0,
        "REQUIRE_APPROVAL must never be treated as ALLOW"
    );
}
