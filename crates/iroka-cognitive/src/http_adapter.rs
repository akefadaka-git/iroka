//! Concrete HTTP-to-runtime adapter. All trust decisions remain in CognitiveRuntime.
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::{
    http::{AssistRequestV1, AssistResponseV1, BackendError, CitationV1, CognitiveHttpBackend},
    CognitiveRuntime, DataClassification, ModelProvider, RuntimeError, RuntimeRequest,
};
use iroka_kernel::RiskLevel;

/// Injectable wall clock keeps expiry checks deterministic in integration tests.
pub trait UnixClock: Send + Sync {
    fn now(&self) -> u64;
}

pub struct SystemUnixClock;
impl UnixClock for SystemUnixClock {
    fn now(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }
}

/// Owned, shareable runtime dependencies suitable for Axum's 'static router state.
/// Each request constructs a short-lived CognitiveRuntime borrowing these dependencies.
/// HTTP adapter. Its generic constructor is crate-private so external production
/// callers must obtain it from ProductionRuntimeComposition.
///
/// ```compile_fail
/// use iroka_cognitive::http_adapter::RuntimeHttpBackend;
/// use std::sync::Arc;
///
/// let _backend = RuntimeHttpBackend::<(), (), (), (), ()>::new(
///     Arc::new(()),
///     Arc::new(()),
///     Arc::new(()),
///     "iroka-app",
///     Arc::new(()),
///     Arc::new(()),
/// );
/// ```
pub struct RuntimeHttpBackend<A, G, L, P, C> {
    authenticator: Arc<A>,
    governance: Arc<G>,
    audit: Arc<L>,
    expected_audience: String,
    provider: Arc<P>,
    clock: Arc<C>,
}

impl<A, G, L, P, C> RuntimeHttpBackend<A, G, L, P, C> {
    pub(crate) fn new(
        authenticator: Arc<A>,
        governance: Arc<G>,
        audit: Arc<L>,
        expected_audience: impl Into<String>,
        provider: Arc<P>,
        clock: Arc<C>,
    ) -> Self {
        Self {
            authenticator,
            governance,
            audit,
            expected_audience: expected_audience.into(),
            provider,
            clock,
        }
    }

    /// Generic constructor for integration tests; production construction is
    /// restricted to ProductionRuntimeComposition.
    #[cfg(feature = "test-support")]
    pub fn new_for_test(
        authenticator: Arc<A>,
        governance: Arc<G>,
        audit: Arc<L>,
        expected_audience: impl Into<String>,
        provider: Arc<P>,
        clock: Arc<C>,
    ) -> Self {
        Self::new(
            authenticator,
            governance,
            audit,
            expected_audience,
            provider,
            clock,
        )
    }
}

impl<A, G, L, P, C> CognitiveHttpBackend for RuntimeHttpBackend<A, G, L, P, C>
where
    A: crate::PrincipalAuthenticator + Send + Sync + 'static,
    A::Principal: Send + Sync,
    G: crate::GovernancePort<A::Principal> + Send + Sync + 'static,
    L: crate::RuntimeAudit + Send + Sync + 'static,
    P: ModelProvider + Send + Sync + 'static,
    C: UnixClock + 'static,
{
    fn assist(
        &self,
        bearer_credential: &str,
        request_id: &str,
        correlation_id: &str,
        request: AssistRequestV1,
    ) -> Result<AssistResponseV1, BackendError> {
        // HTTP v1 deliberately exposes local-only execution until a trusted
        // consent verifier and provider registry are wired into this boundary.
        if request.api_version != "v1"
            || request.provider_preference != "local_only"
            || self.provider.kind() != crate::ProviderKind::Local
        {
            return Err(BackendError::InvalidRequest);
        }
        let risk = match request.risk.as_str() {
            "low" => RiskLevel::Low,
            "medium" => RiskLevel::Moderate,
            "high" => RiskLevel::High,
            "critical" => RiskLevel::Critical,
            _ => return Err(BackendError::InvalidRequest),
        };
        let classification = match request.classification.as_str() {
            "public" => DataClassification::Public,
            "internal" => DataClassification::Internal,
            "confidential" => DataClassification::Confidential,
            "restricted" => DataClassification::Restricted,
            _ => return Err(BackendError::InvalidRequest),
        };
        let now = self.clock.now();
        let runtime = CognitiveRuntime {
            authenticator: self.authenticator.as_ref(),
            governance: self.governance.as_ref(),
            audit: self.audit.as_ref(),
            expected_audience: &self.expected_audience,
        };
        let runtime_request = RuntimeRequest::new(
            request_id,
            correlation_id,
            bearer_credential,
            &self.expected_audience,
            request.capability,
            request.resource,
            risk,
            classification,
            request.prompt,
            now,
        );
        let result = runtime
            .run(&runtime_request, self.provider.as_ref(), None)
            .map_err(map_runtime_error)?;
        Ok(AssistResponseV1 {
            api_version: "v1",
            request_id: result.request_id,
            correlation_id: result.correlation_id,
            provider_id: result.provider_id,
            model_id: result.model_id,
            content: result.content,
            citations: result
                .citations
                .into_iter()
                .map(|c| CitationV1 {
                    source_id: c.source_id,
                    locator: c.locator,
                    excerpt: c.excerpt,
                    verification: match c.verification {
                        crate::CitationVerification::Unverified => "unverified",
                    },
                })
                .collect(),
            origin: result.origin,
            requires_human_review: result.requires_human_review,
        })
    }
}

fn map_runtime_error(error: RuntimeError) -> BackendError {
    match error {
        RuntimeError::MalformedRequest => BackendError::InvalidRequest,
        RuntimeError::InvalidCredential => BackendError::InvalidCredential,
        RuntimeError::AuthorizationDenied | RuntimeError::Escalated => {
            BackendError::GovernanceDenied
        }
        RuntimeError::ApprovalRequired => BackendError::ApprovalRequired,
        RuntimeError::ConsentRequired => BackendError::ConsentRequired,
        RuntimeError::ProviderNotPermittedForClassification => {
            BackendError::ClassificationPolicyDenied
        }
        RuntimeError::OutputTooLarge => BackendError::TooLarge,
        RuntimeError::ProviderRateLimited => BackendError::RateLimited,
        RuntimeError::EmergencyStopActive => BackendError::GovernanceDenied,
        RuntimeError::ProviderTimeout
        | RuntimeError::ProviderUnavailable
        | RuntimeError::InvalidProviderResponse
        | RuntimeError::AuditUnavailable => BackendError::Unavailable,
    }
}
