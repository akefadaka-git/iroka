//! Concrete HTTP-to-runtime adapter. All trust decisions remain in CognitiveRuntime.
use std::time::{SystemTime, UNIX_EPOCH};

use crate::{
    http::{AssistRequestV1, AssistResponseV1, BackendError, CitationV1, CognitiveHttpBackend},
    CognitiveRuntime, DataClassification, ModelProvider, ProviderConsent, RuntimeError,
    RuntimeRequest,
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

/// Concrete backend that binds HTTP input to the authenticated, Kernel-governed runtime.
/// Owner approvals are deliberately not accepted by this v1 public endpoint.
pub struct RuntimeHttpBackend<'a, A, G, L, P, C> {
    pub runtime: &'a CognitiveRuntime<'a, A, G, L>,
    pub provider: &'a P,
    pub clock: &'a C,
}

impl<A, G, L, P, C> CognitiveHttpBackend for RuntimeHttpBackend<'_, A, G, L, P, C>
where
    A: crate::PrincipalAuthenticator + Sync,
    G: crate::GovernancePort<A::Principal> + Sync,
    L: crate::RuntimeAudit + Sync,
    P: ModelProvider + Send + Sync,
    C: UnixClock,
{
    fn assist(
        &self,
        bearer_credential: &str,
        request_id: &str,
        correlation_id: &str,
        request: AssistRequestV1,
    ) -> Result<AssistResponseV1, BackendError> {
        if request.api_version != "v1"
            || (request.provider_preference != "auto"
                && request.provider_preference != self.provider.provider_id())
        {
            return Err(BackendError::InvalidRequest);
        }
        let risk = match request.risk.as_str() {
            "low" => RiskLevel::Low,
            "moderate" => RiskLevel::Moderate,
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
        let consent = request.consent.map(|c| ProviderConsent {
            provider_id: c.provider_id,
            capability: c.capability,
            // v1 carries an explicit record ID and expiry; grant time is bounded
            // to this request's receipt time and cannot be backdated by the caller.
            granted_at: now,
            expires_at: c.expires_at,
            consent_record_id: c.consent_record_id,
        });
        let mut runtime_request = RuntimeRequest::new(
            request_id,
            correlation_id,
            bearer_credential,
            self.runtime.expected_audience,
            request.capability,
            request.resource,
            risk,
            classification,
            request.prompt,
            now,
        );
        runtime_request.consent = consent;
        let result = self
            .runtime
            .run(&runtime_request, self.provider, None)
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
        RuntimeError::ConsentRequired | RuntimeError::ProviderNotPermittedForClassification => {
            BackendError::ConsentRequired
        }
        RuntimeError::OutputTooLarge => BackendError::TooLarge,
        RuntimeError::ProviderRateLimited => BackendError::RateLimited,
        RuntimeError::ProviderTimeout
        | RuntimeError::ProviderUnavailable
        | RuntimeError::InvalidProviderResponse
        | RuntimeError::AuditUnavailable => BackendError::Unavailable,
    }
}
