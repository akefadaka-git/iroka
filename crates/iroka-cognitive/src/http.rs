//! Versioned HTTP transport for the governed cognitive runtime.
//! Deployment composition supplies a backend backed by verified G01, Kernel and audit ports.
use std::sync::Arc;

use axum::{
    extract::{rejection::JsonRejection, DefaultBodyLimit, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use tokio::{net::TcpListener, sync::Semaphore};

const MAX_CONCURRENT_PROVIDER_CALLS: usize = 8;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssistRequestV1 {
    pub api_version: String,
    pub capability: String,
    pub resource: String,
    pub risk: String,
    pub classification: String,
    pub prompt: String,
    pub provider_preference: String,
}

#[derive(Debug, Serialize)]
pub struct CitationV1 {
    pub source_id: String,
    pub locator: String,
    pub excerpt: Option<String>,
    pub verification: &'static str,
}

#[derive(Debug, Serialize)]
pub struct AssistResponseV1 {
    pub api_version: &'static str,
    pub request_id: String,
    pub correlation_id: String,
    pub provider_id: String,
    pub model_id: String,
    pub content: String,
    pub citations: Vec<CitationV1>,
    pub origin: &'static str,
    pub requires_human_review: bool,
}

#[derive(Debug, Clone, Copy)]
pub enum BackendError {
    InvalidRequest,
    InvalidCredential,
    GovernanceDenied,
    ApprovalRequired,
    ConsentRequired,
    ClassificationPolicyDenied,
    TooLarge,
    RateLimited,
    Unavailable,
}

/// Adapter boundary. Implementations must invoke CognitiveRuntime::run and may not
/// bypass authentication, Kernel authorization, provider consent or audit persistence.
pub trait CognitiveHttpBackend: Send + Sync + 'static {
    fn assist(
        &self,
        bearer_credential: &str,
        request_id: &str,
        correlation_id: &str,
        request: AssistRequestV1,
    ) -> Result<AssistResponseV1, BackendError>;
}

// Sealed marker: only the PostgreSQL-backed production composition can be served
// by the public listener entry point. Unit tests may still exercise the private router.
pub(crate) mod production_sealed {
    pub trait Sealed {}
}

/// Only the PostgreSQL-backed production composition can implement this trait.
///
/// A custom backend cannot opt itself into the production listener:
///
/// ```compile_fail
/// use iroka_cognitive::http::{
///     AssistRequestV1, AssistResponseV1, BackendError, CognitiveHttpBackend,
///     ProductionCognitiveHttpBackend,
/// };
///
/// struct CustomBackend;
///
/// impl CognitiveHttpBackend for CustomBackend {
///     fn assist(
///         &self,
///         _: &str,
///         _: &str,
///         _: &str,
///         _: AssistRequestV1,
///     ) -> Result<AssistResponseV1, BackendError> {
///         unimplemented!()
///     }
/// }
///
/// impl ProductionCognitiveHttpBackend for CustomBackend {}
/// ```
#[allow(private_bounds)]
pub trait ProductionCognitiveHttpBackend: CognitiveHttpBackend + production_sealed::Sealed {}

#[derive(Clone)]
struct HttpState {
    backend: Arc<dyn CognitiveHttpBackend>,
    provider_slots: Arc<Semaphore>,
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    api_version: &'static str,
}

async fn health() -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok",
        api_version: "v1",
    })
}

async fn assist(
    State(state): State<HttpState>,
    headers: HeaderMap,
    request: Result<Json<AssistRequestV1>, JsonRejection>,
) -> Result<Json<AssistResponseV1>, HttpError> {
    let Json(request) = request.map_err(|rejection| {
        let error = if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE {
            BackendError::TooLarge
        } else {
            BackendError::InvalidRequest
        };
        HttpError(error)
    })?;
    validate_assist_request(&request).map_err(HttpError)?;
    let bearer = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|value| {
            let (scheme, token) = value.split_once(' ')?;
            (scheme.eq_ignore_ascii_case("Bearer")
                && !token.is_empty()
                && token.len() <= 8 * 1_024
                && !token.chars().any(char::is_whitespace))
            .then_some(token)
        })
        .ok_or(HttpError(BackendError::InvalidCredential))?;
    let bearer = bearer.to_owned();
    let request_id = header_value(&headers, "x-request-id")?;
    let correlation_id = header_value(&headers, "x-correlation-id")?;
    // Never run a synchronous provider on an Axum/Tokio worker. A permit is
    // acquired without waiting and is held inside the blocking closure until the
    // provider actually returns, so a timed-out HTTP waiter cannot free capacity
    // while the underlying synchronous call is still running.
    let permit = state
        .provider_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| HttpError(BackendError::RateLimited))?;
    let backend = state.backend.clone();
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        backend.assist(&bearer, &request_id, &correlation_id, request)
    })
    .await
    .map_err(|_| HttpError(BackendError::Unavailable))?
    .map(Json)
    .map_err(HttpError)
}

fn header_value(headers: &HeaderMap, name: &'static str) -> Result<String, HttpError> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .filter(|v| {
            !v.trim().is_empty()
                && v.trim() == *v
                && v.len() <= 128
                && !v.chars().any(char::is_control)
        })
        .map(str::to_owned)
        .ok_or(HttpError(BackendError::InvalidRequest))
}

/// OpenAPI maxLength is measured in Unicode code points, not UTF-8 bytes.
/// Enforce both dimensions: a character ceiling for contract consistency and
/// a byte ceiling for bounded memory/transport cost. No normalization is
/// performed, so caller-provided text is preserved exactly.
fn validate_text(
    value: &str,
    max_chars: usize,
    max_bytes: usize,
    allow_prompt_whitespace: bool,
) -> bool {
    let chars = value.chars().count();
    !value.trim().is_empty()
        && chars <= max_chars
        && value.len() <= max_bytes
        && !value.chars().any(|ch| {
            ch.is_control() && !(allow_prompt_whitespace && matches!(ch, '\n' | '\r' | '\t'))
        })
}

fn validate_assist_request(request: &AssistRequestV1) -> Result<(), BackendError> {
    let valid = request.api_version == "v1"
        && request.provider_preference == "local_only"
        && matches!(
            request.risk.as_str(),
            "low" | "medium" | "high" | "critical"
        )
        && matches!(
            request.classification.as_str(),
            "public" | "internal" | "confidential" | "restricted"
        )
        && validate_text(&request.capability, 128, 512, false)
        && validate_text(&request.resource, 512, 2_048, false)
        && validate_text(&request.prompt, 8_192, 24 * 1_024, true);
    if valid {
        Ok(())
    } else {
        Err(BackendError::InvalidRequest)
    }
}

struct HttpError(BackendError);

impl IntoResponse for HttpError {
    fn into_response(self) -> Response {
        let (status, code) = match self.0 {
            BackendError::InvalidRequest => (StatusCode::BAD_REQUEST, "INVALID_REQUEST"),
            BackendError::InvalidCredential => (StatusCode::UNAUTHORIZED, "INVALID_CREDENTIAL"),
            BackendError::GovernanceDenied => (StatusCode::FORBIDDEN, "GOVERNANCE_DENIED"),
            BackendError::ApprovalRequired => (StatusCode::FORBIDDEN, "APPROVAL_REQUIRED"),
            BackendError::ConsentRequired => (StatusCode::FORBIDDEN, "CONSENT_REQUIRED"),
            BackendError::ClassificationPolicyDenied => {
                (StatusCode::FORBIDDEN, "CLASSIFICATION_POLICY_DENIED")
            }
            BackendError::TooLarge => (StatusCode::PAYLOAD_TOO_LARGE, "REQUEST_TOO_LARGE"),
            BackendError::RateLimited => (StatusCode::TOO_MANY_REQUESTS, "RATE_LIMITED"),
            BackendError::Unavailable => (StatusCode::SERVICE_UNAVAILABLE, "SERVICE_UNAVAILABLE"),
        };
        (
            status,
            Json(serde_json::json!({"api_version":"v1","error":{"code":code}})),
        )
            .into_response()
    }
}

/// Build the v1 router. TLS termination and credential/key provisioning belong to
/// the deployment host; do not expose this listener publicly without HTTPS.
fn router(backend: Arc<dyn CognitiveHttpBackend>) -> Router {
    router_with_provider_limit(backend, MAX_CONCURRENT_PROVIDER_CALLS)
}

/// Construct the router with an explicit provider concurrency ceiling.
/// A zero limit is normalized to one so the service never becomes permanently
/// unavailable through a misconfigured semaphore.
fn router_with_provider_limit(
    backend: Arc<dyn CognitiveHttpBackend>,
    max_concurrent_calls: usize,
) -> Router {
    Router::new()
        .route("/v1/health", get(health))
        .route("/v1/assist", post(assist))
        .layer(DefaultBodyLimit::max(40 * 1024))
        .with_state(HttpState {
            backend,
            provider_slots: Arc::new(Semaphore::new(max_concurrent_calls.max(1))),
        })
}

/// Unsealed router access is available only to explicitly opted-in test builds.
#[cfg(feature = "test-support")]
pub fn test_router_with_provider_limit(
    backend: Arc<dyn CognitiveHttpBackend>,
    max_concurrent_calls: usize,
) -> Router {
    router_with_provider_limit(backend, max_concurrent_calls)
}

/// Serve on a caller-provided listener after deployment has installed its trust,
/// policy, provider and durable audit configuration.
pub async fn serve<B>(listener: TcpListener, backend: Arc<B>) -> std::io::Result<()>
where
    B: ProductionCognitiveHttpBackend,
{
    let backend: Arc<dyn CognitiveHttpBackend> = backend;
    axum::serve(listener, router(backend)).await
}

#[cfg(test)]
mod request_validation_tests {
    use super::{validate_assist_request, AssistRequestV1, BackendError};

    fn request(prompt: &str) -> AssistRequestV1 {
        AssistRequestV1 {
            api_version: "v1".into(),
            capability: "study.assist".into(),
            resource: "sermon:123".into(),
            risk: "low".into(),
            classification: "internal".into(),
            prompt: prompt.into(),
            provider_preference: "local_only".into(),
        }
    }

    #[test]
    fn accepts_amharic_and_mixed_unicode_without_normalizing_text() {
        let value = "ጌኤዦ ማፃኣፖ — Explain መዝሙር 23 🌿";
        let req = request(value);
        assert!(validate_assist_request(&req).is_ok());
        assert_eq!(req.prompt, value);
    }

    #[test]
    fn enforces_unicode_code_point_limit_at_boundary() {
        assert!(validate_assist_request(&request(&"ሀ".repeat(8_192))).is_ok());
        assert!(matches!(
            validate_assist_request(&request(&"ሀ".repeat(8_193))),
            Err(BackendError::InvalidRequest)
        ));
    }

    #[test]
    fn enforces_utf8_byte_limit_independently_of_code_point_limit() {
        // Each emoji scalar is four UTF-8 bytes; this remains at 8,192 code points
        // but exceeds the 24 KiB encoded-byte ceiling.
        assert!(matches!(
            validate_assist_request(&request(&"🌿".repeat(8_192))),
            Err(BackendError::InvalidRequest)
        ));
    }

    #[test]
    fn rejects_whitespace_only_and_disallowed_control_characters() {
        assert!(matches!(
            validate_assist_request(&request(" \n\t ")),
            Err(BackendError::InvalidRequest)
        ));
        assert!(matches!(
            validate_assist_request(&request("valid\u{0007}text")),
            Err(BackendError::InvalidRequest)
        ));
        assert!(validate_assist_request(&request("line one\nline two")).is_ok());
    }

    #[test]
    fn rejects_invalid_enums_and_oversized_identifiers() {
        let mut req = request("valid");
        req.risk = "moderate".into();
        assert!(matches!(
            validate_assist_request(&req),
            Err(BackendError::InvalidRequest)
        ));
        let mut req = request("valid");
        req.capability = "x".repeat(129);
        assert!(matches!(
            validate_assist_request(&req),
            Err(BackendError::InvalidRequest)
        ));
    }

    #[test]
    fn rejects_non_local_provider_preferences_and_unknown_api_versions() {
        let mut req = request("valid");
        req.provider_preference = "auto".into();
        assert!(matches!(
            validate_assist_request(&req),
            Err(BackendError::InvalidRequest)
        ));

        let mut req = request("valid");
        req.api_version = "v2".into();
        assert!(matches!(
            validate_assist_request(&req),
            Err(BackendError::InvalidRequest)
        ));

        let mut req = request("valid");
        req.classification = "top_secret".into();
        assert!(matches!(
            validate_assist_request(&req),
            Err(BackendError::InvalidRequest)
        ));
    }
}
