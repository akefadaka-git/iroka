//! Versioned HTTP transport for the governed cognitive runtime.
//! Deployment composition supplies a backend backed by verified G01, Kernel and audit ports.
use std::sync::Arc;

use axum::{
    extract::{DefaultBodyLimit, State},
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
    Json(request): Json<AssistRequestV1>,
) -> Result<Json<AssistResponseV1>, HttpError> {
    let bearer = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .filter(|v| !v.trim().is_empty())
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
    let request_id = request_id;
    let correlation_id = correlation_id;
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
        .filter(|v| !v.trim().is_empty() && v.len() <= 128)
        .map(str::to_owned)
        .ok_or(HttpError(BackendError::InvalidRequest))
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
pub fn router(backend: Arc<dyn CognitiveHttpBackend>) -> Router {
    router_with_provider_limit(backend, MAX_CONCURRENT_PROVIDER_CALLS)
}

/// Construct the router with an explicit provider concurrency ceiling.
/// A zero limit is normalized to one so the service never becomes permanently
/// unavailable through a misconfigured semaphore.
pub fn router_with_provider_limit(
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

/// Serve on a caller-provided listener after deployment has installed its trust,
/// policy, provider and durable audit configuration.
pub async fn serve(
    listener: TcpListener,
    backend: Arc<dyn CognitiveHttpBackend>,
) -> std::io::Result<()> {
    axum::serve(listener, router(backend)).await
}
