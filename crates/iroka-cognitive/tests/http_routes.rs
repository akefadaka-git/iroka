use std::{
    io,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::http::StatusCode;
use iroka_cognitive::http::{
    router_with_provider_limit, AssistRequestV1, AssistResponseV1, BackendError, CitationV1,
    CognitiveHttpBackend,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
};

#[derive(Clone)]
struct StubBackend {
    result: Result<(), BackendError>,
    observed: Arc<Mutex<Vec<(String, String, String)>>>,
    delay: Duration,
}
impl CognitiveHttpBackend for StubBackend {
    fn assist(
        &self,
        bearer: &str,
        request_id: &str,
        correlation_id: &str,
        _: AssistRequestV1,
    ) -> Result<AssistResponseV1, BackendError> {
        if !self.delay.is_zero() {
            std::thread::sleep(self.delay);
        }
        self.observed.lock().unwrap().push((
            bearer.to_owned(),
            request_id.to_owned(),
            correlation_id.to_owned(),
        ));
        self.result.map(|()| AssistResponseV1 {
            api_version: "v1",
            request_id: request_id.to_owned(),
            correlation_id: correlation_id.to_owned(),
            provider_id: "stub".into(),
            model_id: "stub-model".into(),
            content: "reviewable draft".into(),
            citations: vec![CitationV1 {
                source_id: "source:stub".into(),
                locator: "section 1".into(),
                excerpt: None,
                verification: "unverified",
            }],
            origin: "IROKA_MODEL_DRAFT",
            requires_human_review: true,
        })
    }
}

async fn server(
    result: Result<(), BackendError>,
) -> (
    SocketAddr,
    JoinHandle<io::Result<()>>,
    Arc<Mutex<Vec<(String, String, String)>>>,
) {
    server_with_limit(result, 8, Duration::ZERO).await
}

async fn server_with_limit(
    result: Result<(), BackendError>,
    limit: usize,
    delay: Duration,
) -> (
    SocketAddr,
    JoinHandle<io::Result<()>>,
    Arc<Mutex<Vec<(String, String, String)>>>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let observed = Arc::new(Mutex::new(Vec::new()));
    let backend = StubBackend {
        result,
        observed: observed.clone(),
        delay,
    };
    let app = router_with_provider_limit(Arc::new(backend), limit);
    let task = tokio::spawn(async move { axum::serve(listener, app).await });
    (address, task, observed)
}

async fn send(address: SocketAddr, body: &str, headers: &[(&str, &str)]) -> String {
    let mut stream = TcpStream::connect(address).await.unwrap();
    let mut request = format!(
        "POST /v1/assist HTTP/1.1\r\nHost: {address}\r\nContent-Type: application/json\r\nConnection: close\r\n"
    );
    for (name, value) in headers {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    request.push_str(&format!("Content-Length: {}\r\n\r\n{body}", body.len()));
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    String::from_utf8(response).unwrap()
}

fn valid_body() -> String {
    serde_json::json!({
        "api_version":"v1",
        "capability":"study.assist",
        "resource":"sermon:123",
        "risk":"low",
        "classification":"internal",
        "prompt":"Explain this passage",
        "provider_preference":"local_only",
    })
    .to_string()
}

fn status(response: &str) -> u16 {
    response
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap()
}

#[tokio::test]
async fn actual_route_extracts_bearer_and_propagates_request_and_correlation_ids() {
    let (address, task, observed) = server(Ok(())).await;
    let response = send(
        address,
        &valid_body(),
        &[
            ("Authorization", "Bearer route-secret"),
            ("x-request-id", "request-route-17"),
            ("x-correlation-id", "correlation-route-29"),
        ],
    )
    .await;
    assert_eq!(status(&response), 200);
    assert!(response.contains("request-route-17"));
    assert!(response.contains("correlation-route-29"));
    assert!(response.contains("IROKA_MODEL_DRAFT"));
    assert_eq!(
        observed.lock().unwrap().as_slice(),
        &[(
            "route-secret".into(),
            "request-route-17".into(),
            "correlation-route-29".into()
        )]
    );
    task.abort();
}

#[tokio::test]
async fn actual_route_rejects_missing_or_malformed_bearer_and_missing_ids() {
    let (address, task, observed) = server(Ok(())).await;
    let body = valid_body();
    let missing_auth = send(
        address,
        &body,
        &[("x-request-id", "req"), ("x-correlation-id", "corr")],
    )
    .await;
    assert_eq!(status(&missing_auth), 401);
    let malformed_auth = send(
        address,
        &body,
        &[
            ("Authorization", "Basic abc"),
            ("x-request-id", "req"),
            ("x-correlation-id", "corr"),
        ],
    )
    .await;
    assert_eq!(status(&malformed_auth), 401);
    let missing_correlation = send(
        address,
        &body,
        &[("Authorization", "Bearer token"), ("x-request-id", "req")],
    )
    .await;
    assert_eq!(status(&missing_correlation), 400);
    assert!(observed.lock().unwrap().is_empty());
    task.abort();
}

#[tokio::test]
async fn actual_route_normalizes_json_extractor_rejections_to_the_error_contract() {
    let (address, task, observed) = server(Ok(())).await;
    let unknown_field = valid_body().replace(
        "\\"provider_preference\\":\\"local_only\\"",
        "\\"provider_preference\\":\\"local_only\\",\\"unexpected\\":true",
    );

    for (body, request_id) in [
        ("{", "req-invalid-json"),
        (unknown_field.as_str(), "req-unknown-field"),
    ] {
        let response = send(
            address,
            body,
            &[
                ("Authorization", "Bearer token"),
                ("x-request-id", request_id),
                ("x-correlation-id", "corr-invalid-json"),
            ],
        )
        .await;
        assert_eq!(status(&response), 400);
        assert!(response.contains("\\"INVALID_REQUEST\\""));
        assert!(response.contains("application/json"));
    }

    assert!(observed.lock().unwrap().is_empty());
    task.abort();
}

#[tokio::test]
async fn actual_route_accepts_case_insensitive_bearer_scheme() {
    let (address, task, observed) = server(Ok(())).await;
    let response = send(
        address,
        &valid_body(),
        &[
            ("Authorization", "bearer lowercase-token"),
            ("x-request-id", "request-lowercase-bearer"),
            ("x-correlation-id", "correlation-lowercase-bearer"),
        ],
    )
    .await;
    assert_eq!(status(&response), 200);
    assert_eq!(
        observed.lock().unwrap().as_slice(),
        &[(
            "lowercase-token".into(),
            "request-lowercase-bearer".into(),
            "correlation-lowercase-bearer".into()
        )]
    );
    task.abort();
}

#[tokio::test]
async fn actual_route_enforces_the_json_request_body_limit() {
    let (address, task, observed) = server(Ok(())).await;
    let body = format!(
        "{{\"api_version\":\"v1\",\"capability\":\"study.assist\",\"resource\":\"sermon:123\",\"risk\":\"low\",\"classification\":\"internal\",\"prompt\":\"{}\",\"provider_preference\":\"auto\",\"consent\":null}}",
        "x".repeat(41 * 1024)
    );
    let response = send(
        address,
        &body,
        &[
            ("Authorization", "Bearer token"),
            ("x-request-id", "req-large"),
            ("x-correlation-id", "corr-large"),
        ],
    )
    .await;
    assert_eq!(status(&response), 413);
    assert!(response.contains("\\"REQUEST_TOO_LARGE\\""));
    assert!(response.contains("application/json"));
    assert!(observed.lock().unwrap().is_empty());
    task.abort();
}

#[tokio::test]
async fn actual_route_maps_backend_errors_to_contract_http_statuses() {
    let cases = [
        (BackendError::InvalidRequest, 400),
        (BackendError::InvalidCredential, 401),
        (BackendError::GovernanceDenied, 403),
        (BackendError::ApprovalRequired, 403),
        (BackendError::ConsentRequired, 403),
        (BackendError::ClassificationPolicyDenied, 403),
        (BackendError::TooLarge, 413),
        (BackendError::RateLimited, 429),
        (BackendError::Unavailable, 503),
    ];
    for (error, expected) in cases {
        let (address, task, _) = server(Err(error)).await;
        let response = send(
            address,
            &valid_body(),
            &[
                ("Authorization", "Bearer route-secret"),
                ("x-request-id", "request-error"),
                ("x-correlation-id", "correlation-error"),
            ],
        )
        .await;
        assert_eq!(status(&response), expected, "wrong status for {error:?}");
        task.abort();
    }
}

#[tokio::test]
async fn health_route_is_reachable_without_assist_credentials() {
    let (address, task, _) = server(Ok(())).await;
    let mut stream = TcpStream::connect(address).await.unwrap();
    stream
        .write_all(
            format!("GET /v1/health HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    let response = String::from_utf8(response).unwrap();
    assert_eq!(status(&response), StatusCode::OK.as_u16());
    assert!(response.contains("\"status\":\"ok\""));
    task.abort();
}

#[tokio::test]
async fn actual_route_rejects_excess_provider_concurrency_without_blocking_the_runtime() {
    let (address, task, _) = server_with_limit(Ok(()), 1, Duration::from_millis(300)).await;
    let first_address = address;
    let first = tokio::spawn(async move {
        send(
            first_address,
            &valid_body(),
            &[
                ("Authorization", "Bearer first"),
                ("x-request-id", "req-first"),
                ("x-correlation-id", "corr-first"),
            ],
        )
        .await
    });
    tokio::time::sleep(Duration::from_millis(40)).await;
    let second = send(
        address,
        &valid_body(),
        &[
            ("Authorization", "Bearer second"),
            ("x-request-id", "req-second"),
            ("x-correlation-id", "corr-second"),
        ],
    )
    .await;
    assert_eq!(status(&second), 429);
    assert_eq!(status(&first.await.unwrap()), 200);
    task.abort();
}
