use axum::{
    extract::{Path, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sqlx::{MySqlPool, Row};
use std::{collections::BTreeSet, env, str};
use uuid::Uuid;

const AGENT_ID: &str = "iroka.agent.arna-ai";
const ASSERTION_ISSUER: &str = "arna";
const ASSERTION_AUDIENCE: &str = "iroka-agent-registry";
const ASSERTION_SUBJECT: &str = "arna.agent.gateway";
const MAX_ASSERTION_SECONDS: i64 = 60;

#[derive(Clone)]
struct RegistryState {
    db: MySqlPool,
}

#[derive(Debug)]
struct RegistryError(StatusCode, &'static str);

impl IntoResponse for RegistryError {
    fn into_response(self) -> Response {
        (self.0, Json(serde_json::json!({"error": self.1}))).into_response()
    }
}

type RegistryResult<T> = Result<T, RegistryError>;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RegistryClaims {
    iss: String,
    aud: String,
    sub: String,
    jti: String,
    iat: i64,
    exp: i64,
}

#[derive(Deserialize)]
struct JwtHeader {
    alg: String,
    typ: Option<String>,
    kid: Option<String>,
}

#[derive(Deserialize)]
struct RegisterAgentInput {
    agent_id: String,
    display_name: String,
    description: String,
}

#[derive(Deserialize)]
struct UpdateAgentInput {
    display_name: Option<String>,
    description: Option<String>,
    policy_version: Option<u64>,
}

#[derive(Deserialize)]
struct ApprovalInput {
    approval_reference: String,
}

#[derive(Deserialize)]
struct RotateKeyInput {
    kid: String,
}

pub fn router(db: MySqlPool) -> Router {
    Router::new()
        .route(
            "/internal/v1/agent-registry/agents",
            get(list_agents).post(register_agent),
        )
        .route(
            "/internal/v1/agent-registry/agents/:agent_id",
            get(get_agent).patch(update_agent),
        )
        .route(
            "/internal/v1/agent-registry/agents/:agent_id/register",
            post(register_lifecycle),
        )
        .route(
            "/internal/v1/agent-registry/agents/:agent_id/request-approval",
            post(request_approval),
        )
        .route(
            "/internal/v1/agent-registry/agents/:agent_id/activate",
            post(activate_agent),
        )
        .route(
            "/internal/v1/agent-registry/agents/:agent_id/suspend",
            post(suspend_agent),
        )
        .route(
            "/internal/v1/agent-registry/agents/:agent_id/revoke",
            post(revoke_agent),
        )
        .route(
            "/internal/v1/agent-registry/agents/:agent_id/retire",
            post(retire_agent),
        )
        .route(
            "/internal/v1/agent-registry/agents/:agent_id/keys",
            get(list_keys),
        )
        .route(
            "/internal/v1/agent-registry/agents/:agent_id/keys/rotate",
            post(rotate_key),
        )
        .route(
            "/internal/v1/agent-registry/agents/:agent_id/audit",
            get(list_audit),
        )
        .route(
            "/internal/v1/agent-registry/agents/:agent_id/delegations/:delegation_id/sync",
            post(sync_delegation),
        )
        .route(
            "/internal/v1/agent-registry/agents/:agent_id/delegations/:delegation_id/token",
            post(issue_access_token),
        )
        .with_state(RegistryState { db })
}

fn decode_hex_32(value: &str) -> Option<[u8; 32]> {
    if value.len() != 64 {
        return None;
    }
    let mut bytes = [0_u8; 32];
    for (index, pair) in value.as_bytes().chunks(2).enumerate() {
        let text = str::from_utf8(pair).ok()?;
        bytes[index] = u8::from_str_radix(text, 16).ok()?;
    }
    Some(bytes)
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

fn verify_assertion(
    token: &str,
    public_key: &[u8; 32],
    now: i64,
) -> Result<RegistryClaims, StatusCode> {
    let mut parts = token.split('.');
    let encoded_header = parts.next().ok_or(StatusCode::UNAUTHORIZED)?;
    let encoded_claims = parts.next().ok_or(StatusCode::UNAUTHORIZED)?;
    let encoded_signature = parts.next().ok_or(StatusCode::UNAUTHORIZED)?;
    if parts.next().is_some() {
        return Err(StatusCode::UNAUTHORIZED);
    }

    let header_bytes = URL_SAFE_NO_PAD
        .decode(encoded_header)
        .map_err(|_| StatusCode::UNAUTHORIZED)?;
    let header: JwtHeader =
        serde_json::from_slice(&header_bytes).map_err(|_| StatusCode::UNAUTHORIZED)?;
    if header.alg != "EdDSA" || header.typ.as_deref().is_some_and(|typ| typ != "JWT") {
        return Err(StatusCode::UNAUTHORIZED);
    }

    let claims_bytes = URL_SAFE_NO_PAD
        .decode(encoded_claims)
        .map_err(|_| StatusCode::UNAUTHORIZED)?;
    let claims: RegistryClaims =
        serde_json::from_slice(&claims_bytes).map_err(|_| StatusCode::UNAUTHORIZED)?;
    if claims.iss != ASSERTION_ISSUER
        || claims.aud != ASSERTION_AUDIENCE
        || claims.sub != ASSERTION_SUBJECT
        || claims.jti.is_empty()
        || claims.jti.len() > 128
        || claims.iat > now + 5
        || claims.iat < now - MAX_ASSERTION_SECONDS
        || claims.exp <= now
        || claims.exp <= claims.iat
        || claims.exp - claims.iat > MAX_ASSERTION_SECONDS
    {
        return Err(StatusCode::UNAUTHORIZED);
    }

    let signature_bytes = URL_SAFE_NO_PAD
        .decode(encoded_signature)
        .map_err(|_| StatusCode::UNAUTHORIZED)?;
    let signature =
        Signature::from_slice(&signature_bytes).map_err(|_| StatusCode::UNAUTHORIZED)?;
    let key = VerifyingKey::from_bytes(public_key).map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let signing_input = format!("{encoded_header}.{encoded_claims}");
    key.verify(signing_input.as_bytes(), &signature)
        .map_err(|_| StatusCode::UNAUTHORIZED)?;
    Ok(claims)
}

async fn authorize(headers: &HeaderMap, db: &MySqlPool) -> RegistryResult<RegistryClaims> {
    let public_key = env::var("ARNA_AGENT_REGISTRY_CLIENT_PUBLIC_KEY").map_err(|_| {
        RegistryError(
            StatusCode::SERVICE_UNAVAILABLE,
            "registry_client_key_not_configured",
        )
    })?;
    let public_key = decode_hex_32(&public_key).ok_or(RegistryError(
        StatusCode::SERVICE_UNAVAILABLE,
        "registry_client_key_invalid",
    ))?;
    let authorization = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .ok_or(RegistryError(
            StatusCode::UNAUTHORIZED,
            "registry_assertion_required",
        ))?;
    let claims = verify_assertion(authorization, &public_key, Utc::now().timestamp())
        .map_err(|status| RegistryError(status, "registry_assertion_invalid"))?;

    let expires_at = DateTime::<Utc>::from_timestamp(claims.exp, 0)
        .ok_or(RegistryError(
            StatusCode::UNAUTHORIZED,
            "registry_assertion_invalid",
        ))?
        .naive_utc();
    let result =
        sqlx::query("INSERT INTO agent_registry_client_assertions (jti, expires_at) VALUES (?, ?)")
            .bind(&claims.jti)
            .bind(expires_at)
            .execute(db)
            .await;
    match result {
        Ok(_) => Ok(claims),
        Err(error)
            if error
                .as_database_error()
                .is_some_and(|db_error| db_error.code().as_deref() == Some("1062")) =>
        {
            Err(RegistryError(
                StatusCode::CONFLICT,
                "registry_assertion_replayed",
            ))
        }
        Err(_) => Err(RegistryError(
            StatusCode::SERVICE_UNAVAILABLE,
            "registry_store_unavailable",
        )),
    }
}

fn valid_agent_input(input: &RegisterAgentInput) -> bool {
    input.agent_id == AGENT_ID
        && !input.display_name.trim().is_empty()
        && input.display_name.chars().count() <= 120
        && input.description.chars().count() <= 512
}

fn can_transition(from: &str, to: &str) -> bool {
    matches!(
        (from, to),
        ("DRAFT", "REGISTERED")
            | ("REGISTERED", "PENDING_APPROVAL")
            | ("PENDING_APPROVAL", "ACTIVE")
            | ("ACTIVE", "SUSPENDED")
            | ("DRAFT", "REVOKED")
            | ("REGISTERED", "REVOKED")
            | ("PENDING_APPROVAL", "REVOKED")
            | ("ACTIVE", "REVOKED")
            | ("SUSPENDED", "REVOKED")
            | ("REVOKED", "RETIRED")
            | ("SUSPENDED", "RETIRED")
    )
}

async fn append_event(
    tx: &mut sqlx::Transaction<'_, sqlx::MySql>,
    agent_id: &str,
    actor: &str,
    action: &str,
    details: serde_json::Value,
) -> Result<(), sqlx::Error> {
    let payload = serde_json::json!({
        "agent_id": agent_id,
        "actor": actor,
        "action": action,
        "details": details
    });
    let payload_json = serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_owned());
    sqlx::query(
        "INSERT INTO agent_registry_audit_events (id, agent_id, actor_subject, action, details_json) VALUES (?,?,?,?,?)",
    )
    .bind(Uuid::new_v4())
    .bind(agent_id)
    .bind(actor)
    .bind(action)
    .bind(&payload_json)
    .execute(&mut **tx)
    .await?;
    sqlx::query(
        "INSERT INTO agent_registry_outbox (id, aggregate_id, event_type, payload_json) VALUES (?,?,?,?)",
    )
    .bind(Uuid::new_v4())
    .bind(agent_id)
    .bind(format!("agent.registry.{action}"))
    .bind(payload_json)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

async fn list_agents(
    State(state): State<RegistryState>,
    headers: HeaderMap,
) -> RegistryResult<Json<serde_json::Value>> {
    authorize(&headers, &state.db).await?;
    let rows = sqlx::query(
        "SELECT agent_id, display_name, description, CAST(status AS CHAR) AS status, policy_version, provider_execution_enabled, created_at, updated_at FROM agent_registry_agents ORDER BY created_at",
    )
    .fetch_all(&state.db)
    .await
    .map_err(|_| RegistryError(StatusCode::SERVICE_UNAVAILABLE, "registry_store_unavailable"))?;
    let agents: Vec<serde_json::Value> = rows
        .into_iter()
        .map(|row| {
            serde_json::json!({
                "agent_id": row.get::<String, _>("agent_id"),
                "display_name": row.get::<String, _>("display_name"),
                "description": row.get::<String, _>("description"),
                "status": row.get::<String, _>("status"),
                "policy_version": row.get::<u64, _>("policy_version"),
                "provider_execution_enabled": row.get::<bool, _>("provider_execution_enabled"),
                "created_at": row.get::<DateTime<Utc>, _>("created_at"),
                "updated_at": row.get::<DateTime<Utc>, _>("updated_at")
            })
        })
        .collect();
    Ok(Json(serde_json::json!({"items": agents})))
}

async fn register_agent(
    State(state): State<RegistryState>,
    headers: HeaderMap,
    Json(input): Json<RegisterAgentInput>,
) -> RegistryResult<(StatusCode, Json<serde_json::Value>)> {
    let actor = authorize(&headers, &state.db).await?;
    if !valid_agent_input(&input) {
        return Err(RegistryError(
            StatusCode::UNPROCESSABLE_ENTITY,
            "agent_identity_invalid",
        ));
    }
    let existing = sqlx::query(
        "SELECT agent_id, display_name, description, CAST(status AS CHAR) AS status FROM agent_registry_agents WHERE agent_id=?",
    )
    .bind(AGENT_ID)
    .fetch_optional(&state.db)
    .await
    .map_err(|_| RegistryError(StatusCode::SERVICE_UNAVAILABLE, "registry_store_unavailable"))?;
    if let Some(row) = existing {
        let name: String = row.get("display_name");
        let description: String = row.get("description");
        if name != input.display_name.trim() || description != input.description.trim() {
            return Err(RegistryError(
                StatusCode::CONFLICT,
                "agent_identity_already_registered",
            ));
        }
        return Ok((
            StatusCode::OK,
            Json(serde_json::json!({
                "agent_id": AGENT_ID,
                "status": row.get::<String, _>("status"),
                "created": false
            })),
        ));
    }

    let mut tx = state.db.begin().await.map_err(|_| {
        RegistryError(
            StatusCode::SERVICE_UNAVAILABLE,
            "registry_store_unavailable",
        )
    })?;
    sqlx::query(
        "INSERT INTO agent_registry_agents (agent_id, display_name, description, status, policy_version, provider_execution_enabled) VALUES (?,?,?,'DRAFT',1,FALSE)",
    )
    .bind(AGENT_ID)
    .bind(input.display_name.trim())
    .bind(input.description.trim())
    .execute(&mut *tx)
    .await
    .map_err(|_| RegistryError(StatusCode::CONFLICT, "agent_identity_already_registered"))?;
    append_event(
        &mut tx,
        AGENT_ID,
        &actor.sub,
        "registered_draft",
        serde_json::json!({
            "permissions": [],
            "provider_execution_enabled": false
        }),
    )
    .await
    .map_err(|_| {
        RegistryError(
            StatusCode::SERVICE_UNAVAILABLE,
            "registry_audit_unavailable",
        )
    })?;
    tx.commit().await.map_err(|_| {
        RegistryError(
            StatusCode::SERVICE_UNAVAILABLE,
            "registry_store_unavailable",
        )
    })?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({
            "agent_id": AGENT_ID,
            "status": "DRAFT",
            "permissions": [],
            "provider_execution_enabled": false,
            "created": true
        })),
    ))
}

async fn get_agent(
    State(state): State<RegistryState>,
    headers: HeaderMap,
    Path(agent_id): Path<String>,
) -> RegistryResult<Json<serde_json::Value>> {
    authorize(&headers, &state.db).await?;
    if agent_id != AGENT_ID {
        return Err(RegistryError(StatusCode::NOT_FOUND, "agent_not_found"));
    }
    let row = sqlx::query(
        "SELECT agent_id, display_name, description, CAST(status AS CHAR) AS status, policy_version, provider_execution_enabled, approval_reference, created_at, updated_at, revoked_at, retired_at FROM agent_registry_agents WHERE agent_id=?",
    )
    .bind(&agent_id)
    .fetch_optional(&state.db)
    .await
    .map_err(|_| RegistryError(StatusCode::SERVICE_UNAVAILABLE, "registry_store_unavailable"))?
    .ok_or(RegistryError(StatusCode::NOT_FOUND, "agent_not_found"))?;
    Ok(Json(serde_json::json!({
        "agent_id": row.get::<String, _>("agent_id"),
        "display_name": row.get::<String, _>("display_name"),
        "description": row.get::<String, _>("description"),
        "status": row.get::<String, _>("status"),
        "policy_version": row.get::<u64, _>("policy_version"),
        "provider_execution_enabled": row.get::<bool, _>("provider_execution_enabled"),
        "approval_reference": row.get::<Option<String>, _>("approval_reference"),
        "created_at": row.get::<DateTime<Utc>, _>("created_at"),
        "updated_at": row.get::<DateTime<Utc>, _>("updated_at"),
        "revoked_at": row.get::<Option<DateTime<Utc>>, _>("revoked_at"),
        "retired_at": row.get::<Option<DateTime<Utc>>, _>("retired_at")
    })))
}

async fn update_agent(
    State(state): State<RegistryState>,
    headers: HeaderMap,
    Path(agent_id): Path<String>,
    Json(input): Json<UpdateAgentInput>,
) -> RegistryResult<Json<serde_json::Value>> {
    let actor = authorize(&headers, &state.db).await?;
    if agent_id != AGENT_ID
        || (input.display_name.is_none()
            && input.description.is_none()
            && input.policy_version.is_none())
        || input
            .display_name
            .as_ref()
            .is_some_and(|value| value.trim().is_empty() || value.chars().count() > 120)
        || input
            .description
            .as_ref()
            .is_some_and(|value| value.chars().count() > 512)
        || input.policy_version == Some(0)
    {
        return Err(RegistryError(
            StatusCode::UNPROCESSABLE_ENTITY,
            "agent_metadata_invalid",
        ));
    }
    let mut tx = state.db.begin().await.map_err(|_| {
        RegistryError(
            StatusCode::SERVICE_UNAVAILABLE,
            "registry_store_unavailable",
        )
    })?;
    let status: String =
        sqlx::query_scalar("SELECT CAST(status AS CHAR) AS status FROM agent_registry_agents WHERE agent_id=? FOR UPDATE")
            .bind(&agent_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|_| {
                RegistryError(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "registry_store_unavailable",
                )
            })?
            .ok_or(RegistryError(StatusCode::NOT_FOUND, "agent_not_found"))?;
    if !matches!(status.as_str(), "DRAFT" | "REGISTERED") {
        return Err(RegistryError(StatusCode::CONFLICT, "agent_metadata_locked"));
    }
    sqlx::query(
        "UPDATE agent_registry_agents SET display_name=COALESCE(?,display_name), description=COALESCE(?,description), policy_version=COALESCE(?,policy_version), updated_at=UTC_TIMESTAMP(6) WHERE agent_id=?",
    )
    .bind(input.display_name.as_ref().map(|value| value.trim()))
    .bind(input.description.as_ref().map(|value| value.trim()))
    .bind(input.policy_version)
    .bind(&agent_id)
    .execute(&mut *tx)
    .await
    .map_err(|_| RegistryError(StatusCode::SERVICE_UNAVAILABLE, "registry_store_unavailable"))?;
    append_event(
        &mut tx,
        &agent_id,
        &actor.sub,
        "metadata_updated",
        serde_json::json!({
            "display_name_changed": input.display_name.is_some(),
            "description_changed": input.description.is_some(),
            "policy_version": input.policy_version
        }),
    )
    .await
    .map_err(|_| {
        RegistryError(
            StatusCode::SERVICE_UNAVAILABLE,
            "registry_audit_unavailable",
        )
    })?;
    tx.commit().await.map_err(|_| {
        RegistryError(
            StatusCode::SERVICE_UNAVAILABLE,
            "registry_store_unavailable",
        )
    })?;
    Ok(Json(
        serde_json::json!({"agent_id": agent_id, "updated": true}),
    ))
}

async fn transition(
    db: &MySqlPool,
    agent_id: &str,
    actor: &str,
    target: &str,
    approval_reference: Option<&str>,
) -> RegistryResult<Json<serde_json::Value>> {
    if agent_id != AGENT_ID {
        return Err(RegistryError(StatusCode::NOT_FOUND, "agent_not_found"));
    }
    let mut tx = db.begin().await.map_err(|_| {
        RegistryError(
            StatusCode::SERVICE_UNAVAILABLE,
            "registry_store_unavailable",
        )
    })?;
    let current: String =
        sqlx::query_scalar("SELECT status FROM agent_registry_agents WHERE agent_id=? FOR UPDATE")
            .bind(agent_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|_| {
                RegistryError(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "registry_store_unavailable",
                )
            })?
            .ok_or(RegistryError(StatusCode::NOT_FOUND, "agent_not_found"))?;
    if !can_transition(&current, target) {
        return Err(RegistryError(
            StatusCode::CONFLICT,
            "agent_lifecycle_transition_invalid",
        ));
    }
    let missing_approval = approval_reference.map(str::is_empty).unwrap_or(true);
    if target == "ACTIVE" && missing_approval {
        return Err(RegistryError(
            StatusCode::UNPROCESSABLE_ENTITY,
            "approval_reference_required",
        ));
    }
    sqlx::query(
        "UPDATE agent_registry_agents SET status=?, approval_reference=COALESCE(?,approval_reference), revoked_at=IF(?='REVOKED',UTC_TIMESTAMP(6),revoked_at), retired_at=IF(?='RETIRED',UTC_TIMESTAMP(6),retired_at), updated_at=UTC_TIMESTAMP(6) WHERE agent_id=?",
    )
    .bind(target)
    .bind(approval_reference)
    .bind(target)
    .bind(target)
    .bind(agent_id)
    .execute(&mut *tx)
    .await
    .map_err(|_| RegistryError(StatusCode::SERVICE_UNAVAILABLE, "registry_store_unavailable"))?;
    append_event(
        &mut tx,
        agent_id,
        actor,
        "lifecycle_changed",
        serde_json::json!({
            "from": current,
            "to": target,
            "approval_reference": approval_reference
        }),
    )
    .await
    .map_err(|_| {
        RegistryError(
            StatusCode::SERVICE_UNAVAILABLE,
            "registry_audit_unavailable",
        )
    })?;
    tx.commit().await.map_err(|_| {
        RegistryError(
            StatusCode::SERVICE_UNAVAILABLE,
            "registry_store_unavailable",
        )
    })?;
    Ok(Json(
        serde_json::json!({"agent_id": agent_id, "status": target}),
    ))
}

async fn register_lifecycle(
    State(state): State<RegistryState>,
    headers: HeaderMap,
    Path(agent_id): Path<String>,
) -> RegistryResult<Json<serde_json::Value>> {
    let actor = authorize(&headers, &state.db).await?;
    transition(&state.db, &agent_id, &actor.sub, "REGISTERED", None).await
}

async fn request_approval(
    State(state): State<RegistryState>,
    headers: HeaderMap,
    Path(agent_id): Path<String>,
) -> RegistryResult<Json<serde_json::Value>> {
    let actor = authorize(&headers, &state.db).await?;
    transition(&state.db, &agent_id, &actor.sub, "PENDING_APPROVAL", None).await
}

async fn activate_agent(
    State(state): State<RegistryState>,
    headers: HeaderMap,
    Path(agent_id): Path<String>,
    Json(input): Json<ApprovalInput>,
) -> RegistryResult<Json<serde_json::Value>> {
    let actor = authorize(&headers, &state.db).await?;
    let reference = input.approval_reference.trim();
    if reference.is_empty() || reference.len() > 128 {
        return Err(RegistryError(
            StatusCode::UNPROCESSABLE_ENTITY,
            "approval_reference_invalid",
        ));
    }
    transition(&state.db, &agent_id, &actor.sub, "ACTIVE", Some(reference)).await
}

async fn suspend_agent(
    State(state): State<RegistryState>,
    headers: HeaderMap,
    Path(agent_id): Path<String>,
) -> RegistryResult<Json<serde_json::Value>> {
    let actor = authorize(&headers, &state.db).await?;
    transition(&state.db, &agent_id, &actor.sub, "SUSPENDED", None).await
}

async fn revoke_agent(
    State(state): State<RegistryState>,
    headers: HeaderMap,
    Path(agent_id): Path<String>,
) -> RegistryResult<Json<serde_json::Value>> {
    let actor = authorize(&headers, &state.db).await?;
    transition(&state.db, &agent_id, &actor.sub, "REVOKED", None).await
}

async fn retire_agent(
    State(state): State<RegistryState>,
    headers: HeaderMap,
    Path(agent_id): Path<String>,
) -> RegistryResult<Json<serde_json::Value>> {
    let actor = authorize(&headers, &state.db).await?;
    transition(&state.db, &agent_id, &actor.sub, "RETIRED", None).await
}

async fn list_keys(
    State(state): State<RegistryState>,
    headers: HeaderMap,
    Path(agent_id): Path<String>,
) -> RegistryResult<Json<serde_json::Value>> {
    authorize(&headers, &state.db).await?;
    if agent_id != AGENT_ID {
        return Err(RegistryError(StatusCode::NOT_FOUND, "agent_not_found"));
    }
    let rows = sqlx::query(
        "SELECT kid, HEX(public_key) AS public_key_hex, CAST(key_state AS CHAR) AS key_state, created_at, retire_after, revoked_at FROM agent_registry_keys WHERE agent_id=? ORDER BY created_at DESC",
    )
    .bind(&agent_id)
    .fetch_all(&state.db)
    .await
    .map_err(|_| RegistryError(StatusCode::SERVICE_UNAVAILABLE, "registry_store_unavailable"))?;
    let keys: Vec<serde_json::Value> = rows
        .into_iter()
        .map(|row| {
            serde_json::json!({
                "kid": row.get::<String, _>("kid"),
                "public_key": row.get::<String, _>("public_key_hex").to_lowercase(),
                "state": row.get::<String, _>("key_state"),
                "created_at": row.get::<DateTime<Utc>, _>("created_at"),
                "retire_after": row.get::<Option<DateTime<Utc>>, _>("retire_after"),
                "revoked_at": row.get::<Option<DateTime<Utc>>, _>("revoked_at")
            })
        })
        .collect();
    Ok(Json(serde_json::json!({"items": keys})))
}

async fn rotate_key(
    State(state): State<RegistryState>,
    headers: HeaderMap,
    Path(agent_id): Path<String>,
    Json(input): Json<RotateKeyInput>,
) -> RegistryResult<Json<serde_json::Value>> {
    let actor = authorize(&headers, &state.db).await?;
    if agent_id != AGENT_ID || input.kid.is_empty() || input.kid.len() > 128 {
        return Err(RegistryError(
            StatusCode::UNPROCESSABLE_ENTITY,
            "key_rotation_input_invalid",
        ));
    }
    let configured_kid = env::var("IROKA_AGENT_SIGNING_KID_NEXT").map_err(|_| {
        RegistryError(
            StatusCode::SERVICE_UNAVAILABLE,
            "next_signing_key_not_configured",
        )
    })?;
    let private_hex = env::var("IROKA_AGENT_SIGNING_PRIVATE_KEY_NEXT").map_err(|_| {
        RegistryError(
            StatusCode::SERVICE_UNAVAILABLE,
            "next_signing_key_not_configured",
        )
    })?;
    if configured_kid != input.kid {
        return Err(RegistryError(
            StatusCode::CONFLICT,
            "key_id_does_not_match_staged_key",
        ));
    }
    let private_bytes = decode_hex_32(&private_hex).ok_or(RegistryError(
        StatusCode::SERVICE_UNAVAILABLE,
        "staged_signing_key_invalid",
    ))?;
    let signing_key = SigningKey::from_bytes(&private_bytes);
    let public_key = signing_key.verifying_key().to_bytes();
    let mut tx = state.db.begin().await.map_err(|_| {
        RegistryError(
            StatusCode::SERVICE_UNAVAILABLE,
            "registry_store_unavailable",
        )
    })?;
    let status: String =
        sqlx::query_scalar("SELECT status FROM agent_registry_agents WHERE agent_id=? FOR UPDATE")
            .bind(&agent_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|_| {
                RegistryError(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "registry_store_unavailable",
                )
            })?
            .ok_or(RegistryError(StatusCode::NOT_FOUND, "agent_not_found"))?;
    if matches!(status.as_str(), "REVOKED" | "RETIRED") {
        return Err(RegistryError(
            StatusCode::CONFLICT,
            "agent_key_rotation_not_allowed",
        ));
    }
    sqlx::query(
        "UPDATE agent_registry_keys SET key_state='RETIRING', retire_after=DATE_ADD(UTC_TIMESTAMP(6), INTERVAL 24 HOUR) WHERE agent_id=? AND key_state='ACTIVE'",
    )
    .bind(&agent_id)
    .execute(&mut *tx)
    .await
    .map_err(|_| RegistryError(StatusCode::SERVICE_UNAVAILABLE, "registry_store_unavailable"))?;
    sqlx::query(
        "INSERT INTO agent_registry_keys (kid, agent_id, public_key, key_state) VALUES (?,?,?,'ACTIVE')",
    )
    .bind(&input.kid)
    .bind(&agent_id)
    .bind(public_key.to_vec())
    .execute(&mut *tx)
    .await
    .map_err(|_| RegistryError(StatusCode::CONFLICT, "key_id_already_exists"))?;
    append_event(
        &mut tx,
        &agent_id,
        &actor.sub,
        "signing_key_rotated",
        serde_json::json!({
            "kid": input.kid,
            "previous_key_overlap_seconds": 86400
        }),
    )
    .await
    .map_err(|_| {
        RegistryError(
            StatusCode::SERVICE_UNAVAILABLE,
            "registry_audit_unavailable",
        )
    })?;
    tx.commit().await.map_err(|_| {
        RegistryError(
            StatusCode::SERVICE_UNAVAILABLE,
            "registry_store_unavailable",
        )
    })?;
    Ok(Json(serde_json::json!({
        "agent_id": agent_id,
        "kid": input.kid,
        "state": "ACTIVE",
        "public_key": encode_hex(&public_key),
        "private_key_returned": false,
        "note": "Promote the staged private key into the protected runtime secret before enabling token issuance."
    })))
}

async fn list_audit(
    State(state): State<RegistryState>,
    headers: HeaderMap,
    Path(agent_id): Path<String>,
) -> RegistryResult<Json<serde_json::Value>> {
    authorize(&headers, &state.db).await?;
    if agent_id != AGENT_ID {
        return Err(RegistryError(StatusCode::NOT_FOUND, "agent_not_found"));
    }
    let rows = sqlx::query(
        "SELECT id, actor_subject, action, CAST(details_json AS CHAR) AS details_json, created_at FROM agent_registry_audit_events WHERE agent_id=? ORDER BY created_at DESC LIMIT 200",
    )
    .bind(&agent_id)
    .fetch_all(&state.db)
    .await
    .map_err(|_| RegistryError(StatusCode::SERVICE_UNAVAILABLE, "registry_store_unavailable"))?;
    let events: Vec<serde_json::Value> = rows.into_iter().map(|row| {
        let details = row.get::<String, _>("details_json");
        serde_json::json!({
            "id": row.get::<Uuid, _>("id"),
            "actor": row.get::<String, _>("actor_subject"),
            "action": row.get::<String, _>("action"),
            "details": serde_json::from_str::<serde_json::Value>(&details).unwrap_or(serde_json::Value::Null),
            "created_at": row.get::<DateTime<Utc>, _>("created_at")
        })
    }).collect();
    Ok(Json(serde_json::json!({"items": events})))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DelegationGrantClaims {
    iss: String,
    aud: String,
    sub: String,
    jti: String,
    iat: i64,
    nbf: i64,
    exp: i64,
    agent_id: String,
    delegation_id: String,
    delegation_version: u64,
    tenant_id: String,
    enterprise_id: String,
    mode: String,
    actor_id: Option<String>,
    service_owner_id: Option<String>,
    status: String,
    scopes: Vec<String>,
    scope_set_version: u64,
    policy_version: u64,
    purpose: String,
    approval_reference: Option<String>,
    approved_by: Option<String>,
    valid_from: i64,
    valid_until: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AgentAccessClaims {
    iss: String,
    sub: String,
    aud: String,
    agent_id: String,
    tenant_id: String,
    enterprise_id: String,
    delegation_id: String,
    delegation_version: u64,
    scope_version: u64,
    policy_version: u64,
    scopes: Vec<String>,
    mode: String,
    actor_id: Option<String>,
    service_owner_id: Option<String>,
    jti: String,
    iat: i64,
    nbf: i64,
    exp: i64,
}

#[derive(Deserialize)]
struct DelegationSyncInput {
    delegation_grant: String,
}

#[derive(Deserialize)]
struct IssueAccessTokenInput {
    delegation_grant: String,
    requested_scopes: Vec<String>,
}

const DELEGATION_ISSUER: &str = "arna";
const DELEGATION_AUDIENCE: &str = "iroka-agent-registry";
const DELEGATION_SUBJECT: &str = "arna.ai.delegation";
const ACCESS_TOKEN_ISSUER: &str = "https://iroka.maalearna.com.et";
const ACCESS_TOKEN_AUDIENCE: &str = "arna-enterprise-api";
const ACCESS_TOKEN_SUBJECT: &str = "iroka.agent.arna-ai";
const MAX_DELEGATION_ASSERTION_SECONDS: i64 = 60;
const MAX_ACCESS_TOKEN_SECONDS: i64 = 300;

fn valid_scope_list(scopes: &[String]) -> bool {
    if scopes.is_empty() || scopes.len() > 64 {
        return false;
    }
    let mut unique = BTreeSet::new();
    scopes.iter().all(|scope| {
        !scope.is_empty()
            && scope.len() <= 128
            && scope != "*"
            && !scope.contains('*')
            && scope.bytes().all(|byte| {
                byte.is_ascii_lowercase()
                    || byte.is_ascii_digit()
                    || matches!(byte, b'.' | b':' | b'_' | b'-')
            })
            && unique.insert(scope)
    })
}

fn verify_delegation_grant(
    token: &str,
    public_key: &[u8; 32],
    expected_kid: &str,
    now: i64,
) -> Result<DelegationGrantClaims, StatusCode> {
    let mut parts = token.split('.');
    let encoded_header = parts.next().ok_or(StatusCode::UNAUTHORIZED)?;
    let encoded_claims = parts.next().ok_or(StatusCode::UNAUTHORIZED)?;
    let encoded_signature = parts.next().ok_or(StatusCode::UNAUTHORIZED)?;
    if parts.next().is_some() {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let header_bytes = URL_SAFE_NO_PAD
        .decode(encoded_header)
        .map_err(|_| StatusCode::UNAUTHORIZED)?;
    let header: JwtHeader =
        serde_json::from_slice(&header_bytes).map_err(|_| StatusCode::UNAUTHORIZED)?;
    if header.alg != "EdDSA"
        || header.typ.as_deref() != Some("JWT")
        || header.kid.as_deref() != Some(expected_kid)
    {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let claims_bytes = URL_SAFE_NO_PAD
        .decode(encoded_claims)
        .map_err(|_| StatusCode::UNAUTHORIZED)?;
    let claims: DelegationGrantClaims =
        serde_json::from_slice(&claims_bytes).map_err(|_| StatusCode::UNAUTHORIZED)?;
    if claims.iss != DELEGATION_ISSUER
        || claims.aud != DELEGATION_AUDIENCE
        || claims.sub != DELEGATION_SUBJECT
        || claims.agent_id != AGENT_ID
        || claims.jti.is_empty()
        || claims.jti.len() > 128
        || claims.iat > now + 5
        || claims.iat < now - MAX_DELEGATION_ASSERTION_SECONDS
        || claims.nbf > now + 5
        || claims.exp <= now
        || claims.exp <= claims.iat
        || claims.exp - claims.iat > MAX_DELEGATION_ASSERTION_SECONDS
        || claims.delegation_id.is_empty()
        || claims.delegation_id.len() > 128
        || claims.tenant_id.is_empty()
        || claims.tenant_id.len() > 128
        || claims.enterprise_id.is_empty()
        || claims.enterprise_id.len() > 128
        || claims.delegation_version == 0
        || claims.scope_set_version == 0
        || claims.policy_version == 0
        || !matches!(claims.mode.as_str(), "USER_DELEGATED" | "AGENT_SERVICE")
        || !matches!(
            claims.status.as_str(),
            "PENDING_APPROVAL" | "ACTIVE" | "SUSPENDED" | "REVOKED" | "EXPIRED"
        )
        || claims.valid_from > now + 5
        || (claims.valid_until <= now && claims.status != "EXPIRED")
        || claims.valid_until <= claims.valid_from
        || claims.purpose.trim().is_empty()
        || claims.purpose.len() > 256
        || (claims.mode == "USER_DELEGATED"
            && claims
                .actor_id
                .as_ref()
                .map(|value| value.trim().is_empty())
                .unwrap_or(true))
        || (claims.mode == "AGENT_SERVICE" && claims.actor_id.is_some())
        || (claims.mode == "USER_DELEGATED" && claims.service_owner_id.is_some())
        || (claims.mode == "AGENT_SERVICE"
            && claims
                .service_owner_id
                .as_ref()
                .map(|value| value.trim().is_empty())
                .unwrap_or(true))
        || (claims.status == "ACTIVE"
            && (claims
                .approval_reference
                .as_ref()
                .map(|v| v.trim().is_empty())
                .unwrap_or(true)
                || claims
                    .approved_by
                    .as_ref()
                    .map(|v| v.trim().is_empty())
                    .unwrap_or(true)
                || !valid_scope_list(&claims.scopes)))
    {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let signature_bytes = URL_SAFE_NO_PAD
        .decode(encoded_signature)
        .map_err(|_| StatusCode::UNAUTHORIZED)?;
    let signature =
        Signature::from_slice(&signature_bytes).map_err(|_| StatusCode::UNAUTHORIZED)?;
    let key = VerifyingKey::from_bytes(public_key).map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let signing_input = format!("{encoded_header}.{encoded_claims}");
    key.verify(signing_input.as_bytes(), &signature)
        .map_err(|_| StatusCode::UNAUTHORIZED)?;
    Ok(claims)
}

fn sign_access_token(
    claims: &AgentAccessClaims,
    kid: &str,
    signing_key: &SigningKey,
) -> Result<String, RegistryError> {
    let header = serde_json::json!({"alg":"EdDSA","typ":"JWT","kid":kid});
    let encoded_header =
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).map_err(|_| {
            RegistryError(StatusCode::INTERNAL_SERVER_ERROR, "token_encoding_failed")
        })?);
    let encoded_claims =
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).map_err(|_| {
            RegistryError(StatusCode::INTERNAL_SERVER_ERROR, "token_encoding_failed")
        })?);
    let signing_input = format!("{encoded_header}.{encoded_claims}");
    let signature = signing_key.sign(signing_input.as_bytes());
    Ok(format!(
        "{signing_input}.{}",
        URL_SAFE_NO_PAD.encode(signature.to_bytes())
    ))
}

fn scopes_are_subset(requested: &[String], granted: &[String]) -> bool {
    valid_scope_list(requested)
        && valid_scope_list(granted)
        && requested
            .iter()
            .all(|scope| granted.iter().any(|grant| grant == scope))
}

fn read_delegation_authority_key() -> RegistryResult<([u8; 32], String)> {
    let key = env::var("ARNA_DELEGATION_PUBLIC_KEY").map_err(|_| {
        RegistryError(
            StatusCode::SERVICE_UNAVAILABLE,
            "arna_delegation_trust_not_configured",
        )
    })?;
    let kid = env::var("ARNA_DELEGATION_KID").map_err(|_| {
        RegistryError(
            StatusCode::SERVICE_UNAVAILABLE,
            "arna_delegation_trust_not_configured",
        )
    })?;
    if kid.trim().is_empty() || kid.len() > 128 {
        return Err(RegistryError(
            StatusCode::SERVICE_UNAVAILABLE,
            "arna_delegation_trust_invalid",
        ));
    }
    let key = decode_hex_32(&key).ok_or(RegistryError(
        StatusCode::SERVICE_UNAVAILABLE,
        "arna_delegation_trust_invalid",
    ))?;
    Ok((key, kid))
}

fn grant_time(value: i64) -> RegistryResult<chrono::NaiveDateTime> {
    DateTime::<Utc>::from_timestamp(value, 0)
        .map(|date| date.naive_utc())
        .ok_or(RegistryError(
            StatusCode::UNPROCESSABLE_ENTITY,
            "delegation_timestamp_invalid",
        ))
}

async fn sync_delegation_snapshot(
    db: &MySqlPool,
    actor: &str,
    claims: &DelegationGrantClaims,
) -> RegistryResult<()> {
    let valid_from = grant_time(claims.valid_from)?;
    let valid_until = grant_time(claims.valid_until)?;
    let scopes_json = serde_json::to_string(&claims.scopes).map_err(|_| {
        RegistryError(
            StatusCode::INTERNAL_SERVER_ERROR,
            "delegation_encoding_failed",
        )
    })?;
    let payload_json = serde_json::to_string(claims).map_err(|_| {
        RegistryError(
            StatusCode::INTERNAL_SERVER_ERROR,
            "delegation_encoding_failed",
        )
    })?;
    let mut tx = db.begin().await.map_err(|_| {
        RegistryError(
            StatusCode::SERVICE_UNAVAILABLE,
            "registry_store_unavailable",
        )
    })?;

    let replay: i64 = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM agent_registry_delegation_events WHERE authority_jti=?)",
    )
    .bind(&claims.jti)
    .fetch_one(&mut *tx)
    .await
    .map_err(|_| {
        RegistryError(
            StatusCode::SERVICE_UNAVAILABLE,
            "registry_store_unavailable",
        )
    })?;
    if replay != 0 {
        return Err(RegistryError(
            StatusCode::CONFLICT,
            "delegation_event_replayed",
        ));
    }

    let existing = sqlx::query(
        "SELECT tenant_id, enterprise_id, delegation_mode, actor_id, service_owner_id, status, delegation_version, scope_set_version, policy_version, CAST(scopes_json AS CHAR) AS scopes_json, purpose, approval_reference, approved_by, valid_from, expires_at FROM agent_registry_delegations WHERE delegation_id=? FOR UPDATE",
    )
    .bind(&claims.delegation_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| RegistryError(StatusCode::SERVICE_UNAVAILABLE, "registry_store_unavailable"))?;

    if let Some(row) = existing {
        let tenant_id: String = row.get("tenant_id");
        let enterprise_id: String = row.get("enterprise_id");
        let mode: String = row.get("delegation_mode");
        let actor_id: Option<String> = row.get("actor_id");
        let service_owner_id: Option<String> = row.get("service_owner_id");
        let current_status: String = row.get("status");
        let current_version: u64 = row.get("delegation_version");
        let current_scope_version: u64 = row.get("scope_set_version");
        let current_policy_version: u64 = row.get("policy_version");
        let current_scopes_json: String = row.get("scopes_json");
        let current_scopes: Vec<String> =
            serde_json::from_str(&current_scopes_json).map_err(|_| {
                RegistryError(StatusCode::SERVICE_UNAVAILABLE, "delegation_record_invalid")
            })?;
        let current_purpose: String = row.get("purpose");
        let current_approval_reference: Option<String> = row.get("approval_reference");
        let current_approved_by: Option<String> = row.get("approved_by");
        let current_valid_from: DateTime<Utc> = row.get("valid_from");
        let current_expires_at: DateTime<Utc> = row.get("expires_at");
        let same_version_changed = claims.delegation_version == current_version
            && (claims.status != current_status
                || claims.scope_set_version != current_scope_version
                || claims.policy_version != current_policy_version
                || claims.scopes != current_scopes
                || claims.purpose != current_purpose
                || claims.approval_reference != current_approval_reference
                || claims.approved_by != current_approved_by
                || grant_time(claims.valid_from)? != current_valid_from.naive_utc()
                || grant_time(claims.valid_until)? != current_expires_at.naive_utc());
        if tenant_id != claims.tenant_id
            || enterprise_id != claims.enterprise_id
            || mode != claims.mode
            || actor_id != claims.actor_id
            || service_owner_id != claims.service_owner_id
            || claims.delegation_version < current_version
            || same_version_changed
            || claims.scope_set_version < current_scope_version
            || (current_scopes != claims.scopes
                && claims.scope_set_version <= current_scope_version)
            || (matches!(current_status.as_str(), "REVOKED" | "EXPIRED")
                && claims.status != current_status)
        {
            return Err(RegistryError(
                StatusCode::CONFLICT,
                "delegation_version_or_binding_conflict",
            ));
        }
        sqlx::query(
            "UPDATE agent_registry_delegations SET status=?, delegation_version=?, scope_set_version=?, policy_version=?, scopes_json=?, purpose=?, approval_reference=?, approved_by=?, valid_from=?, expires_at=?, revoked_at=IF(? IN ('REVOKED','SUSPENDED','EXPIRED'),UTC_TIMESTAMP(6),NULL), authority_updated_at=?, synced_at=UTC_TIMESTAMP(6), updated_at=UTC_TIMESTAMP(6) WHERE delegation_id=?",
        )
        .bind(&claims.status)
        .bind(claims.delegation_version)
        .bind(claims.scope_set_version)
        .bind(claims.policy_version)
        .bind(&scopes_json)
        .bind(&claims.purpose)
        .bind(&claims.approval_reference)
        .bind(&claims.approved_by)
        .bind(valid_from)
        .bind(valid_until)
        .bind(&claims.status)
        .bind(grant_time(claims.iat)?)
        .bind(&claims.delegation_id)
        .execute(&mut *tx)
        .await
        .map_err(|_| RegistryError(StatusCode::SERVICE_UNAVAILABLE, "registry_store_unavailable"))?;
    } else {
        sqlx::query(
            "INSERT INTO agent_registry_delegations (delegation_id,agent_id,tenant_id,enterprise_id,delegation_mode,actor_id,service_owner_id,status,delegation_version,scope_set_version,policy_version,scopes_json,purpose,approval_reference,approved_by,valid_from,expires_at,revoked_at,authority_updated_at,synced_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,IF(? IN ('REVOKED','SUSPENDED','EXPIRED'),UTC_TIMESTAMP(6),NULL),?,UTC_TIMESTAMP(6))",
        )
        .bind(&claims.delegation_id)
        .bind(&claims.agent_id)
        .bind(&claims.tenant_id)
        .bind(&claims.enterprise_id)
        .bind(&claims.mode)
        .bind(&claims.actor_id)
        .bind(&claims.service_owner_id)
        .bind(&claims.status)
        .bind(claims.delegation_version)
        .bind(claims.scope_set_version)
        .bind(claims.policy_version)
        .bind(&scopes_json)
        .bind(&claims.purpose)
        .bind(&claims.approval_reference)
        .bind(&claims.approved_by)
        .bind(valid_from)
        .bind(valid_until)
        .bind(&claims.status)
        .bind(grant_time(claims.iat)?)
        .execute(&mut *tx)
        .await
        .map_err(|_| RegistryError(StatusCode::CONFLICT, "delegation_already_exists"))?;
    }

    sqlx::query(
        "INSERT INTO agent_registry_delegation_events (authority_jti,delegation_id,event_type,delegation_version,payload_json) VALUES (?,?,?,?,?)",
    )
    .bind(&claims.jti)
    .bind(&claims.delegation_id)
    .bind(&claims.status)
    .bind(claims.delegation_version)
    .bind(&payload_json)
    .execute(&mut *tx)
    .await
    .map_err(|_| RegistryError(StatusCode::CONFLICT, "delegation_event_replayed"))?;

    if claims.status != "ACTIVE" {
        sqlx::query(
            "UPDATE agent_registry_issued_tokens SET revoked_at=UTC_TIMESTAMP(6) WHERE delegation_id=? AND revoked_at IS NULL",
        )
        .bind(&claims.delegation_id)
        .execute(&mut *tx)
        .await
        .map_err(|_| RegistryError(StatusCode::SERVICE_UNAVAILABLE, "registry_store_unavailable"))?;
    }

    append_event(
        &mut tx,
        &claims.agent_id,
        actor,
        "delegation_snapshot_synced",
        serde_json::json!({
            "delegation_id": claims.delegation_id,
            "tenant_id": claims.tenant_id,
            "enterprise_id": claims.enterprise_id,
            "status": claims.status,
            "delegation_version": claims.delegation_version,
            "scope_set_version": claims.scope_set_version,
            "policy_version": claims.policy_version
        }),
    )
    .await
    .map_err(|_| {
        RegistryError(
            StatusCode::SERVICE_UNAVAILABLE,
            "registry_audit_unavailable",
        )
    })?;
    tx.commit().await.map_err(|_| {
        RegistryError(
            StatusCode::SERVICE_UNAVAILABLE,
            "registry_store_unavailable",
        )
    })?;
    Ok(())
}

async fn sync_delegation(
    State(state): State<RegistryState>,
    headers: HeaderMap,
    Path((agent_id, delegation_id)): Path<(String, String)>,
    Json(input): Json<DelegationSyncInput>,
) -> RegistryResult<Json<serde_json::Value>> {
    let actor = authorize(&headers, &state.db).await?;
    if agent_id != AGENT_ID {
        return Err(RegistryError(StatusCode::NOT_FOUND, "agent_not_found"));
    }
    let (public_key, kid) = read_delegation_authority_key()?;
    let claims = verify_delegation_grant(
        &input.delegation_grant,
        &public_key,
        &kid,
        Utc::now().timestamp(),
    )
    .map_err(|status| RegistryError(status, "delegation_grant_invalid"))?;
    if claims.delegation_id != delegation_id {
        return Err(RegistryError(
            StatusCode::UNPROCESSABLE_ENTITY,
            "delegation_id_mismatch",
        ));
    }
    sync_delegation_snapshot(&state.db, &actor.sub, &claims).await?;
    Ok(Json(serde_json::json!({
        "agent_id": agent_id,
        "delegation_id": delegation_id,
        "status": claims.status,
        "delegation_version": claims.delegation_version,
        "scope_set_version": claims.scope_set_version,
        "synced": true
    })))
}

async fn mint_access_token(
    db: &MySqlPool,
    delegation_id: &str,
    requested_scopes: &[String],
) -> RegistryResult<serde_json::Value> {
    if !valid_scope_list(requested_scopes) {
        return Err(RegistryError(
            StatusCode::UNPROCESSABLE_ENTITY,
            "requested_scopes_invalid",
        ));
    }
    let kid = env::var("IROKA_AGENT_SIGNING_KID").map_err(|_| {
        RegistryError(
            StatusCode::SERVICE_UNAVAILABLE,
            "agent_signing_key_not_configured",
        )
    })?;
    let private_hex = env::var("IROKA_AGENT_SIGNING_PRIVATE_KEY").map_err(|_| {
        RegistryError(
            StatusCode::SERVICE_UNAVAILABLE,
            "agent_signing_key_not_configured",
        )
    })?;
    let private_bytes = decode_hex_32(&private_hex).ok_or(RegistryError(
        StatusCode::SERVICE_UNAVAILABLE,
        "agent_signing_key_invalid",
    ))?;
    let signing_key = SigningKey::from_bytes(&private_bytes);
    let public_key = signing_key.verifying_key().to_bytes();
    let public_key_hex = encode_hex(&public_key);
    let now = Utc::now().timestamp();

    let mut tx = db.begin().await.map_err(|_| {
        RegistryError(
            StatusCode::SERVICE_UNAVAILABLE,
            "registry_store_unavailable",
        )
    })?;
    let agent_status: String = sqlx::query_scalar(
        "SELECT CAST(status AS CHAR) AS status FROM agent_registry_agents WHERE agent_id=? FOR UPDATE",
    )
    .bind(AGENT_ID)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| RegistryError(StatusCode::SERVICE_UNAVAILABLE, "registry_store_unavailable"))?
    .ok_or(RegistryError(StatusCode::NOT_FOUND, "agent_not_found"))?;
    if agent_status != "ACTIVE" {
        return Err(RegistryError(StatusCode::FORBIDDEN, "agent_not_active"));
    }

    let delegation = sqlx::query(
        "SELECT tenant_id,enterprise_id,delegation_mode,actor_id,service_owner_id,CAST(status AS CHAR) AS status,delegation_version,scope_set_version,policy_version,CAST(scopes_json AS CHAR) AS scopes_json,purpose,approval_reference,approved_by,valid_from,expires_at,revoked_at FROM agent_registry_delegations WHERE delegation_id=? AND agent_id=? FOR UPDATE",
    )
    .bind(delegation_id)
    .bind(AGENT_ID)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| RegistryError(StatusCode::SERVICE_UNAVAILABLE, "registry_store_unavailable"))?
    .ok_or(RegistryError(StatusCode::FORBIDDEN, "delegation_not_found"))?;

    let status: String = delegation.get("status");
    let valid_from: DateTime<Utc> = delegation.get("valid_from");
    let expires_at: DateTime<Utc> = delegation.get("expires_at");
    let revoked_at: Option<DateTime<Utc>> = delegation.get("revoked_at");
    if status != "ACTIVE"
        || revoked_at.is_some()
        || valid_from.timestamp() > now
        || expires_at.timestamp() <= now
    {
        return Err(RegistryError(
            StatusCode::FORBIDDEN,
            "delegation_not_active",
        ));
    }
    let granted_scopes_json: String = delegation.get("scopes_json");
    let granted_scopes: Vec<String> = serde_json::from_str(&granted_scopes_json)
        .map_err(|_| RegistryError(StatusCode::SERVICE_UNAVAILABLE, "delegation_record_invalid"))?;
    if !scopes_are_subset(requested_scopes, &granted_scopes) {
        return Err(RegistryError(
            StatusCode::FORBIDDEN,
            "requested_scope_exceeds_delegation",
        ));
    }

    let key_row = sqlx::query(
        "SELECT HEX(public_key) AS public_key_hex FROM agent_registry_keys WHERE agent_id=? AND kid=? AND key_state='ACTIVE' AND revoked_at IS NULL",
    )
    .bind(AGENT_ID)
    .bind(&kid)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| RegistryError(StatusCode::SERVICE_UNAVAILABLE, "registry_store_unavailable"))?
    .ok_or(RegistryError(
        StatusCode::SERVICE_UNAVAILABLE,
        "active_signing_key_not_registered",
    ))?;
    let registered_public_key: String = key_row.get("public_key_hex");
    if registered_public_key.to_lowercase() != public_key_hex {
        return Err(RegistryError(
            StatusCode::SERVICE_UNAVAILABLE,
            "active_signing_key_mismatch",
        ));
    }

    let exp = std::cmp::min(now + MAX_ACCESS_TOKEN_SECONDS, expires_at.timestamp());
    if exp <= now {
        return Err(RegistryError(StatusCode::FORBIDDEN, "delegation_expired"));
    }
    let jti = Uuid::new_v4().to_string();
    let claims = AgentAccessClaims {
        iss: ACCESS_TOKEN_ISSUER.into(),
        sub: ACCESS_TOKEN_SUBJECT.into(),
        aud: ACCESS_TOKEN_AUDIENCE.into(),
        agent_id: AGENT_ID.into(),
        tenant_id: delegation.get("tenant_id"),
        enterprise_id: delegation.get("enterprise_id"),
        delegation_id: delegation_id.into(),
        delegation_version: delegation.get("delegation_version"),
        scope_version: delegation.get("scope_set_version"),
        policy_version: delegation.get("policy_version"),
        scopes: requested_scopes.to_vec(),
        mode: delegation.get("delegation_mode"),
        actor_id: delegation.get("actor_id"),
        service_owner_id: delegation.get("service_owner_id"),
        jti: jti.clone(),
        iat: now,
        nbf: now,
        exp,
    };
    let token = sign_access_token(&claims, &kid, &signing_key)?;
    sqlx::query(
        "INSERT INTO agent_registry_issued_tokens (jti,delegation_id,expires_at) VALUES (?,?,?)",
    )
    .bind(&jti)
    .bind(delegation_id)
    .bind(DateTime::<Utc>::from_timestamp(exp, 0).unwrap().naive_utc())
    .execute(&mut *tx)
    .await
    .map_err(|_| RegistryError(StatusCode::SERVICE_UNAVAILABLE, "token_record_failed"))?;
    append_event(
        &mut tx,
        AGENT_ID,
        ACCESS_TOKEN_SUBJECT,
        "delegated_access_token_issued",
        serde_json::json!({
            "jti": jti,
            "delegation_id": delegation_id,
            "tenant_id": claims.tenant_id,
            "enterprise_id": claims.enterprise_id,
            "scope_version": claims.scope_version,
            "policy_version": claims.policy_version,
            "scopes": claims.scopes,
            "expires_at": exp
        }),
    )
    .await
    .map_err(|_| {
        RegistryError(
            StatusCode::SERVICE_UNAVAILABLE,
            "registry_audit_unavailable",
        )
    })?;
    tx.commit().await.map_err(|_| {
        RegistryError(
            StatusCode::SERVICE_UNAVAILABLE,
            "registry_store_unavailable",
        )
    })?;

    Ok(serde_json::json!({
        "access_token": token,
        "token_type": "Bearer",
        "expires_in": exp - now,
        "expires_at": exp,
        "kid": kid,
        "claims": claims
    }))
}

async fn issue_access_token(
    State(state): State<RegistryState>,
    headers: HeaderMap,
    Path((agent_id, delegation_id)): Path<(String, String)>,
    Json(input): Json<IssueAccessTokenInput>,
) -> RegistryResult<(StatusCode, Json<serde_json::Value>)> {
    let actor = authorize(&headers, &state.db).await?;
    if agent_id != AGENT_ID {
        return Err(RegistryError(StatusCode::NOT_FOUND, "agent_not_found"));
    }
    let (public_key, kid) = read_delegation_authority_key()?;
    let grant = verify_delegation_grant(
        &input.delegation_grant,
        &public_key,
        &kid,
        Utc::now().timestamp(),
    )
    .map_err(|status| RegistryError(status, "delegation_grant_invalid"))?;
    if grant.delegation_id != delegation_id || grant.agent_id != agent_id {
        return Err(RegistryError(
            StatusCode::UNPROCESSABLE_ENTITY,
            "delegation_binding_mismatch",
        ));
    }
    sync_delegation_snapshot(&state.db, &actor.sub, &grant).await?;
    let token = mint_access_token(&state.db, &delegation_id, &input.requested_scopes).await?;
    Ok((StatusCode::CREATED, Json(token)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::Signer;

    fn assertion(signing_key: &SigningKey, claims: &RegistryClaims) -> String {
        let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"EdDSA","typ":"JWT"}"#);
        let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap());
        let signing_input = format!("{header}.{payload}");
        let signature = signing_key.sign(signing_input.as_bytes());
        format!(
            "{signing_input}.{}",
            URL_SAFE_NO_PAD.encode(signature.to_bytes())
        )
    }

    fn claims(now: i64) -> RegistryClaims {
        RegistryClaims {
            iss: ASSERTION_ISSUER.into(),
            aud: ASSERTION_AUDIENCE.into(),
            sub: ASSERTION_SUBJECT.into(),
            jti: "test-assertion-0001".into(),
            iat: now,
            exp: now + 30,
        }
    }

    #[test]
    fn accepts_valid_ed25519_client_assertion() {
        let key = SigningKey::from_bytes(&[7_u8; 32]);
        let token = assertion(&key, &claims(1_000));
        assert!(verify_assertion(&token, &key.verifying_key().to_bytes(), 1_000).is_ok());
    }

    #[test]
    fn rejects_wrong_audience_and_expired_assertions() {
        let key = SigningKey::from_bytes(&[8_u8; 32]);
        let mut wrong_audience = claims(1_000);
        wrong_audience.aud = "other-service".into();
        let token = assertion(&key, &wrong_audience);
        assert_eq!(
            verify_assertion(&token, &key.verifying_key().to_bytes(), 1_000).unwrap_err(),
            StatusCode::UNAUTHORIZED
        );
        let expired = assertion(&key, &claims(900));
        assert_eq!(
            verify_assertion(&expired, &key.verifying_key().to_bytes(), 1_000).unwrap_err(),
            StatusCode::UNAUTHORIZED
        );
    }

    #[test]
    fn rejects_invalid_signature_and_overlong_assertion() {
        let key = SigningKey::from_bytes(&[9_u8; 32]);
        let other_key = SigningKey::from_bytes(&[10_u8; 32]);
        let token = assertion(&key, &claims(1_000));
        assert_eq!(
            verify_assertion(&token, &other_key.verifying_key().to_bytes(), 1_000).unwrap_err(),
            StatusCode::UNAUTHORIZED
        );
        let mut long_lived = claims(1_000);
        long_lived.exp = 1_061;
        let token = assertion(&key, &long_lived);
        assert_eq!(
            verify_assertion(&token, &key.verifying_key().to_bytes(), 1_000).unwrap_err(),
            StatusCode::UNAUTHORIZED
        );
    }

    #[test]
    fn lifecycle_transitions_are_explicit_and_fail_closed() {
        assert!(can_transition("DRAFT", "REGISTERED"));
        assert!(can_transition("REGISTERED", "PENDING_APPROVAL"));
        assert!(can_transition("PENDING_APPROVAL", "ACTIVE"));
        assert!(can_transition("ACTIVE", "SUSPENDED"));
        assert!(can_transition("ACTIVE", "REVOKED"));
        assert!(can_transition("REVOKED", "RETIRED"));
        assert!(!can_transition("DRAFT", "ACTIVE"));
        assert!(!can_transition("REVOKED", "ACTIVE"));
        assert!(!can_transition("RETIRED", "ACTIVE"));
    }

    #[test]
    fn canonical_agent_identity_is_fixed() {
        let valid = RegisterAgentInput {
            agent_id: AGENT_ID.into(),
            display_name: "ARNA AI".into(),
            description: "ARNA enterprise agent identity".into(),
        };
        let mut invalid = RegisterAgentInput {
            agent_id: "another.agent".into(),
            display_name: "ARNA AI".into(),
            description: "ARNA enterprise agent identity".into(),
        };
        assert!(valid_agent_input(&valid));
        invalid.agent_id = "another.agent".into();
        assert!(!valid_agent_input(&invalid));
    }

    fn delegation_grant_claims(now: i64) -> DelegationGrantClaims {
        DelegationGrantClaims {
            iss: DELEGATION_ISSUER.into(),
            aud: DELEGATION_AUDIENCE.into(),
            sub: DELEGATION_SUBJECT.into(),
            jti: "delegation-event-0001".into(),
            iat: now,
            nbf: now,
            exp: now + 30,
            agent_id: AGENT_ID.into(),
            delegation_id: "delegation-0001".into(),
            delegation_version: 1,
            tenant_id: "tenant-01".into(),
            enterprise_id: "enterprise-01".into(),
            mode: "USER_DELEGATED".into(),
            actor_id: Some("user-01".into()),
            service_owner_id: None,
            status: "ACTIVE".into(),
            scopes: vec!["finance.ai.view".into(), "finance.ai.propose".into()],
            scope_set_version: 1,
            policy_version: 1,
            purpose: "Bounded ARNA AI assistance".into(),
            approval_reference: Some("approval-01".into()),
            approved_by: Some("approver-01".into()),
            valid_from: now,
            valid_until: now + 3600,
        }
    }

    fn signed_delegation_grant(
        signing_key: &SigningKey,
        claims: &DelegationGrantClaims,
        kid: &str,
    ) -> String {
        let header = serde_json::json!({"alg":"EdDSA","typ":"JWT","kid":kid});
        let encoded_header = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
        let encoded_claims = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap());
        let signing_input = format!("{encoded_header}.{encoded_claims}");
        let signature = signing_key.sign(signing_input.as_bytes());
        format!(
            "{signing_input}.{}",
            URL_SAFE_NO_PAD.encode(signature.to_bytes())
        )
    }

    #[test]
    fn accepts_arna_signed_active_user_delegation_grant() {
        let key = SigningKey::from_bytes(&[11_u8; 32]);
        let claims = delegation_grant_claims(1_000);
        let token = signed_delegation_grant(&key, &claims, "arna-delegation-v1");
        assert!(verify_delegation_grant(
            &token,
            &key.verifying_key().to_bytes(),
            "arna-delegation-v1",
            1_000
        )
        .is_ok());
    }

    #[test]
    fn accepts_signed_expiry_snapshot_for_revocation_sync() {
        let key = SigningKey::from_bytes(&[14_u8; 32]);
        let mut claims = delegation_grant_claims(1_000);
        claims.status = "EXPIRED".into();
        claims.valid_from = 900;
        claims.valid_until = 990;
        let token = signed_delegation_grant(&key, &claims, "arna-delegation-v1");
        assert!(verify_delegation_grant(
            &token,
            &key.verifying_key().to_bytes(),
            "arna-delegation-v1",
            1_000
        )
        .is_ok());
    }

    #[test]
    fn rejects_delegation_grants_with_wrong_key_id_or_tenant_binding() {
        let key = SigningKey::from_bytes(&[12_u8; 32]);
        let claims = delegation_grant_claims(1_000);
        let token = signed_delegation_grant(&key, &claims, "unexpected-kid");
        assert_eq!(
            verify_delegation_grant(
                &token,
                &key.verifying_key().to_bytes(),
                "arna-delegation-v1",
                1_000
            )
            .unwrap_err(),
            StatusCode::UNAUTHORIZED
        );
        let mut wrong_agent = delegation_grant_claims(1_000);
        wrong_agent.agent_id = "another.agent".into();
        let token = signed_delegation_grant(&key, &wrong_agent, "arna-delegation-v1");
        assert_eq!(
            verify_delegation_grant(
                &token,
                &key.verifying_key().to_bytes(),
                "arna-delegation-v1",
                1_000
            )
            .unwrap_err(),
            StatusCode::UNAUTHORIZED
        );
    }

    #[test]
    fn user_delegation_cannot_claim_a_service_owner() {
        let key = SigningKey::from_bytes(&[15_u8; 32]);
        let mut claims = delegation_grant_claims(1_000);
        claims.service_owner_id = Some("service-owner-01".into());
        let token = signed_delegation_grant(&key, &claims, "arna-delegation-v1");
        assert_eq!(
            verify_delegation_grant(
                &token,
                &key.verifying_key().to_bytes(),
                "arna-delegation-v1",
                1_000
            )
            .unwrap_err(),
            StatusCode::UNAUTHORIZED
        );
    }

    #[test]
    fn rejects_wildcard_scopes_and_delegation_scope_expansion() {
        let granted = vec!["finance.ai.view".to_owned()];
        let requested = vec!["finance.ai.view".to_owned(), "finance.*".to_owned()];
        assert!(!valid_scope_list(&requested));
        assert!(!scopes_are_subset(&requested, &granted));
        assert!(scopes_are_subset(&granted, &granted));
    }

    #[test]
    fn requires_actor_for_user_delegation_and_no_actor_for_service_delegation() {
        let key = SigningKey::from_bytes(&[13_u8; 32]);
        let mut claims = delegation_grant_claims(1_000);
        claims.actor_id = None;
        let token = signed_delegation_grant(&key, &claims, "arna-delegation-v1");
        assert_eq!(
            verify_delegation_grant(
                &token,
                &key.verifying_key().to_bytes(),
                "arna-delegation-v1",
                1_000
            )
            .unwrap_err(),
            StatusCode::UNAUTHORIZED
        );
        claims.mode = "AGENT_SERVICE".into();
        claims.actor_id = None;
        claims.service_owner_id = None;
        let token = signed_delegation_grant(&key, &claims, "arna-delegation-v1");
        assert_eq!(
            verify_delegation_grant(
                &token,
                &key.verifying_key().to_bytes(),
                "arna-delegation-v1",
                1_000
            )
            .unwrap_err(),
            StatusCode::UNAUTHORIZED
        );
        claims.service_owner_id = Some("service-owner-01".into());
        let token = signed_delegation_grant(&key, &claims, "arna-delegation-v1");
        assert!(verify_delegation_grant(
            &token,
            &key.verifying_key().to_bytes(),
            "arna-delegation-v1",
            1_000
        )
        .is_ok());
    }

    #[tokio::test]
    async fn migration_seeds_arna_agent_as_draft_without_provider_execution() {
        let Ok(database_url) = env::var("DATABASE_URL") else {
            return;
        };
        let db = sqlx::mysql::MySqlPoolOptions::new()
            .max_connections(1)
            .connect(&database_url)
            .await
            .unwrap();
        sqlx::migrate!("./migrations").run(&db).await.unwrap();
        let row = sqlx::query(
            "SELECT CAST(status AS CHAR) AS status, provider_execution_enabled FROM agent_registry_agents WHERE agent_id=?",
        )
        .bind(AGENT_ID)
        .fetch_one(&db)
        .await
        .unwrap();
        assert_eq!(row.get::<String, _>("status"), "DRAFT");
        assert!(!row.get::<bool, _>("provider_execution_enabled"));
        let key_count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM agent_registry_keys WHERE agent_id=?")
                .bind(AGENT_ID)
                .fetch_one(&db)
                .await
                .unwrap();
        assert_eq!(key_count, 0);
        let delegation_tables: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=DATABASE() AND table_name IN ('agent_registry_delegations','agent_registry_delegation_events','agent_registry_issued_tokens')",
        )
        .fetch_one(&db)
        .await
        .unwrap();
        assert_eq!(delegation_tables, 3);
        db.close().await;
    }
}
