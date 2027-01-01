use argon2::{
    password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use axum::{
    extract::{Path, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, patch, post},
    Json, Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chrono::{Duration, Utc};
use rand_core::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{postgres::PgPoolOptions, PgPool, Row};
use std::{env, net::SocketAddr};
use tower_http::{limit::RequestBodyLimitLayer, trace::TraceLayer};
use uuid::Uuid;

const COOKIE_NAME: &str = "iroka_session";
const MAX_MESSAGE_CHARS: usize = 20_000;

#[derive(Clone)]
struct AppState {
    db: PgPool,
    public_origin: String,
    cookie_secure: bool,
    session_ttl_hours: i64,
}

#[derive(Debug)]
struct ApiError(StatusCode, &'static str);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(serde_json::json!({"error": self.1}))).into_response()
    }
}

type ApiResult<T> = Result<T, ApiError>;

#[derive(Clone)]
struct Principal {
    id: Uuid,
    email: String,
    display_name: String,
    role: String,
    must_change_password: bool,
}

#[derive(Deserialize)]
struct LoginInput {
    email: String,
    password: String,
}

#[derive(Serialize)]
struct UserView {
    id: Uuid,
    email: String,
    display_name: String,
    role: String,
    must_change_password: bool,
}

#[derive(Deserialize)]
struct CreateConversation {
    title: Option<String>,
}

#[derive(Deserialize)]
struct CreateMessage {
    content: String,
}

#[derive(Deserialize)]
struct CreateUserInput {
    email: String,
    display_name: String,
    role: String,
    temporary_password: String,
}

#[derive(Deserialize)]
struct UpdateRoleInput {
    role: String,
}

#[derive(Deserialize)]
struct UpdateStatusInput {
    status: String,
}

#[derive(Deserialize)]
struct ChangePasswordInput {
    current_password: String,
    new_password: String,
}

fn token_digest(token: &str) -> Vec<u8> {
    Sha256::digest(token.as_bytes()).to_vec()
}

fn email_digest(email: &str) -> Vec<u8> {
    Sha256::digest(email.as_bytes()).to_vec()
}

async fn login_is_limited(db: &PgPool, email: &str) -> Result<bool, sqlx::Error> {
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM login_attempts WHERE email_hash=$1 AND succeeded=false AND attempted_at > now() - interval '15 minutes'",
    )
    .bind(email_digest(email))
    .fetch_one(db)
    .await?;
    Ok(count >= 10)
}

async fn record_login_attempt(
    db: &PgPool,
    email: &str,
    succeeded: bool,
) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO login_attempts (id,email_hash,succeeded) VALUES ($1,$2,$3)")
        .bind(Uuid::new_v4())
        .bind(email_digest(email))
        .bind(succeeded)
        .execute(db)
        .await?;
    Ok(())
}

fn new_session_token() -> String {
    let mut bytes = [0_u8; 32];
    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

fn cookie_header(token: &str, secure: bool, max_age: i64) -> HeaderValue {
    let secure_flag = if secure { "; Secure" } else { "" };
    HeaderValue::from_str(&format!(
        "{COOKIE_NAME}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age}{secure_flag}"
    ))
    .expect("cookie header is generated from safe token characters")
}

fn require_same_origin(headers: &HeaderMap, state: &AppState) -> ApiResult<()> {
    let origin = headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .ok_or(ApiError(StatusCode::FORBIDDEN, "origin_required"))?;
    if origin != state.public_origin {
        return Err(ApiError(StatusCode::FORBIDDEN, "origin_not_allowed"));
    }
    Ok(())
}

fn session_token(headers: &HeaderMap) -> ApiResult<String> {
    let cookie = headers
        .get(header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .ok_or(ApiError(
            StatusCode::UNAUTHORIZED,
            "authentication_required",
        ))?;
    cookie
        .split(';')
        .filter_map(|part| {
            let (name, value) = part.trim().split_once('=')?;
            (name == COOKIE_NAME).then(|| value.to_owned())
        })
        .next()
        .filter(|value| !value.is_empty())
        .ok_or(ApiError(
            StatusCode::UNAUTHORIZED,
            "authentication_required",
        ))
}

async fn principal(headers: &HeaderMap, state: &AppState) -> ApiResult<Principal> {
    let token = session_token(headers)?;
    let digest = token_digest(&token);
    let row = sqlx::query(
        r#"SELECT u.id, u.email, u.display_name, u.role, u.must_change_password
           FROM sessions s JOIN users u ON u.id = s.user_id
           WHERE s.token_hash = $1 AND s.revoked_at IS NULL
             AND s.expires_at > now() AND u.status = 'active'"#,
    )
    .bind(digest)
    .fetch_optional(&state.db)
    .await
    .map_err(|_| {
        ApiError(
            StatusCode::INTERNAL_SERVER_ERROR,
            "identity_store_unavailable",
        )
    })?
    .ok_or(ApiError(
        StatusCode::UNAUTHORIZED,
        "invalid_or_expired_session",
    ))?;

    Ok(Principal {
        id: row
            .try_get("id")
            .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "identity_record_invalid"))?,
        email: row
            .try_get("email")
            .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "identity_record_invalid"))?,
        display_name: row
            .try_get("display_name")
            .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "identity_record_invalid"))?,
        role: row
            .try_get("role")
            .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "identity_record_invalid"))?,
        must_change_password: row
            .try_get("must_change_password")
            .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "identity_record_invalid"))?,
    })
}

fn password_access(user: &Principal) -> Result<(), StatusCode> {
    if user.must_change_password {
        Err(StatusCode::PRECONDITION_REQUIRED)
    } else {
        Ok(())
    }
}

async fn fully_authenticated_principal(
    headers: &HeaderMap,
    state: &AppState,
) -> ApiResult<Principal> {
    let user = principal(headers, state).await?;
    password_access(&user).map_err(|status| ApiError(status, "password_change_required"))?;
    Ok(user)
}

fn require_admin(user: &Principal) -> ApiResult<()> {
    if user.role == "owner" || user.role == "admin" {
        Ok(())
    } else {
        Err(ApiError(
            StatusCode::FORBIDDEN,
            "administrator_permission_required",
        ))
    }
}

fn require_owner(user: &Principal) -> ApiResult<()> {
    if user.role == "owner" {
        Ok(())
    } else {
        Err(ApiError(StatusCode::FORBIDDEN, "owner_permission_required"))
    }
}

fn valid_managed_role(role: &str) -> bool {
    matches!(role, "admin" | "user" | "auditor")
}

fn valid_email(email: &str) -> bool {
    let Some((local, domain)) = email.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && email.len() <= 254
        && !email.chars().any(char::is_whitespace)
}

fn password_hash(password: &str) -> Result<String, std::io::Error> {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(|error| std::io::Error::other(error.to_string()))
}

async fn audit_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    actor: Option<Uuid>,
    action: &str,
    target_type: &str,
    target_id: Option<&str>,
    outcome: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO audit_events (id, actor_id, action, target_type, target_id, outcome) VALUES ($1,$2,$3,$4,$5,$6)",
    )
    .bind(Uuid::new_v4())
    .bind(actor)
    .bind(action)
    .bind(target_type)
    .bind(target_id)
    .bind(outcome)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

async fn audit(
    db: &PgPool,
    actor: Option<Uuid>,
    action: &str,
    target_type: &str,
    target_id: Option<&str>,
    outcome: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO audit_events (id, actor_id, action, target_type, target_id, outcome) VALUES ($1,$2,$3,$4,$5,$6)",
    )
    .bind(Uuid::new_v4())
    .bind(actor)
    .bind(action)
    .bind(target_type)
    .bind(target_id)
    .bind(outcome)
    .execute(db)
    .await?;
    Ok(())
}

async fn live() -> impl IntoResponse {
    (StatusCode::OK, Json(serde_json::json!({"status":"live"})))
}

async fn ready(State(state): State<AppState>) -> impl IntoResponse {
    match sqlx::query("SELECT 1").execute(&state.db).await {
        Ok(_) => (StatusCode::OK, Json(serde_json::json!({"status":"ready"}))),
        Err(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({"status":"not_ready"})),
        ),
    }
}

async fn login(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<LoginInput>,
) -> ApiResult<Response> {
    require_same_origin(&headers, &state)?;
    if input.email.len() > 254 || input.password.len() > 1024 {
        return Err(ApiError(StatusCode::BAD_REQUEST, "invalid_credentials"));
    }
    let email = input.email.trim().to_lowercase();
    if login_is_limited(&state.db, &email).await.map_err(|_| {
        ApiError(
            StatusCode::INTERNAL_SERVER_ERROR,
            "identity_store_unavailable",
        )
    })? {
        return Err(ApiError(
            StatusCode::TOO_MANY_REQUESTS,
            "too_many_sign_in_attempts",
        ));
    }
    let row = sqlx::query(
        "SELECT id, email, display_name, password_hash, role FROM users WHERE email = $1 AND status = 'active'",
    )
    .bind(&email)
    .fetch_optional(&state.db)
    .await
    .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "identity_store_unavailable"))?;

    let Some(row) = row else {
        record_login_attempt(&state.db, &email, false)
            .await
            .map_err(|_| {
                ApiError(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "identity_store_unavailable",
                )
            })?;
        return Err(ApiError(
            StatusCode::UNAUTHORIZED,
            "invalid_email_or_password",
        ));
    };
    let encoded: String = row
        .try_get("password_hash")
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "identity_record_invalid"))?;
    let parsed = PasswordHash::new(&encoded)
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "identity_record_invalid"))?;
    if Argon2::default()
        .verify_password(input.password.as_bytes(), &parsed)
        .is_err()
    {
        record_login_attempt(&state.db, &email, false)
            .await
            .map_err(|_| {
                ApiError(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "identity_store_unavailable",
                )
            })?;
        return Err(ApiError(
            StatusCode::UNAUTHORIZED,
            "invalid_email_or_password",
        ));
    }
    record_login_attempt(&state.db, &email, true)
        .await
        .map_err(|_| {
            ApiError(
                StatusCode::INTERNAL_SERVER_ERROR,
                "identity_store_unavailable",
            )
        })?;

    let user_id: Uuid = row
        .try_get("id")
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "identity_record_invalid"))?;
    let token = new_session_token();
    let expires_at = Utc::now() + Duration::hours(state.session_ttl_hours);
    sqlx::query("INSERT INTO sessions (id, user_id, token_hash, expires_at) VALUES ($1,$2,$3,$4)")
        .bind(Uuid::new_v4())
        .bind(user_id)
        .bind(token_digest(&token))
        .bind(expires_at)
        .execute(&state.db)
        .await
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "session_creation_failed"))?;

    audit(
        &state.db,
        Some(user_id),
        "identity.login",
        "session",
        None,
        "allowed",
    )
    .await
    .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "audit_unavailable"))?;

    let must_change_password: bool =
        sqlx::query_scalar("SELECT must_change_password FROM users WHERE id=$1")
            .bind(user_id)
            .fetch_one(&state.db)
            .await
            .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "identity_record_invalid"))?;
    let mut response = Json(serde_json::json!({
        "user": {
            "id": user_id,
            "email": row.try_get::<String, _>("email").unwrap_or_default(),
            "display_name": row.try_get::<String, _>("display_name").unwrap_or_default(),
            "role": row.try_get::<String, _>("role").unwrap_or_default(),
            "must_change_password": must_change_password
        }
    }))
    .into_response();
    response.headers_mut().insert(
        header::SET_COOKIE,
        cookie_header(&token, state.cookie_secure, state.session_ttl_hours * 3600),
    );
    Ok(response)
}

async fn logout(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Response> {
    require_same_origin(&headers, &state)?;
    if let Ok(token) = session_token(&headers) {
        sqlx::query(
            "UPDATE sessions SET revoked_at = now() WHERE token_hash = $1 AND revoked_at IS NULL",
        )
        .bind(token_digest(&token))
        .execute(&state.db)
        .await
        .map_err(|_| {
            ApiError(
                StatusCode::INTERNAL_SERVER_ERROR,
                "session_revocation_failed",
            )
        })?;
    }
    let mut response = Json(serde_json::json!({"ok":true})).into_response();
    response.headers_mut().insert(
        header::SET_COOKIE,
        cookie_header("", state.cookie_secure, 0),
    );
    Ok(response)
}

async fn me(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<serde_json::Value>> {
    let user = principal(&headers, &state).await?;
    let must_change_password: bool =
        sqlx::query_scalar("SELECT must_change_password FROM users WHERE id=$1")
            .bind(user.id)
            .fetch_one(&state.db)
            .await
            .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "identity_record_invalid"))?;
    Ok(Json(serde_json::json!({"user": UserView {
        id: user.id, email: user.email, display_name: user.display_name, role: user.role,
        must_change_password
    }})))
}

async fn list_conversations(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<serde_json::Value>> {
    let user = fully_authenticated_principal(&headers, &state).await?;
    let rows = sqlx::query(
        "SELECT id, title, created_at, updated_at FROM conversations WHERE owner_id = $1 ORDER BY updated_at DESC LIMIT 100",
    )
    .bind(user.id)
    .fetch_all(&state.db)
    .await
    .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "workspace_store_unavailable"))?;
    let items: Vec<serde_json::Value> = rows
        .into_iter()
        .map(|r| {
            serde_json::json!({
                "id": r.get::<Uuid, _>("id"),
                "title": r.get::<String, _>("title"),
                "created_at": r.get::<chrono::DateTime<Utc>, _>("created_at"),
                "updated_at": r.get::<chrono::DateTime<Utc>, _>("updated_at")
            })
        })
        .collect();
    Ok(Json(serde_json::json!({"items":items})))
}

async fn create_conversation(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<CreateConversation>,
) -> ApiResult<(StatusCode, Json<serde_json::Value>)> {
    require_same_origin(&headers, &state)?;
    let user = fully_authenticated_principal(&headers, &state).await?;
    let title = input
        .title
        .unwrap_or_else(|| "New conversation".to_owned())
        .trim()
        .chars()
        .take(120)
        .collect::<String>();
    if title.is_empty() {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "conversation_title_required",
        ));
    }
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO conversations (id, owner_id, title) VALUES ($1,$2,$3)")
        .bind(id)
        .bind(user.id)
        .bind(&title)
        .execute(&state.db)
        .await
        .map_err(|_| {
            ApiError(
                StatusCode::INTERNAL_SERVER_ERROR,
                "workspace_store_unavailable",
            )
        })?;
    audit(
        &state.db,
        Some(user.id),
        "workspace.conversation.create",
        "conversation",
        Some(&id.to_string()),
        "allowed",
    )
    .await
    .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "audit_unavailable"))?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({"id":id,"title":title})),
    ))
}

async fn list_messages(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(conversation_id): Path<Uuid>,
) -> ApiResult<Json<serde_json::Value>> {
    let user = fully_authenticated_principal(&headers, &state).await?;
    let owns = sqlx::query("SELECT 1 FROM conversations WHERE id=$1 AND owner_id=$2")
        .bind(conversation_id)
        .bind(user.id)
        .fetch_optional(&state.db)
        .await
        .map_err(|_| {
            ApiError(
                StatusCode::INTERNAL_SERVER_ERROR,
                "workspace_store_unavailable",
            )
        })?;
    if owns.is_none() {
        return Err(ApiError(StatusCode::NOT_FOUND, "conversation_not_found"));
    }
    let rows = sqlx::query("SELECT id, role, content, created_at FROM messages WHERE conversation_id=$1 ORDER BY created_at ASC LIMIT 500")
        .bind(conversation_id).fetch_all(&state.db).await
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "workspace_store_unavailable"))?;
    let items: Vec<serde_json::Value> = rows.into_iter().map(|r| serde_json::json!({
        "id":r.get::<Uuid,_>("id"), "role":r.get::<String,_>("role"),
        "content":r.get::<String,_>("content"), "created_at":r.get::<chrono::DateTime<Utc>,_>("created_at")
    })).collect();
    Ok(Json(serde_json::json!({"items":items})))
}

async fn create_message(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(conversation_id): Path<Uuid>,
    Json(input): Json<CreateMessage>,
) -> ApiResult<(StatusCode, Json<serde_json::Value>)> {
    require_same_origin(&headers, &state)?;
    let user = fully_authenticated_principal(&headers, &state).await?;
    let content = input.content.trim();
    if content.is_empty() || content.chars().count() > MAX_MESSAGE_CHARS {
        return Err(ApiError(StatusCode::BAD_REQUEST, "message_length_invalid"));
    }
    let mut tx = state.db.begin().await.map_err(|_| {
        ApiError(
            StatusCode::INTERNAL_SERVER_ERROR,
            "workspace_store_unavailable",
        )
    })?;
    let owns = sqlx::query("SELECT 1 FROM conversations WHERE id=$1 AND owner_id=$2 FOR UPDATE")
        .bind(conversation_id)
        .bind(user.id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| {
            ApiError(
                StatusCode::INTERNAL_SERVER_ERROR,
                "workspace_store_unavailable",
            )
        })?;
    if owns.is_none() {
        return Err(ApiError(StatusCode::NOT_FOUND, "conversation_not_found"));
    }
    let message_id = Uuid::new_v4();
    sqlx::query("INSERT INTO messages (id, conversation_id, sender_id, role, content) VALUES ($1,$2,$3,'user',$4)")
        .bind(message_id).bind(conversation_id).bind(user.id).bind(content)
        .execute(&mut *tx).await.map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "message_persist_failed"))?;
    sqlx::query("UPDATE conversations SET updated_at=now() WHERE id=$1")
        .bind(conversation_id)
        .execute(&mut *tx)
        .await
        .map_err(|_| {
            ApiError(
                StatusCode::INTERNAL_SERVER_ERROR,
                "conversation_update_failed",
            )
        })?;
    tx.commit()
        .await
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "workspace_commit_failed"))?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({
            "message":{"id":message_id,"role":"user","content":content},
            "assistant":null,
            "assistant_status":"provider_not_configured"
        })),
    ))
}

async fn change_password(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<ChangePasswordInput>,
) -> ApiResult<Json<serde_json::Value>> {
    require_same_origin(&headers, &state)?;
    let user = principal(&headers, &state).await?;
    if input.new_password.chars().count() < 14 || input.new_password.len() > 1024 {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "new_password_policy_failed",
        ));
    }
    let encoded: String = sqlx::query_scalar("SELECT password_hash FROM users WHERE id=$1")
        .bind(user.id)
        .fetch_one(&state.db)
        .await
        .map_err(|_| {
            ApiError(
                StatusCode::INTERNAL_SERVER_ERROR,
                "identity_store_unavailable",
            )
        })?;
    let parsed = PasswordHash::new(&encoded)
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "identity_record_invalid"))?;
    if Argon2::default()
        .verify_password(input.current_password.as_bytes(), &parsed)
        .is_err()
    {
        return Err(ApiError(
            StatusCode::UNAUTHORIZED,
            "current_password_invalid",
        ));
    }
    let new_hash = password_hash(&input.new_password)
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "password_hash_failed"))?;
    let mut tx = state.db.begin().await.map_err(|_| {
        ApiError(
            StatusCode::INTERNAL_SERVER_ERROR,
            "identity_store_unavailable",
        )
    })?;
    sqlx::query(
        "UPDATE users SET password_hash=$1,must_change_password=false,updated_at=now() WHERE id=$2",
    )
    .bind(new_hash)
    .bind(user.id)
    .execute(&mut *tx)
    .await
    .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "password_update_failed"))?;
    let token = session_token(&headers)?;
    sqlx::query("UPDATE sessions SET revoked_at=now() WHERE user_id=$1 AND revoked_at IS NULL AND token_hash<>$2")
        .bind(user.id).bind(token_digest(&token)).execute(&mut *tx).await
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "session_revocation_failed"))?;
    audit_in_tx(
        &mut tx,
        Some(user.id),
        "identity.password.change",
        "user",
        Some(&user.id.to_string()),
        "allowed",
    )
    .await
    .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "audit_unavailable"))?;
    tx.commit().await.map_err(|_| {
        ApiError(
            StatusCode::INTERNAL_SERVER_ERROR,
            "identity_store_unavailable",
        )
    })?;
    Ok(Json(serde_json::json!({"ok":true})))
}

async fn admin_create_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<CreateUserInput>,
) -> ApiResult<(StatusCode, Json<serde_json::Value>)> {
    require_same_origin(&headers, &state)?;
    let actor = fully_authenticated_principal(&headers, &state).await?;
    require_owner(&actor)?;
    let email = input.email.trim().to_lowercase();
    let display_name = input.display_name.trim();
    if !valid_email(&email)
        || display_name.is_empty()
        || display_name.chars().count() > 120
        || !valid_managed_role(&input.role)
        || input.temporary_password.chars().count() < 14
        || input.temporary_password.len() > 1024
    {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "user_input_policy_failed",
        ));
    }
    let hash = password_hash(&input.temporary_password)
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "password_hash_failed"))?;
    let id = Uuid::new_v4();
    let mut tx = state
        .db
        .begin()
        .await
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "admin_store_unavailable"))?;
    let inserted = sqlx::query("INSERT INTO users (id,email,display_name,password_hash,role,status,must_change_password) VALUES ($1,$2,$3,$4,$5,'active',true) ON CONFLICT DO NOTHING")
        .bind(id).bind(&email).bind(display_name).bind(hash).bind(&input.role)
        .execute(&mut *tx).await
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "admin_store_unavailable"))?;
    if inserted.rows_affected() == 0 {
        return Err(ApiError(StatusCode::CONFLICT, "email_already_exists"));
    }
    audit_in_tx(
        &mut tx,
        Some(actor.id),
        "admin.user.create",
        "user",
        Some(&id.to_string()),
        "allowed",
    )
    .await
    .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "audit_unavailable"))?;
    tx.commit()
        .await
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "admin_store_unavailable"))?;
    Ok((
        StatusCode::CREATED,
        Json(
            serde_json::json!({"id":id,"email":email,"role":input.role,"status":"active","must_change_password":true}),
        ),
    ))
}

async fn admin_update_role(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(target_id): Path<Uuid>,
    Json(input): Json<UpdateRoleInput>,
) -> ApiResult<Json<serde_json::Value>> {
    require_same_origin(&headers, &state)?;
    let actor = fully_authenticated_principal(&headers, &state).await?;
    require_owner(&actor)?;
    if actor.id == target_id || !valid_managed_role(&input.role) {
        return Err(ApiError(StatusCode::BAD_REQUEST, "role_change_not_allowed"));
    }
    let mut tx = state
        .db
        .begin()
        .await
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "admin_store_unavailable"))?;
    let target = sqlx::query("SELECT role,status FROM users WHERE id=$1 FOR UPDATE")
        .bind(target_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "admin_store_unavailable"))?
        .ok_or(ApiError(StatusCode::NOT_FOUND, "user_not_found"))?;
    let old_role: String = target
        .try_get("role")
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "admin_record_invalid"))?;
    if old_role == "owner" {
        return Err(ApiError(StatusCode::FORBIDDEN, "owner_role_is_immutable"));
    }
    sqlx::query("UPDATE users SET role=$1,updated_at=now() WHERE id=$2")
        .bind(&input.role)
        .bind(target_id)
        .execute(&mut *tx)
        .await
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "admin_store_unavailable"))?;
    sqlx::query("UPDATE sessions SET revoked_at=now() WHERE user_id=$1 AND revoked_at IS NULL")
        .bind(target_id)
        .execute(&mut *tx)
        .await
        .map_err(|_| {
            ApiError(
                StatusCode::INTERNAL_SERVER_ERROR,
                "session_revocation_failed",
            )
        })?;
    audit_in_tx(
        &mut tx,
        Some(actor.id),
        "admin.user.role.change",
        "user",
        Some(&target_id.to_string()),
        "allowed",
    )
    .await
    .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "audit_unavailable"))?;
    tx.commit()
        .await
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "admin_store_unavailable"))?;
    Ok(Json(
        serde_json::json!({"ok":true,"id":target_id,"role":input.role}),
    ))
}

async fn admin_update_status(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(target_id): Path<Uuid>,
    Json(input): Json<UpdateStatusInput>,
) -> ApiResult<Json<serde_json::Value>> {
    require_same_origin(&headers, &state)?;
    let actor = fully_authenticated_principal(&headers, &state).await?;
    require_owner(&actor)?;
    if actor.id == target_id || !matches!(input.status.as_str(), "active" | "suspended") {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "status_change_not_allowed",
        ));
    }
    let mut tx = state
        .db
        .begin()
        .await
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "admin_store_unavailable"))?;
    let target = sqlx::query("SELECT role FROM users WHERE id=$1 FOR UPDATE")
        .bind(target_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "admin_store_unavailable"))?
        .ok_or(ApiError(StatusCode::NOT_FOUND, "user_not_found"))?;
    let target_role: String = target
        .try_get("role")
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "admin_record_invalid"))?;
    if target_role == "owner" {
        return Err(ApiError(StatusCode::FORBIDDEN, "owner_status_is_immutable"));
    }
    sqlx::query("UPDATE users SET status=$1,updated_at=now() WHERE id=$2")
        .bind(&input.status)
        .bind(target_id)
        .execute(&mut *tx)
        .await
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "admin_store_unavailable"))?;
    if input.status == "suspended" {
        sqlx::query("UPDATE sessions SET revoked_at=now() WHERE user_id=$1 AND revoked_at IS NULL")
            .bind(target_id)
            .execute(&mut *tx)
            .await
            .map_err(|_| {
                ApiError(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "session_revocation_failed",
                )
            })?;
    }
    audit_in_tx(
        &mut tx,
        Some(actor.id),
        "admin.user.status.change",
        "user",
        Some(&target_id.to_string()),
        "allowed",
    )
    .await
    .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "audit_unavailable"))?;
    tx.commit()
        .await
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "admin_store_unavailable"))?;
    Ok(Json(
        serde_json::json!({"ok":true,"id":target_id,"status":input.status}),
    ))
}

async fn admin_revoke_sessions(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(target_id): Path<Uuid>,
) -> ApiResult<Json<serde_json::Value>> {
    require_same_origin(&headers, &state)?;
    let actor = fully_authenticated_principal(&headers, &state).await?;
    require_owner(&actor)?;
    let mut tx = state
        .db
        .begin()
        .await
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "admin_store_unavailable"))?;
    let exists: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users WHERE id=$1 AND role<>'owner')")
            .bind(target_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "admin_store_unavailable"))?;
    if !exists {
        return Err(ApiError(StatusCode::NOT_FOUND, "managed_user_not_found"));
    }
    let result =
        sqlx::query("UPDATE sessions SET revoked_at=now() WHERE user_id=$1 AND revoked_at IS NULL")
            .bind(target_id)
            .execute(&mut *tx)
            .await
            .map_err(|_| {
                ApiError(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "session_revocation_failed",
                )
            })?;
    audit_in_tx(
        &mut tx,
        Some(actor.id),
        "admin.user.sessions.revoke",
        "user",
        Some(&target_id.to_string()),
        "allowed",
    )
    .await
    .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "audit_unavailable"))?;
    tx.commit()
        .await
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "admin_store_unavailable"))?;
    Ok(Json(
        serde_json::json!({"ok":true,"revoked_sessions":result.rows_affected()}),
    ))
}

fn is_read_only_command(command_id: &str) -> bool {
    matches!(
        command_id,
        "system.health.read"
            | "system.readiness.read"
            | "system.version.read"
            | "system.capabilities.read"
    )
}

async fn admin_ops_commands(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<serde_json::Value>> {
    let user = fully_authenticated_principal(&headers, &state).await?;
    require_admin(&user)?;
    let commands = [
        ("system.health.read", "Read API process liveness."),
        (
            "system.readiness.read",
            "Check the API database dependency.",
        ),
        (
            "system.version.read",
            "Read the compiled API package version.",
        ),
        (
            "system.capabilities.read",
            "Read the explicitly implemented API capability set.",
        ),
    ];
    let items: Vec<serde_json::Value> = commands
        .iter()
        .map(|(id, description)| {
            serde_json::json!({
                "id": id,
                "description": description,
                "execution_mode": "synchronous_read_only",
                "permission": "admin",
                "user_arguments": "none",
                "instrumentation": "implemented"
            })
        })
        .collect();
    let count = items.len();
    Ok(Json(serde_json::json!({
        "items": items,
        "count": count,
        "generated_at": Utc::now()
    })))
}

async fn admin_ops_command(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(command_id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let user = fully_authenticated_principal(&headers, &state).await?;
    require_admin(&user)?;
    if !is_read_only_command(&command_id) {
        return Err(ApiError(StatusCode::NOT_FOUND, "command_not_found"));
    }

    let started_at = Utc::now();
    let result = match command_id.as_str() {
        "system.health.read" => serde_json::json!({
            "status": "live",
            "source": "iroka-api-process"
        }),
        "system.readiness.read" => {
            let check = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                sqlx::query_scalar::<_, i32>("SELECT 1").fetch_one(&state.db),
            )
            .await;
            match check {
                Ok(Ok(1)) => serde_json::json!({
                    "status": "ready",
                    "dependency": "postgresql",
                    "check": "SELECT 1"
                }),
                Ok(Ok(_)) => {
                    return Err(ApiError(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "readiness_check_invalid",
                    ));
                }
                Ok(Err(_)) => {
                    return Err(ApiError(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "database_unavailable",
                    ));
                }
                Err(_) => {
                    return Err(ApiError(
                        StatusCode::GATEWAY_TIMEOUT,
                        "readiness_check_timed_out",
                    ));
                }
            }
        }
        "system.version.read" => serde_json::json!({
            "package": "iroka-api",
            "version": env!("CARGO_PKG_VERSION")
        }),
        "system.capabilities.read" => serde_json::json!({
            "implemented": [
                "authentication.session",
                "workspace.conversations",
                "admin.overview",
                "admin.users.read",
                "admin.users.manage",
                "admin.audit.read",
                "admin.ops.read_only_commands"
            ],
            "not_implemented": [
                "shell_execution",
                "sql_execution",
                "service_mutation",
                "provider_dispatch",
                "job_queue"
            ]
        }),
        _ => return Err(ApiError(StatusCode::NOT_FOUND, "command_not_found")),
    };

    let completed_at = Utc::now();
    audit(
        &state.db,
        Some(user.id),
        &format!("admin.command.{command_id}"),
        "system",
        Some(&command_id),
        "allowed",
    )
    .await
    .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "audit_unavailable"))?;

    Ok(Json(serde_json::json!({
        "command_id": command_id,
        "status": "completed",
        "execution_mode": "synchronous_read_only",
        "started_at": started_at,
        "completed_at": completed_at,
        "result": result
    })))
}

async fn admin_overview(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<serde_json::Value>> {
    let user = fully_authenticated_principal(&headers, &state).await?;
    require_admin(&user)?;
    let users: i64 = sqlx::query_scalar("SELECT count(*) FROM users")
        .fetch_one(&state.db)
        .await
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "admin_query_failed"))?;
    let active_sessions: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM sessions WHERE revoked_at IS NULL AND expires_at > now()",
    )
    .fetch_one(&state.db)
    .await
    .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "admin_query_failed"))?;
    let conversations: i64 = sqlx::query_scalar("SELECT count(*) FROM conversations")
        .fetch_one(&state.db)
        .await
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "admin_query_failed"))?;
    Ok(Json(
        serde_json::json!({"users":users,"active_sessions":active_sessions,"conversations":conversations}),
    ))
}

async fn admin_users(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<serde_json::Value>> {
    let user = fully_authenticated_principal(&headers, &state).await?;
    require_admin(&user)?;
    let rows = sqlx::query("SELECT id,email,display_name,role,status,must_change_password,created_at FROM users ORDER BY created_at DESC LIMIT 200")
        .fetch_all(&state.db).await.map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "admin_query_failed"))?;
    let items: Vec<serde_json::Value> = rows.into_iter().map(|r| serde_json::json!({
        "id":r.get::<Uuid,_>("id"), "email":r.get::<String,_>("email"),
        "display_name":r.get::<String,_>("display_name"), "role":r.get::<String,_>("role"),
        "status":r.get::<String,_>("status"), "must_change_password":r.get::<bool,_>("must_change_password"), "created_at":r.get::<chrono::DateTime<Utc>,_>("created_at")
    })).collect();
    audit(
        &state.db,
        Some(user.id),
        "admin.users.read",
        "users",
        None,
        "allowed",
    )
    .await
    .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "audit_unavailable"))?;
    Ok(Json(serde_json::json!({"items":items})))
}

async fn admin_audit(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<serde_json::Value>> {
    let user = fully_authenticated_principal(&headers, &state).await?;
    require_admin(&user)?;
    let rows = sqlx::query("SELECT id,actor_id,action,target_type,target_id,outcome,created_at FROM audit_events ORDER BY created_at DESC LIMIT 200")
        .fetch_all(&state.db).await.map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "admin_query_failed"))?;
    let items: Vec<serde_json::Value> = rows.into_iter().map(|r| serde_json::json!({
        "id":r.get::<Uuid,_>("id"), "actor_id":r.get::<Option<Uuid>,_>("actor_id"),
        "action":r.get::<String,_>("action"), "target_type":r.get::<String,_>("target_type"),
        "target_id":r.get::<Option<String>,_>("target_id"), "outcome":r.get::<String,_>("outcome"),
        "created_at":r.get::<chrono::DateTime<Utc>,_>("created_at")
    })).collect();
    Ok(Json(serde_json::json!({"items":items})))
}

async fn bootstrap_owner(db: &PgPool) -> Result<(), Box<dyn std::error::Error>> {
    let email = env::var("IROKA_BOOTSTRAP_ADMIN_EMAIL")?
        .trim()
        .to_lowercase();
    let password = env::var("IROKA_BOOTSTRAP_ADMIN_PASSWORD")?;
    if !valid_email(&email) || password.chars().count() < 14 || password.len() > 1024 {
        return Err(
            "valid bootstrap email required and password must be 14-1024 characters".into(),
        );
    }
    let existing: i64 = sqlx::query_scalar("SELECT count(*) FROM users WHERE role='owner'")
        .fetch_one(db)
        .await?;
    if existing > 0 {
        return Err("an owner already exists; refusing second bootstrap".into());
    }
    let salt = SaltString::generate(&mut OsRng);
    let hash = Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map_err(|error| std::io::Error::other(error.to_string()))?
        .to_string();
    let display = email.split('@').next().unwrap_or("IROKA Owner").to_owned();
    sqlx::query("INSERT INTO users (id,email,display_name,password_hash,role,status) VALUES ($1,$2,$3,$4,'owner','active')")
        .bind(Uuid::new_v4()).bind(email).bind(display).bind(hash).execute(db).await?;
    println!("IROKA owner account created. Remove bootstrap variables immediately.");
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            env::var("RUST_LOG").unwrap_or_else(|_| "iroka_api=info,tower_http=info".into()),
        )
        .init();

    let database_url = env::var("DATABASE_URL")?;
    let db = PgPoolOptions::new()
        .max_connections(10)
        .connect(&database_url)
        .await?;

    if env::args().any(|arg| arg == "--bootstrap-admin") {
        bootstrap_owner(&db).await?;
        return Ok(());
    }

    if env::var("IROKA_AUTO_MIGRATE").unwrap_or_default() == "true" {
        sqlx::migrate!("./migrations").run(&db).await?;
    }

    let public_origin = env::var("PUBLIC_ORIGIN")?;
    let is_production = env::var("IROKA_ENV").unwrap_or_default() == "production";
    if !public_origin.starts_with("https://") && is_production {
        return Err("PUBLIC_ORIGIN must use HTTPS in production".into());
    }
    let cookie_secure = if is_production {
        true
    } else {
        env::var("COOKIE_SECURE")
            .map(|v| v != "false")
            .unwrap_or(true)
    };
    let session_ttl_hours = env::var("SESSION_TTL_HOURS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(12_i64)
        .clamp(1, 24);
    let bind: SocketAddr = env::var("BIND_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:8787".into())
        .parse()?;

    let state = AppState {
        db,
        public_origin,
        cookie_secure,
        session_ttl_hours,
    };
    let app = Router::new()
        .route("/health/live", get(live))
        .route("/health/ready", get(ready))
        .route("/v1/auth/login", post(login))
        .route("/v1/auth/logout", post(logout))
        .route("/v1/auth/change-password", post(change_password))
        .route("/v1/me", get(me))
        .route(
            "/v1/conversations",
            get(list_conversations).post(create_conversation),
        )
        .route(
            "/v1/conversations/:id/messages",
            get(list_messages).post(create_message),
        )
        .route("/v1/admin/overview", get(admin_overview))
        .route("/v1/admin/users", get(admin_users).post(admin_create_user))
        .route("/v1/admin/users/:id/role", patch(admin_update_role))
        .route("/v1/admin/users/:id/status", patch(admin_update_status))
        .route(
            "/v1/admin/users/:id/sessions/revoke",
            post(admin_revoke_sessions),
        )
        .route("/v1/admin/audit", get(admin_audit))
        .route("/v1/admin/ops/commands", get(admin_ops_commands))
        .route("/v1/admin/ops/commands/:command_id", get(admin_ops_command))
        .layer(RequestBodyLimitLayer::new(64 * 1024))
        .layer(TraceLayer::new_for_http())
        .with_state(state);

    let listener = tokio::net::TcpListener::bind(bind).await?;
    tracing::info!(address = %bind, "IROKA API listening");
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_only_command_catalog_is_closed_and_rejects_arbitrary_ids() {
        for id in [
            "system.health.read",
            "system.readiness.read",
            "system.version.read",
            "system.capabilities.read",
        ] {
            assert!(is_read_only_command(id));
        }
        for id in [
            "shell.exec",
            "sql.query",
            "service.restart",
            "../etc/passwd",
            "",
        ] {
            assert!(!is_read_only_command(id));
        }
    }

    #[test]
    fn session_token_digest_is_fixed_length_and_not_plaintext() {
        let token = "test-session-token";
        let digest = token_digest(token);
        assert_eq!(digest.len(), 32);
        assert_ne!(digest, token.as_bytes());
        assert_eq!(email_digest("test@example.invalid").len(), 32);
        assert_ne!(
            email_digest("test@example.invalid"),
            b"test@example.invalid"
        );
    }

    #[test]
    fn generated_session_tokens_are_unique_and_url_safe() {
        let a = new_session_token();
        let b = new_session_token();
        assert_ne!(a, b);
        assert!(a
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'));
    }

    #[test]
    fn admin_roles_are_explicit() {
        let owner = Principal {
            id: Uuid::nil(),
            email: "owner".into(),
            display_name: "owner".into(),
            role: "owner".into(),
            must_change_password: false,
        };
        let admin = Principal {
            role: "admin".into(),
            ..owner.clone()
        };
        let user = Principal {
            role: "user".into(),
            ..owner
        };
        assert!(require_admin(&admin).is_ok());
        assert!(require_admin(&user).is_err());
        assert!(require_owner(&admin).is_err());
        assert!(require_owner(&Principal {
            role: "owner".into(),
            ..admin
        })
        .is_ok());
        assert!(valid_managed_role("admin"));
        assert!(valid_managed_role("user"));
        assert!(valid_managed_role("auditor"));
        assert!(!valid_managed_role("owner"));
        let forced = Principal {
            id: Uuid::nil(),
            email: "forced".into(),
            display_name: "forced".into(),
            role: "user".into(),
            must_change_password: true,
        };
        let ready = Principal {
            must_change_password: false,
            ..forced.clone()
        };
        assert_eq!(
            password_access(&forced),
            Err(StatusCode::PRECONDITION_REQUIRED)
        );
        assert_eq!(password_access(&ready), Ok(()));
        assert!(valid_email("owner@example.org"));
        assert!(!valid_email("not-an-email"));
    }

    #[tokio::test]
    async fn postgres_schema_and_conversation_owner_boundary() {
        let Ok(database_url) = std::env::var("DATABASE_URL") else {
            return;
        };
        let db = PgPoolOptions::new()
            .max_connections(2)
            .connect(&database_url)
            .await
            .unwrap();
        sqlx::migrate!("./migrations").run(&db).await.unwrap();

        let first = Uuid::new_v4();
        let second = Uuid::new_v4();
        for id in [first, second] {
            sqlx::query("INSERT INTO users (id,email,display_name,password_hash,role,status) VALUES ($1,$2,'test','test-hash','user','active')")
                .bind(id)
                .bind(format!("{id}@example.invalid"))
                .execute(&db)
                .await
                .unwrap();
        }
        let conversation = Uuid::new_v4();
        sqlx::query("INSERT INTO conversations (id,owner_id,title) VALUES ($1,$2,'private')")
            .bind(conversation)
            .bind(first)
            .execute(&db)
            .await
            .unwrap();

        let owner_can_read: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM conversations WHERE id=$1 AND owner_id=$2)",
        )
        .bind(conversation)
        .bind(first)
        .fetch_one(&db)
        .await
        .unwrap();
        let other_user_can_read: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM conversations WHERE id=$1 AND owner_id=$2)",
        )
        .bind(conversation)
        .bind(second)
        .fetch_one(&db)
        .await
        .unwrap();

        assert!(owner_can_read);
        assert!(!other_user_can_read);
        sqlx::query("DELETE FROM users WHERE id IN ($1,$2)")
            .bind(first)
            .bind(second)
            .execute(&db)
            .await
            .unwrap();
        db.close().await;
    }
}
