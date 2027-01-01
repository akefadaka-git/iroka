# IROKA API service (W1)

A separately deployable Axum service for `https://iroka.maalearna.com.et`. It uses a dedicated IROKA MySQL 8.0.32 database and credentials; never reuse ARNA's database or credentials.

## W1 API contract

- Health: `GET /health/live`, `GET /health/ready`
- Identity: `POST /v1/auth/login`, `POST /v1/auth/logout`, `GET /v1/me`, `POST /v1/auth/change-password`
- Workspace: `GET|POST /v1/conversations`, `GET|POST /v1/conversations/:id/messages`
- Generative: `GET /v1/generative/status`, `POST /v1/generative/chat/stream` (SSE), `POST /v1/generative/requests/:id/cancel`
- Admin read: `GET /v1/admin/overview`, `GET /v1/admin/users`, `GET /v1/admin/audit`
- Owner-only writes: `POST /v1/admin/users`, `PATCH /v1/admin/users/:id/role`, `PATCH /v1/admin/users/:id/status`, `POST /v1/admin/users/:id/sessions/revoke`

Registration is closed. Bootstrap exactly one owner using the explicit one-time command. Admins may inspect the operational console; only the owner may provision accounts, change managed roles/statuses or revoke another user's sessions. The owner account itself cannot be modified through these endpoints. User roles are limited to `user`, `admin` and `auditor`; the owner role is not assignable through the console.

Owner-created accounts receive a temporary password chosen at creation. The API marks those accounts `must_change_password=true`, and the login flow directs them to replace it before opening the workspace. Password changes revoke the user's other active sessions. Temporary passwords must be at least 14 characters. Deliver temporary credentials to users through a separate secure channel; do not place them in tickets, email logs or chat.

Sessions use random opaque tokens; only SHA-256 token digests are stored. Cookies are HttpOnly, SameSite=Strict and Secure in production. Browser mutations require the configured exact Origin. API responses carry `Cache-Control: no-store` and security headers. Repeated failed sign-ins are throttled by a hashed email identifier; this does not replace edge/IP rate limiting and WAF protection.

Conversation records are persisted and owner-scoped. No model provider is invoked in W1; user messages are stored and the API returns `assistant: null` until a separately authorized provider adapter is implemented.

## Build and validation

Requires Rust stable and MySQL 8.0.32. From this directory:

```sh
cargo build --release
cargo test
cargo clippy --all-targets -- -D warnings
```

The GitHub Actions workflow verifies formatting, compilation, MySQL 8.0.32-backed migration/isolation tests, Clippy, frontend checks and a static Linux release build. CI uses a disposable MySQL 8.0.32 service; it is not production database acceptance. The release artifact must be tied to an exact reviewed source SHA.

## Database and migration controls

Use a dedicated IROKA database and a dedicated least-privilege runtime identity. The runtime needs only the permissions required by the reviewed schema and API; do not grant superuser, database-owner, broad catalog or unrelated ARNA privileges.

Set `IROKA_AUTO_MIGRATE=false` in production. The operator must inspect and apply the versioned SQL migrations as a separately authorized production change, with a tested backup and rollback/recovery plan. Migration 0002 adds first-login password state and uniqueness protections for normalized email and the single owner. Never run production migrations from a web request or application startup.

For production MySQL TLS, set `MYSQL_SSL_CA` to the provider's trusted CA certificate. The service forces SQLx `VerifyIdentity` mode, validating both the certificate chain and the database hostname. Do not disable TLS or use encryption without hostname verification. Keep the CA file and connection secret outside the web root, readable only by the service identity.

## Runtime environment

Required:
- `DATABASE_URL` — dedicated IROKA MySQL URL (`mysql://...:3306/...`). Production connections require verified TLS.
- `PUBLIC_ORIGIN=https://iroka.maalearna.com.et`
- `BIND_ADDR=127.0.0.1:8787`
- `IROKA_ENV=production`
- `IROKA_AUTO_MIGRATE=false`

Required in production:
- `MYSQL_SSL_CA=/etc/iroka/mysql-ca.pem` — trusted CA used for certificate and hostname verification.

Optional:
- `SESSION_TTL_HOURS=12` (clamped to 1–24)
- `RUST_LOG=iroka_api=info,tower_http=info`

The service environment file must be outside the document root, owned by root with the `iroka` group, and mode 0640 or stricter. Never commit real credentials or bootstrap values.

`/health/live` reports process liveness independently of database availability. `/health/ready` requires a live MySQL connection and all six W1 schema tables (`users`, `sessions`, `conversations`, `messages`, `audit_events`, `login_attempts`). The API uses a lazy MySQL pool and bounded five-second pool acquisition timeout so a database outage does not prevent the HTTP process from starting. Production `PUBLIC_ORIGIN` is pinned to `https://iroka.maalearna.com.et`.

## One-time owner bootstrap

Run only after the operator has separately reviewed and applied the schema migrations. Use a short-lived, root-owned environment file with mode 0600 containing `IROKA_BOOTSTRAP_ADMIN_EMAIL`, `IROKA_BOOTSTRAP_ADMIN_PASSWORD` and the dedicated `DATABASE_URL`. Execute the binary once with `--bootstrap-admin` under the restricted IROKA service identity, then securely remove the temporary file. The command refuses a second owner; the database also enforces a single-owner unique index. Do not place secrets in source control, the Plesk document root, logs or shell history. Do not create the owner in ARNA's database.

## Plesk handoff — hostname fixed

Target: `iroka.maalearna.com.et` on the existing ARNA Plesk host, as confirmed by the operator. This is a separate IROKA site and service; it must not replace or share ARNA's application root, database, credentials, sessions or secrets.

1. Confirm DNS A/AAAA records resolve to the Plesk host and Let's Encrypt issuance succeeds for this exact hostname.
2. Create the IROKA subdomain in Plesk with its own document root and HTTPS certificate. Keep the existing ARNA domains and vhosts unchanged.
3. Publish the contents of the repository `web/` directory to the IROKA document root. Keep `services/`, environment files, MySQL CA files, binaries and logs outside that root.
4. Build the API for the server's Linux architecture with a supported Rust toolchain. Place the resulting `iroka-api` binary under `/opt/iroka/api/`, owned by root and executable by the dedicated `iroka` service user.
5. Create a dedicated MySQL 8.0.32 database and runtime role for IROKA, with verified TLS and only the required grants. Do not reuse ARNA's database or user.
6. Review and apply `migrations/*.sql` under the approved operator process. Keep application auto-migration disabled.
7. Create `/etc/iroka/api.env` (root:iroka, mode 0640 or stricter) from the approved environment template. Keep the actual secret file outside all web roots.
8. Install the systemd unit example as `iroka-api.service`, enable/start it, and verify `127.0.0.1:8787/health/live` and `/health/ready`.
9. In the IROKA subdomain's Plesk Nginx Additional Directives, add the reverse-proxy rules in `deploy/plesk/nginx-iroka-api.conf`. Keep the API bound to loopback; do not open port 8787 to the Internet.
10. Verify sign-in, password-change, workspace owner isolation, admin-vs-owner authorization, audit visibility, HTTPS cookie flags and service restart behavior before opening access.
11. Create the first owner using the one-time bootstrap procedure. Remove bootstrap variables immediately afterward.

## Rollback and acceptance

Keep the previous static site contents and API binary available for rollback. Revert the IROKA subdomain document-root release and stop/disable only `iroka-api.service` if health checks fail; do not touch ARNA services. Database rollback must follow the separately reviewed backup/recovery procedure—do not blindly drop tables or reverse migrations.

This handoff is deployment preparation, not production acceptance. Before public activation require independent review of DB role grants, TLS CA/hostname validation, backup and data residency, retention/disposition, monitoring, WAF/rate limits, recovery, audit integrity and account lifecycle controls. No production migration, credential provisioning, owner bootstrap or Plesk change has been performed by this repository change.


**Database compatibility boundary:** this W1 schema baseline targets MySQL 8.0.32. It is not an in-place conversion of an existing PostgreSQL database. Do not point this release at a PostgreSQL instance or reuse PostgreSQL migration history; any existing data migration requires a separately designed, backed-up and validated conversion.


## A3.8.1 — ARNA Agent Registry (IROKA-owned identity)

The canonical agent identity is \`iroka.agent.arna-ai\`. Migration \`0003_agent_registry.sql\` creates it in \`DRAFT\` with policy version 1, no permissions, and provider execution hard-disabled. This migration does not activate the agent, bind an ARNA tenant, create a delegation, or enable model/provider execution.

IROKA owns the immutable agent identity, registry record, key metadata, lifecycle state, and append-only registry audit/outbox. ARNA remains authoritative for tenant binding, delegated scopes, approval decisions, business authorization, and its business audit. An IROKA registration or lifecycle record is not an ARNA business permission.

### Internal registry API

All routes are under \`/internal/v1/agent-registry\` and require an ARNA Ed25519-signed bearer assertion. The assertion must use \`iss=arna\`, \`sub=arna.agent.gateway\`, \`aud=iroka-agent-registry\`, a unique \`jti\`, and \`iat\`/\`exp\` with a lifetime no longer than 60 seconds. IROKA verifies the signature against \`ARNA_AGENT_REGISTRY_CLIENT_PUBLIC_KEY\` (32-byte lowercase or uppercase hex) and rejects replayed JTIs. Missing or invalid trust configuration fails closed.

- \`POST /agents\` — idempotently register only the canonical ARNA agent identity in \`DRAFT\`.
- \`GET /agents\` and \`GET /agents/{agent_id}\` — read registry metadata.
- \`PATCH /agents/{agent_id}\` — update display metadata and policy version while in \`DRAFT\` or \`REGISTERED\`.
- \`POST /agents/{agent_id}/register\` — \`DRAFT\` to \`REGISTERED\`.
- \`POST /agents/{agent_id}/request-approval\` — \`REGISTERED\` to \`PENDING_APPROVAL\`.
- \`POST /agents/{agent_id}/activate\` — requires an ARNA approval reference; \`PENDING_APPROVAL\` to \`ACTIVE\`.
- \`POST /agents/{agent_id}/suspend\`, \`/revoke\`, and \`/retire\` — guarded lifecycle transitions.
- \`GET /agents/{agent_id}/keys\` — public key metadata only.
- \`POST /agents/{agent_id}/keys/rotate\` — publishes a staged IROKA Ed25519 public key. The private key is read only from protected \`IROKA_AGENT_SIGNING_PRIVATE_KEY_NEXT\` and is never returned. The staged key ID must match \`IROKA_AGENT_SIGNING_KID_NEXT\`; the previous public key remains in a 24-hour overlap state.
- \`GET /agents/{agent_id}/audit\` — append-only registry audit events.

The client assertion public key is a trust anchor and must be provisioned by the operator through the protected runtime environment. Never place the ARNA private key, IROKA private signing key, or production credentials in Git, request bodies, or logs.

### ARNA delegation and IROKA access-token contract

IROKA accepts a signed, short-lived ARNA delegation snapshot and issues a short-lived IROKA-signed access token only when the agent is \`ACTIVE\`, the ARNA delegation is \`ACTIVE\`, and the requested scopes are an exact subset of the approved scope set.

- \`POST /agents/{agent_id}/delegations/{delegation_id}/sync\` — synchronize an ARNA-signed delegation snapshot, including pending, active, suspended, revoked or expired state.
- \`POST /agents/{agent_id}/delegations/{delegation_id}/token\` — synchronize the signed snapshot and issue a scoped access token. Request body: \`delegation_grant\` plus non-empty \`requested_scopes\`.
- Both endpoints also require the existing ARNA service assertion in the Authorization bearer header. The delegation grant is separately signed by ARNA; the service assertion alone cannot authorize a tenant delegation.

The delegation JWT header is \`alg=EdDSA\`, \`typ=JWT\`, and a configured \`kid\`. Its claims are \`iss=arna\`, \`sub=arna.ai.delegation\`, \`aud=iroka-agent-registry\`, \`jti\`, \`iat\`, \`nbf\`, \`exp\` (maximum 60 seconds), \`agent_id\`, \`delegation_id\`, \`delegation_version\`, \`tenant_id\`, \`enterprise_id\`, \`mode\`, \`actor_id\`, \`service_owner_id\`, \`status\`, \`scopes\`, \`scope_set_version\`, \`policy_version\`, \`purpose\`, \`approval_reference\`, \`approved_by\`, \`valid_from\`, and \`valid_until\`. The signed snapshot must bind one exact tenant and enterprise. Wildcard scopes are rejected. \`USER_DELEGATED\` requires an actor ID and forbids a service owner; \`AGENT_SERVICE\` requires a distinct service owner, forbids a human actor ID, and requires a bounded purpose and approval evidence. Active delegations require explicit approval reference and approver identity.

IROKA persists each accepted snapshot and its unique authority JTI. Delegation/tenant/mode/actor bindings are immutable; state changes require a strictly increasing delegation version, and scope changes require an increased scope-set version. Repeated fresh assertions of an unchanged version are allowed only when the complete authorization snapshot is identical. Stale, replayed, conflicting or malformed snapshots fail closed.

The issued JWT uses \`iss=https://iroka.maalearna.com.et\`, \`sub=iroka.agent.arna-ai\`, \`aud=arna-enterprise-api\`, and carries \`agent_id\`, \`tenant_id\`, \`enterprise_id\`, \`delegation_id\`, \`delegation_version\`, \`scope_version\`, \`policy_version\`, exact \`scopes\`, \`mode\`, optional \`actor_id\`, \`jti\`, \`iat\`, \`nbf\`, and \`exp\`. Its lifetime is at most five minutes and is further bounded by the delegation expiry. There is no refresh-token bypass. The signing key must match the currently active public key in the IROKA registry; private keys are never returned.

ARNA remains the business authorization decision point. Its API must validate IROKA's Ed25519 signature and key ID, exact issuer/audience/agent/tenant/enterprise/delegation bindings, token time bounds, policy/scope versions, and the current ARNA delegation status before authorizing each business request. ARNA must apply revocation within five seconds (including cache invalidation or a cache TTL no greater than five seconds); JWT expiry alone is not revocation. On suspension/revocation/expiry, IROKA records the newer signed state and marks its issued-token records revoked. If ARNA's authority cannot be verified, both sides fail closed.

**Integration boundary:** this IROKA change implements signed-snapshot ingestion and token issuance. The corresponding ARNA API delegation-request/approval endpoints and signed-grant producer are a separate ARNA repository implementation gate and are not claimed as delivered here. No tenant delegation is created or approved by IROKA.

### Runtime trust configuration

Add these values only to the protected service environment, never to Git or the web root:

- \`ARNA_DELEGATION_KID\` and \`ARNA_DELEGATION_PUBLIC_KEY\` — ARNA delegation-signing key ID and 32-byte Ed25519 public key in hex; separate from the ARNA client-assertion trust key.
- \`IROKA_AGENT_SIGNING_KID\` and \`IROKA_AGENT_SIGNING_PRIVATE_KEY\` — active IROKA token-signing key ID and 32-byte Ed25519 private key in hex. The derived public key must exactly match the active registry key. Token issuance fails closed if it does not.

Key rotation remains operator-controlled: stage a next key, use the protected rotation procedure, promote the matching private key into the active runtime secret, and retain the public-key overlap needed by ARNA validation. Do not commit actual keys or use sample keys in production.

### Database

Apply \`0003_agent_registry.sql\` and \`0004_agent_delegations_and_tokens.sql\` through the operator-controlled migration process after a backup and schema review. Do not enable \`IROKA_AUTO_MIGRATE\` in production. The delegation mirror and issued-token ledger are IROKA runtime records; ARNA remains authoritative for business delegation, scopes, approvals, and revocation.


## P1 — provider-neutral generative gateway

Configure only in the protected API environment: `MODEL_GATEWAY_BASE_URL` (HTTPS gateway base ending in `/v1`), `MODEL_GATEWAY_API_KEY`, and `MODEL_GATEWAY_MODEL`. The browser never receives the provider credential. Missing or invalid settings leave generation disabled and return `provider_not_configured`.

The streaming route requires an authenticated IROKA session and same-origin mutation, verifies conversation ownership, persists the user turn and request, streams deltas using SSE, saves partial/final assistant output, and records estimated token usage. `MODEL_GATEWAY_DAILY_TOKEN_LIMIT` defaults to 40,000 (bounded 1,000–1,000,000); requests are capped at 100 per user per UTC day, output at 2,048 tokens, and upstream calls time out after 120 seconds. Cancellation is authenticated and persisted; its live signal is process-local, so horizontal scaling requires shared cancellation coordination.

This is an OpenAI-compatible protocol adapter, not an OpenAI account integration. Migration `0005_generative_runtime.sql` is operator-applied; production auto-migration remains disabled. Model output is untrusted and cannot grant permissions or execute tools.


## P2 — Amharic-first text and document conversion

Authenticated endpoint: `POST /v1/conversions/amharic`. Local operations are `normalize` (Unicode NFC), `clean` (spacing and Ethiopic/Latin punctuation cleanup), `romanize` (explicit `iroka-phonetic-v1` scheme), and `analyze` (script/word/paragraph counts). AI-assisted `proofread` and `translate` use the protected model gateway and return only transformed text; review AI output before publication. Text is not persisted; the conversion ledger records operation, character counts and estimated token usage only. Per-user daily conversion calls are capped at 100; AI conversion tokens share the configured daily model-token limit.

The workspace Text Studio imports and exports plain-text `.txt` files (400 KB UI import limit; 100,000-character API limit). PDF/DOCX extraction, scanned-document OCR, layout-preserving export, and human-reviewed transliteration standards are not claimed by this phase. The romanization scheme is explicitly named IROKA Phonetic v1 and is not presented as a universal academic standard. Migration `0006_amharic_conversions.sql` is operator-applied; no production migration is run by this change.
