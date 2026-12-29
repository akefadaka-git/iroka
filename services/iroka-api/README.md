# IROKA API service (W1)

A separately deployable Axum service for `iroka.maalearna.com.et`. It uses a dedicated PostgreSQL database and identity, never ARNA's database or credentials.

## Current W1 contract

- Health: `GET /health/live`, `GET /health/ready`
- Identity: `POST /v1/auth/login`, `POST /v1/auth/logout`, `GET /v1/me`
- Workspace: `GET|POST /v1/conversations`, `GET|POST /v1/conversations/:id/messages`
- Admin (server-side role checked): `GET /v1/admin/overview`, `GET /v1/admin/users`, `GET /v1/admin/audit`

Registration is intentionally closed. Create the first owner through the explicit one-time bootstrap command. Sessions use random opaque tokens; only SHA-256 token digests are stored. Cookies are HttpOnly, SameSite=Strict and Secure by default. Mutating browser requests require the configured exact Origin.

Conversation records are persisted, tenant/owner-scoped and never returned to another user. No model provider is invoked in W1; user messages are stored and the API returns `assistant: null` until a separately authorized provider adapter is implemented.

## Build

Requires Rust stable and PostgreSQL 14+. From this directory:

```sh
cargo build --release
```

Set `DATABASE_URL` to a dedicated IROKA database connection. Do not reuse ARNA credentials. The service runs migrations at startup only when `IROKA_AUTO_MIGRATE=true`; keep this false in production and have the operator review/apply migrations separately.

Required runtime variables:
- `DATABASE_URL`
- `PUBLIC_ORIGIN=https://iroka.maalearna.com.et`
- `BIND_ADDR=127.0.0.1:8787`

Optional:
- `COOKIE_SECURE=true` (default)
- `SESSION_TTL_HOURS=12` (default)

One-time owner bootstrap (run locally/operationally with a dedicated DB identity):
```sh
IROKA_BOOTSTRAP_ADMIN_EMAIL=owner@example.invalid \
IROKA_BOOTSTRAP_ADMIN_PASSWORD='use-a-long-unique-secret' \
DATABASE_URL='postgres://...' cargo run --release -- --bootstrap-admin
```
The command refuses to create a second owner. Do not put bootstrap secrets in source control, Plesk web-root files, logs or shell history.

## Plesk topology

Serve the static `web/` directory from the domain document root. Run this API as a separate unprivileged systemd service bound only to loopback; configure Plesk's reverse proxy for `/v1/` and `/health/` to `http://127.0.0.1:8787`. Keep the service environment file outside the document root with mode 0600. Plesk remains the TLS termination point.

This is a W1 implementation candidate, not production acceptance. Before activation: review the migration and DB role grants, configure trusted proxy behavior, rate limiting/WAF, backups, retention, monitoring, recovery and security testing. Do not expose the API port publicly.
