# IROKA Plesk Deployment Handoff

**Hostname:** `iroka.maalearna.com.et`  
**Target:** Existing ARNA Plesk host, with IROKA isolated as a separate application.  
**Status:** preparation only. This document does not authorize or perform production changes.

## Current artifact boundary

`main` contains a separately deployable Axum W1 API under `services/iroka-api/` and a static web client under `web/`. The W1 API implements account authentication, password change, owner-scoped conversations, owner/admin controls, audit reads and health endpoints. The web client calls the same-origin `/v1/` API routes.

This W1 service is an application identity/workspace API, **not** the full IROKA cognitive runtime, not the A3.8 Agent Registry, and not the ARNA enterprise Agent Gateway. Model-provider invocation remains disabled; a stored user message does not produce an AI response. The API source and Plesk configuration exist on `main`, but a successful build on a stacked, unmerged feature branch is not a `main` release artifact. Build and validate the exact reviewed release SHA before operator deployment.

## Required isolation

- Create a separate Plesk subscription/subdomain application context for `iroka.maalearna.com.et`; do not replace or reuse ARNA's document root.
- Use an IROKA-only Linux service account and file ownership.
- Keep IROKA environment files outside the document root and outside Git.
- Use a dedicated IROKA-only MySQL 8.0.32 database and runtime identity for the W1 API. Other IROKA subsystems retain their separately accepted database profiles; do not mix their schemas or credentials.
- Do not reuse ARNA database users, schema, secrets, session storage, uploads, logs or backup paths.
- Bind the Rust API only to loopback (for example `127.0.0.1:8787`) behind the Plesk-managed HTTPS reverse proxy.
- Never expose the API listener directly to the public network.
- Use only TLS-verified database connections with an explicit trust bundle and hostname verification.
- Keep production keys non-exportable where the approved key-custody design requires it; never put keys in Git, static assets, browser storage or the web root.

## Static web handoff (after operator approval)

1. Confirm the subdomain points to the intended Plesk virtual host and its certificate is valid.
2. Create an IROKA-only document root, separate from all ARNA roots.
3. Copy the contents of `web/` into that document root (not the entire repository).
4. Confirm Apache rewrite support is enabled for the provided `.htaccess`; otherwise configure equivalent rules in the vhost.
5. Confirm directory listing is disabled and response headers are present.
6. Test the welcome page and the explicit route shells over HTTPS.
7. Verify that the static files contain no secrets and that no production data is rendered.

## API service prerequisites (partially met)

The repository now contains the W1 API service, loopback systemd unit example, health endpoints, MySQL 8.0.32 environment template and Nginx reverse-proxy directives. Before enabling the API reverse proxy, the exact release must still satisfy:

- A runnable production binary built from the exact reviewed release SHA, with recorded toolchain, target and archive checksum.
- A dedicated MySQL 8.0.32 database with verified TLS (`VERIFY_IDENTITY`), CA trust, schema migrations and least-privilege grants.
- A reviewed production composition root connecting verified G01 identity, Kernel governance, G0 emergency stop, durable audit and the accepted G11 reader/anchor strategy.
- A versioned API contract with auth, session, profile, conversation, consent, admin and audit modules.
- Local-only provider policy unless trusted consent and provider selection are separately accepted.
- External providers, tools, autonomous effects and production memory writes disabled until their own gates pass.
- Server-side RBAC/ABAC checks on every protected endpoint; no client role or tenant claims accepted as authority.
- Bounded request sizes, concurrency, timeouts, rate limits, CSRF/CORS policy, security headers and structured redacted logs.
- Health and readiness endpoints that distinguish process liveness from dependency readiness; readiness must verify the complete W1 schema, not merely a successful `SELECT 1`.
- A dedicated service user, systemd unit or supported Plesk service mechanism, restart policy, resource limits and log rotation.
- Tested backup/restore, retention/deletion and incident recovery procedures.

## Operator verification checklist

- [ ] Correct hostname and certificate verified.
- [ ] IROKA document root is isolated from ARNA.
- [ ] IROKA Linux user and file permissions are isolated.
- [ ] Static website files reviewed and copied.
- [ ] HTTPS, redirects, headers and rewrite rules verified.
- [ ] Exact-SHA API binary and W1 runtime independently accepted.
- [ ] API bound to loopback and reverse proxy verified.
- [ ] IROKA-only MySQL 8.0.32 database and least-privilege runtime role independently provisioned.
- [ ] Data/backup residency, key custody, recovery/rotation and legal retention accepted.
- [ ] Health checks, logs, backups and restore drill verified.
- [ ] Exact release SHA and checksums recorded before activation.

## Explicit stop conditions

Do not deploy or activate the API while the runnable binary/composition, G0/G11 operational acceptance, production role verification, data/backup residency, key custody, recovery/rotation, legal retention or infrastructure acceptance are unresolved. CI success is not production acceptance.

The Plesk operator owns DNS, vhost, certificate, service activation, database provisioning, migrations, backups and production changes. The repository work prepares reviewed source and release evidence only.
