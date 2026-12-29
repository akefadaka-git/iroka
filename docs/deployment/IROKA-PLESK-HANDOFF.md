# IROKA Plesk Deployment Handoff

**Hostname:** `iroka.maalearna.com.et`  
**Target:** Existing ARNA Plesk host, with IROKA isolated as a separate application.  
**Status:** preparation only. This document does not authorize or perform production changes.

## Current artifact boundary

The current web foundation is a static site under `web/`. It can be hosted by an Apache-compatible document root after review. The sign-in, workspace, admin, status and developer routes are honest interface shells; they do not authenticate users or call a production API.

The Rust repository currently does not have a production web-server executable on `main`. A separate cognitive-runtime branch contains an Axum transport contract and local-only assistance route, but it is not a complete deployable application. Do not configure Plesk to proxy to a nonexistent binary or treat the current static web shell as a complete AI service.

## Required isolation

- Create a separate Plesk subscription/subdomain application context for `iroka.maalearna.com.et`; do not replace or reuse ARNA's document root.
- Use an IROKA-only Linux service account and file ownership.
- Keep IROKA environment files outside the document root and outside Git.
- Use an IROKA-only PostgreSQL database and separate dispatch/control identities where the accepted G0 deployment profile requires them.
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

## API service prerequisites (not yet met)

Before enabling an API reverse proxy, the release must include:

- A runnable production binary and pinned build toolchain/target.
- A reviewed production composition root connecting verified G01 identity, Kernel governance, G0 emergency stop, durable audit and the accepted G11 reader/anchor strategy.
- A versioned API contract with auth, session, profile, conversation, consent, admin and audit modules.
- Local-only provider policy unless trusted consent and provider selection are separately accepted.
- External providers, tools, autonomous effects and production memory writes disabled until their own gates pass.
- Server-side RBAC/ABAC checks on every protected endpoint; no client role or tenant claims accepted as authority.
- Bounded request sizes, concurrency, timeouts, rate limits, CSRF/CORS policy, security headers and structured redacted logs.
- Health and readiness endpoints that distinguish process liveness from dependency readiness.
- A dedicated service user, systemd unit or supported Plesk service mechanism, restart policy, resource limits and log rotation.
- Tested backup/restore, retention/deletion and incident recovery procedures.

## Operator verification checklist

- [ ] Correct hostname and certificate verified.
- [ ] IROKA document root is isolated from ARNA.
- [ ] IROKA Linux user and file permissions are isolated.
- [ ] Static website files reviewed and copied.
- [ ] HTTPS, redirects, headers and rewrite rules verified.
- [ ] API binary and runtime composition independently accepted.
- [ ] API bound to loopback and reverse proxy verified.
- [ ] IROKA-only database and least-privilege roles independently provisioned.
- [ ] Data/backup residency, key custody, recovery/rotation and legal retention accepted.
- [ ] Health checks, logs, backups and restore drill verified.
- [ ] Exact release SHA and checksums recorded before activation.

## Explicit stop conditions

Do not deploy or activate the API while the runnable binary/composition, G0/G11 operational acceptance, production role verification, data/backup residency, key custody, recovery/rotation, legal retention or infrastructure acceptance are unresolved. CI success is not production acceptance.

The Plesk operator owns DNS, vhost, certificate, service activation, database provisioning, migrations, backups and production changes. The repository work prepares reviewed source and release evidence only.
