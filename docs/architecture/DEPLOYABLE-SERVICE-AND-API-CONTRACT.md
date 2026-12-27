# IROKA Deployable Service and API Contract

**Contract ID:** IROKA-A2-SVC-API-001  
**Status:** Proposed A2 implementation contract — architecture baseline accepted; implementation and security review pending  
**Date:** 2026-12-23  
**Applies to:** IROKA Kernel-backed network service boundary  
**Database provider:** Neon PostgreSQL (Owner-ratified intended provider)  
**Application host:** Unselected

## 1. Purpose and scope

This contract defines the minimum deployable service boundary required before application-host qualification. It turns the current Kernel library into a future network service without pretending that a runnable service, PostgreSQL adapter, production API, or deployment package already exists.

The first service is a **governed control-plane API**. It exposes deterministic authorization decisions and narrowly scoped synchronization/administrative integration points. It does not expose unrestricted agent execution, model-provider credentials, raw database access, trust-root mutation, or arbitrary tool invocation.

This document is an architecture and implementation contract. It does not authorize infrastructure provisioning, database changes, secrets, DNS, release, merge or deployment.

## 2. Repository baseline and implementation gap

At the reviewed `main` baseline:

- The Cargo workspace has one member, `crates/iroka-kernel`.
- `iroka-kernel` is a Rust library, not a binary/service target.
- The Kernel depends on `rusqlite` with bundled SQLite; no PostgreSQL driver/adapter is present.
- `SqliteSecurityStore` documents that it is for a single-node authority service and that multi-node deployments need a shared transactional adapter.
- `SqliteAuditSink` maintains a local append-only hash chain and explicitly requires externally anchored signed checkpoints for production assurance.
- The authorization service functions inspected are test-gated; production composition into a runnable network service is not yet complete.
- There is no checked-in HTTP listener, health endpoint, API schema, container image definition or host-specific deployment manifest.

Relevant main-branch source blob SHAs at review:
- `Cargo.toml`: `d64d3143b762589346fb19ee77e6f40d4af8c77c`
- `crates/iroka-kernel/Cargo.toml`: `6c507b54f48180f565d008bfb9c75cebdc3f178e`
- `src/security_store.rs`: `bc989b99fc923aa0320ba5d072db6060fae72f40`
- `src/audit_store.rs`: `8d0a976c0a6bf1616e3a72c558965fdf153a868d`
- `src/service.rs`: `20a978bbd5b7bf6e0eaf38d92a4e10c5c7ee9682`

These are evidence of the current baseline, not claims that the API or production adapters exist.

## 3. Deployment unit and process contract

### 3.1 Initial deployable unit

Implement one versioned Rust executable/service package, provisionally named `iroka-control-plane`, alongside the Kernel library. Keep the Kernel as a library and place HTTP transport, configuration parsing, telemetry and process lifecycle in a separate service crate or binary target.

The executable must:
- start deterministically from validated configuration;
- bind only to an explicitly configured interface and port;
- expose the versioned API and operational health endpoints;
- use bounded concurrency, request body sizes, timeouts and connection pools;
- support graceful shutdown, cancellation and in-flight request draining;
- emit structured logs, metrics and trace correlation without secrets or sensitive payload leakage;
- return non-zero on invalid configuration or failed critical initialization;
- never silently fall back from a failed shared PostgreSQL store to a local SQLite authority store.

### 3.2 Runtime and packaging

- Language: Rust, matching the existing workspace.
- Transport: HTTPS REST/JSON for the initial external service contract. The HTTP framework and async runtime remain implementation choices to be evaluated against the workspace MSRV and dependency policy.
- Packaging: reproducible OCI container image is the portable qualification target; no provider-specific buildpack or deployment configuration is mandated.
- Process model: one foreground process; no daemonization.
- Filesystem: root filesystem treated as ephemeral and read-only where practical. Writable paths must be explicit and limited to temporary files or separately approved local state.
- Shared mutable service state must not depend on a local SQLite file or attached volume when more than one service instance may run.
- No host, region, cluster, volume, bucket or DNS choice is made by this contract.

### 3.3 Configuration contract

Configuration is supplied by environment or mounted secret/config files, validated at startup, and never logged. Required logical settings:

- `IROKA_ENVIRONMENT`: environment identifier; no implicit production default.
- `IROKA_LISTEN_ADDRESS`, `IROKA_LISTEN_PORT`: explicit bind settings.
- `IROKA_PUBLIC_BASE_URL`: canonical externally advertised URL where needed.
- `IROKA_DATABASE_URL`: runtime-role PostgreSQL connection; secret value only from an approved secret manager.
- `IROKA_DATABASE_TLS_MODE`: production requires certificate and hostname verification; insecure modes prohibited.
- `IROKA_DATABASE_POOL_MAX`, `IROKA_DATABASE_CONNECT_TIMEOUT_MS`, `IROKA_DATABASE_ACQUIRE_TIMEOUT_MS`: bounded pool controls.
- `IROKA_TRUST_BUNDLE_SOURCE` and verification-root references: identifiers/paths only; private signing material is not embedded in the image.
- `IROKA_AUDIT_CHECKPOINT_SINK`: configured independent checkpoint destination/reference; actual provider remains unselected.
- `IROKA_LOG_LEVEL`, `IROKA_OTEL_EXPORTER`: telemetry configuration with secret-safe handling.
- `IROKA_ALLOWED_ORIGINS`: explicit browser origins only if browser clients are introduced.

Startup must reject missing production-critical settings, invalid TLS verification, unsafe wildcard CORS, weak filesystem permissions where local state is enabled, and inconsistent database role/configuration. Secret values must never appear in error messages, diagnostics or telemetry.

## 4. API conventions

- Base path: `/api/v1`.
- Media type: `application/json`; request and response schemas are versioned.
- Timestamps: RFC 3339 UTC.
- Identifiers: opaque, non-sequential externally; no database primary keys exposed.
- Correlation: accept or generate a bounded `X-Correlation-ID`; return it on every response.
- Idempotency: mutating requests require `Idempotency-Key`; scope uniqueness by authenticated principal and operation; same key/same canonical payload returns the original outcome, same key/different payload returns conflict.
- Pagination: opaque cursor tokens; enforce bounded page size.
- Unknown fields: reject on security-sensitive commands unless the versioned schema explicitly permits extension fields.
- Errors: stable machine-readable `code`, safe `message`, `correlation_id`; never include stack traces, SQL, credentials, internal paths or policy secrets.
- API evolution: additive compatible changes within v1; breaking changes require a new major path and migration window.

## 5. Initial endpoint contract

### 5.1 Operational endpoints

| Method/path | Purpose | Authentication | Response |
|---|---|---|---|
| `GET /health/live` | Process liveness only | Platform/internal network policy | 200 when process event loop is responsive |
| `GET /health/ready` | Readiness of critical dependencies | Platform/internal network policy | 200 only when required configuration, trust state and shared store are usable; otherwise 503 |
| `GET /version` | Build/version metadata | Internal or public policy to be finalized | Version, commit SHA, API version; no secrets or topology |

Health endpoints must not disclose database hostnames, branch names, role names, schema names, credentials, trust-root details or tenant data. Liveness must not fail merely because Neon is temporarily unreachable; readiness must fail when the service cannot safely authorize protected work.

### 5.2 Authorization decision endpoint

**`POST /api/v1/authorization/decisions`**

Purpose: request a deterministic Kernel decision for a single bounded operation. A response of ALLOW is a decision only; it is not an execution grant and must never itself trigger a side effect.

Required request fields:
- `subject_assertion`: G01-verifiable signed identity assertion or reference to a previously verified short-lived service principal.
- `subject`: asserted subject identifier; must match the verified principal.
- `capability`: registered capability identifier.
- `resource`: canonical resource identifier.
- `scope`: typed, bounded scope object for the capability.
- `context`: typed policy inputs with classification and provenance; no arbitrary executable content.
- `policy_version`: expected policy version or explicit server-selected policy mode.
- `approval_evidence`: optional signed Owner approval evidence when policy requires it.
- `request_id`: caller-generated stable operation identifier.

Response fields:
- `decision_id`: opaque decision identifier.
- `decision`: exactly one of `ALLOW`, `DENY`, `REQUIRE_APPROVAL`, `ESCALATE`.
- `reason_code`: stable non-sensitive reason code.
- `policy_version`: exact policy version used.
- `subject`, `capability`, `resource`: canonical decision binding.
- `issued_at`, `expires_at`: decision evidence validity bounds.
- `audit_event_id`: durable audit correlation identifier.
- `correlation_id`: request trace identifier.

Security requirements:
- Verify identity, audience, issuer, signature, expiry, revocation and subject binding before policy evaluation.
- Resolve policy deterministically; models and agents cannot supply the final decision.
- If approval is required, verify its exact scope and consume it atomically in the authoritative shared store. Duplicate/replayed consumption must not authorize a second operation.
- Record every decision, including denials and failures, in the authoritative audit path before returning a success response.
- If identity, revocation, policy, approval, shared store or mandatory audit evidence is unavailable/indeterminate, protected authorization fails closed. Return a safe error or non-ALLOW decision; never synthesize ALLOW.
- Never accept caller-supplied tenant context as authority. Derive tenant and principal context from verified identity and policy.
- Do not expose internal signing keys, raw trust records or unrestricted policy internals.

### 5.3 Execution boundary

There is deliberately no generic `POST /execute`, shell, SQL, tool-call or model-proxy endpoint in this first contract.

A later G09 execution service must separately:
1. verify the signed decision evidence and exact subject/capability/resource/scope binding;
2. verify decision expiry and current revocation/emergency-stop state;
3. exchange it for a narrowly scoped, short-lived, single-use execution grant;
4. enforce idempotency and record the effect/result;
5. append correlated audit evidence.

A Kernel ALLOW response alone is never sufficient authority to execute.

### 5.4 Offline synchronization endpoint (later gated capability)

**`POST /api/v1/sync/operations`** is reserved for a later implementation stage and is not enabled in the first deployable service until a domain-specific operation schema is approved.

The eventual contract requires:
- stable operation UUID, device identity, tenant derived from verified principal, schema version, creation time, causal/version metadata and payload digest;
- bounded batch size and payload size;
- server-side deduplication by principal/device/operation ID;
- explicit per-operation outcomes: accepted, rejected, conflict, retryable;
- deterministic conflict rules; no last-write-wins for identity, governance, trust, revocation, approval or audit data;
- replay-safe retries and a queryable status for ambiguous commit outcomes;
- provenance-preserving audit trail.

Local drafts and device-only state remain local unless a specific data class is approved for synchronization. No blanket SQLite-to-PostgreSQL replication is permitted.

## 6. Persistence contract — accepted A2 baseline

The Owner instruction closes acceptance of the proposed persistence ownership model as the architecture baseline. The detailed implementation still requires schema, adapter, threat-model and test review.

| Data class | Canonical authority | Permitted local SQLite role |
|---|---|---|
| Device-local drafts, working state and cache | Local device | Primary local store |
| Shared tenant/account/organization/cross-device records | Neon PostgreSQL | Bounded cache; never an independent writer |
| Shared trust registry, revocations, monotonic trust-bundle version and approval-consumption receipts | Neon PostgreSQL for multi-node/shared authority | Cache/replica only; SQLite authority only in an explicitly single-node deployment profile |
| Shared audit/event ledger | Neon PostgreSQL, with independent signed checkpoint anchoring and immutable export/backup | Offline append buffer only under a defined replay/reconciliation protocol |
| Original files and large artifacts | Object-storage abstraction; provider not selected | Encrypted local staging/cache |
| Search indexes, embeddings and derived caches | Rebuildable derived store | Cache only |

### 6.1 Invariants accepted

1. One canonical writer per authoritative record class. No concurrent independent SQLite and PostgreSQL writers.
2. Local offline mutations use a transactional outbox, stable operation IDs, deduplication and explicit accepted/rejected/conflict outcomes.
3. Last-write-wins is prohibited for identity, governance, trust, revocation, approval and audit records.
4. Shared approval verify-and-consume, revocation checks and monotonic trust-version updates are atomic in the canonical store.
5. A stale replica cannot authorize protected work.
6. Tenant scope derives from verified identity/policy context and is enforced in every query/transaction; RLS or an equivalently tested isolation layer is required.
7. Shared audit ordering, uniqueness, replay controls and external signed checkpoint anchoring are required. A local hash chain alone is not a claim of external tamper resistance.
8. Unavailable shared storage, uncertain commit outcome, failed mandatory audit append or indeterminate security state cannot result in implicit ALLOW.
9. PostgreSQL and local SQLite have separate backup, restore and recovery tests; restores preserve monotonic security state and audit evidence.
10. Local SQLite database, WAL/SHM files, parent directories and backups receive encryption and restrictive permissions appropriate to the device threat model.

### 6.2 Implementation choices deliberately left open

- PostgreSQL Rust driver and async runtime.
- Pool sizing, transaction isolation and statement timeout values.
- Schema and table layout, tenant RLS policies and indexes.
- Migration tool, migration locking and expand/contract sequencing.
- Outbox schema, replay retention and conflict-resolution workflows.
- Audit checkpoint signing/anchoring provider and immutable export destination.
- Object-storage provider, region, retention and encryption-key custody.

These are implementation design decisions; they do not reopen the ratified provider or persistence ownership principles. No SQL or migration is authorized by this contract.

## 7. Security, privacy and tenant isolation

- External API traffic uses TLS with certificate validation. Service-to-service paths must use workload identity and mutually authenticated transport where supported.
- Application-layer identity assertions must be verified by G01; transport authentication does not replace IROKA identity/authorization.
- Separate runtime, migration, read-only assurance and administrative database identities. Runtime has no DDL, role-management or owner privileges.
- Database credentials are delivered by an approved secret manager; no credentials in source, image, logs, CI output or chat.
- Tenant identity is never trusted from a request body alone. Query and transaction boundaries enforce tenant isolation; cross-tenant negative tests are mandatory.
- Minimize retained payloads. Audit stores decision metadata and digests/references rather than copying sensitive request bodies by default.
- Define retention, export, deletion, legal hold and data-subject workflows per classification before enabling each data class.
- Rate-limit by authenticated principal, tenant, capability and source; enforce request/body/concurrency quotas.
- Protect against replay, request smuggling, oversized payloads, SSRF, injection, confused-deputy and cross-tenant object-reference attacks.
- Emergency stop, key revocation and policy rollback must be available through separately governed administrative flows; no public endpoint mutates trust roots.

## 8. Failure and consistency semantics

| Failure | Required behavior |
|---|---|
| Neon unavailable or connection pool exhausted | Readiness 503; protected authorization fails closed; no local SQLite authority fallback in shared mode |
| Commit result ambiguous due to connection loss | Query by idempotency/operation ID before retry; never blindly repeat a protected side effect |
| Revocation/trust state stale or unavailable | Protected authorization denied/escalated; no stale-cache ALLOW |
| Audit append/checkpoint requirement fails | Do not return successful authorization for protected action |
| Duplicate approval or sync operation | Return original idempotent result or explicit replay rejection |
| Tenant context missing/mismatched | Reject before data access |
| Graceful shutdown | Stop accepting new requests, drain bounded in-flight requests, close pools cleanly |

## 9. Observability and operational contract

Required:
- structured JSON logs with correlation and trace IDs;
- metrics for request count/latency/error, authorization decision distribution, pool saturation, DB latency, audit append latency/failures, sync backlog and readiness;
- distributed traces across API, Kernel, database and future G09 execution boundaries;
- no raw secrets, credentials, approval payloads, private keys or sensitive user content in telemetry;
- alerts for authorization/audit failure, revocation lag, trust-version rollback attempts, pool saturation, repeated readiness failure and abnormal denial spikes;
- build metadata with exact commit SHA and dependency/SBOM evidence;
- documented incident response, key rotation, backup/restore and rollback/forward-fix runbooks.

## 10. Minimum acceptance test matrix before host qualification

| Gate | Required proof |
|---|---|
| Service lifecycle | clean startup, invalid-config rejection, liveness/readiness, graceful shutdown |
| Identity | signature, issuer, audience, expiry, revocation and subject-mismatch tests |
| Authorization | deterministic policy outcomes; no model-controlled ALLOW; emergency-stop behavior |
| Approval atomicity | concurrent consume race permits at most one successful consumption |
| Replay/idempotency | same key/same payload stable result; same key/different payload conflict; duplicate operation cannot repeat effect |
| Tenant isolation | positive same-tenant access and systematic cross-tenant denial across every data operation |
| Audit | append ordering, unique IDs, chain/checkpoint verification, tamper detection and failure-closed behavior |
| PostgreSQL | TLS verification, role privilege tests, transaction isolation, connection loss, pool exhaustion, migration compatibility |
| Sync | offline queue replay, deduplication, conflict and retry outcomes; forbidden classes cannot last-write-win |
| Recovery | Neon backup/PITR restore rehearsal; local SQLite backup/restore; monotonic trust/audit continuity |
| Security | dependency audit, threat-model review, fuzz/property tests for parsers and request schemas |
| Reproducibility | exact-SHA CI, non-zero tests, SBOM and build artifact checksums |

No host comparison receives a measured score until the service passes the applicable workload, security, persistence and recovery gates and a candidate region can be measured against the chosen Neon region.

## 11. Host qualification inputs (not yet supplied)

The following must be established before host scoring:
- workload profile: expected average/peak requests per second, concurrency, payload size, background job needs and storage growth;
- service availability target, maintenance window, RTO and RPO;
- Neon region, compute/branch topology and tested connection endpoint;
- measured RTT, packet loss, throughput and failure behavior from candidate compute regions to Neon;
- jurisdiction, data residency, cross-border transfer, subprocessors and backup locations approved by qualified review;
- monthly and peak budget including compute, egress, storage, logs, backup, support and taxes;
- support/operations ownership, incident response and provider exit requirements.

No host provider or region is selected by this contract.

## 12. Decision and status

| Item | Status |
|---|---|
| Neon PostgreSQL intended provider | Owner-ratified |
| Persistence ownership and consistency baseline | **ACCEPTED as A2 architecture baseline** |
| PostgreSQL adapter/driver/schema/migrations | Not implemented; design gates open |
| Service process/API contract | Defined here; implementation pending |
| API framework/runtime | Unselected |
| Object-storage provider | Unselected |
| Application host and region | **OPEN — intentionally unselected** |
| Host scoring | **BLOCKED until acceptance tests and measurements exist** |
| Production provisioning, migration and deployment | Not authorized |

This acceptance closes the architecture-level persistence decision. It does not claim production readiness, complete security review, authorize code implementation beyond this contract, or authorize any infrastructure or data-plane change. The next implementation stage must produce the service binary, API schema, PostgreSQL adapter and exact-SHA test evidence before host qualification begins.
