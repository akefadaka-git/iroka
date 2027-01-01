# IROKA Mobile Command Centre — Product and Security Contract

**Status:** implementation charter; not a production capability claim  
**Frontend base:** PR #174 head `5e6f9403920e904fc6b9bf5c416d5be5821fba71`  
**Repository base:** `main` at `d6658a36fc974530692197fc29b959edac87b3ee`  
**Target:** `https://iroka.maalearna.com.et/admin`  
**Primary client:** mobile-first responsive web app / installable PWA  
**Runtime:** existing W1 Axum API, with new capability modules introduced only behind their own contracts and gates

## 1. Product objective

Provide the Owner with a secure, phone-first operational command centre to inspect IROKA, manage approved configuration, operate explicitly allowlisted maintenance actions, supervise agents, review learning proposals, and understand cognitive/runtime behavior from evidence.

This is an operations console for the IROKA system—not a generic server terminal, not a model chat pretending to be an admin tool, and not a way to bypass the Kernel.

The console must never show simulated health, fabricated model training progress, invented agents, synthetic activity, or placeholder cognitive scores as live facts. Missing telemetry is shown as **Not instrumented**, **Unavailable**, or **Not configured**.

## 2. Navigation and information architecture

Mobile bottom navigation (primary):
1. **Overview** — service state, readiness, alerts, last verified checks, system growth trend.
2. **Operations** — approved command catalog, queued/running jobs, dry-run preview, execution history.
3. **Cognition** — BRAIN task lifecycle, reasoning/evaluation traces, adapter status, bounded resource use, abstention/critique outcomes.
4. **Agents** — agent registry, create/edit/version/retire proposals, capability manifests, delegation scope, run history.
5. **Learning** — datasets/feedback sources, evaluation suites, candidate learning proposals, comparisons, approval and promotion gates.

Secondary navigation:
- **Models & adapters** — adapter registry, provider configuration state, version/capability compatibility, latency/error budgets.
- **Memory & knowledge** — memory classes WORKING / EPISODIC / DURABLE, provenance, retention, access review, correction and deletion workflows.
- **Governance** — identity, Owner approvals, policy decisions, emergency-stop state, capability grants, revocation.
- **Audit & observability** — append-only audit events, correlated traces, metrics, logs with redaction, incident timeline.
- **System settings** — safe operational configuration, feature gates, resource budgets, notification rules.
- **Release & evolution** — exact SHA, build provenance, release candidates, rollback readiness and change approvals.

Mobile layout requirements:
- Thumb-reachable primary actions; no desktop-only hover controls.
- Responsive tables become labeled cards; dense telemetry uses drill-down sheets.
- Persistent system-state strip shows environment, API connectivity, and last successful refresh.
- Every mutation has a review screen, explicit scope, risk, actor, reason, expected effect and idempotency key.
- Support dark/light themes, keyboard/screen-reader operation, reduced motion, offline read-only shell and clear stale-data timestamps.

## 3. Capability truth and phased enablement

### Available on the W1 contract (subject to deployed API readiness)
- Authentication and session lifecycle.
- Account identity via `GET /v1/me`.
- Conversation/workspace records.
- Admin overview, users and audit read endpoints.
- Owner-only account provisioning, role/status changes and session revocation.

### Not currently established by W1; keep visible as gated roadmap, not functional controls
- Arbitrary command execution or shell access.
- Model/provider invocation and model fine-tuning.
- Dataset ingestion or weight training.
- Agent creation/delegation/execution.
- Live cognitive traces, neural metrics, memory administration.
- Kernel/G0/G11/G12 protected configuration and policy activation.
- Production deployment, service restart, database migrations, key management.

Every screen must distinguish **implemented**, **available after server deployment**, **instrumentation required**, **governance blocked**, and **not implemented**.

## 4. Command centre: safe operational command model

Do not expose arbitrary shell, SQL, PHP, systemd, filesystem, or Plesk command text to a browser. Implement a typed, server-side command catalog with a fixed set of reviewed command IDs and schemas. The server maps IDs to fixed handlers; user input is data, never shell syntax.

Initial safe command candidates (read-only):
- `system.health.read`
- `system.readiness.read`
- `system.version.read`
- `system.capabilities.read`
- `system.queue.read`
- `system.metrics.read`
- `system.audit.read`
- `system.config.diff` (redacted)

Later commands, each separately reviewed and authorized:
- `service.restart.request` (Owner approval, maintenance window, health gate, bounded target allowlist)
- `config.change.propose` (schema-validated proposal; no direct environment-file editing)
- `backup.verify.request`
- `release.rollback.propose`
- `learning.evaluation.run`

Command lifecycle: draft → schema validation → authorization decision → optional Owner approval → queued → running → completed/failed/cancelled → immutable audit evidence. Include idempotency, deadline, cancellation, output size caps, concurrency quotas and per-command rate limits. Commands must be scoped to a named IROKA service/resource and cannot target ARNA or arbitrary hosts.

Never run a command merely because model output requested it. Never treat a command preview, plan or approval request as execution authority.

## 5. Agents: creation and lifecycle contract

Agent creation is a versioned proposal, not a free-form prompt that receives tools automatically. Each agent manifest must define:
- stable agent ID, display name, purpose and owner;
- pinned model adapter and supported contract/version;
- input/output schema and data classifications;
- allowed capabilities (default empty), explicit denied capabilities and resource limits;
- tenant/subject/resource scope, delegation ceiling and expiry;
- memory classes and retention policy (default no durable memory);
- evaluation suite, expected quality/safety thresholds and failure behavior;
- human approval requirements, audit event schema, kill/revoke control.

Lifecycle: draft → static validation → sandbox evaluation → security/policy review → Owner approval → staged activation → monitored operation → suspend/revoke/retire. Agents cannot create agents, expand their own capabilities, select arbitrary providers, or approve their own changes.

## 6. Training and governed learning

The UI must use precise language:
- **Evaluation** tests a model/adapter/agent against a frozen suite.
- **Feedback** records a human judgment with provenance and consent.
- **Learning proposal** packages candidate changes and measured deltas.
- **Fine-tuning/training** is unavailable until a real, isolated training pipeline, dataset governance, compute budget, model provenance, evaluation and rollback contract exists.

No direct in-place model-weight mutation. Training jobs require dataset lineage, purpose and consent, classification checks, PII handling, retention, deduplication, frozen train/validation/test splits, reproducible parameters, resource/time budgets, baseline comparison, safety regression tests, model artifact hashes and independent approval before promotion. Evaluation results cannot promote themselves.

## 7. Cognitive function and growth observability

Instrument events and metrics rather than inventing a single opaque "IQ" or brain-health score. Dashboard domains:
- BRAIN task counts by terminal outcome, queue age, deadline/cancellation and budget exhaustion.
- Adapter calls, provider state, latency distributions, failures and explicit not-configured states.
- Reasoning stages, plan/critique/abstention counts, evidence coverage and unresolved uncertainty.
- INGA circuit/evaluator version, cells/synapses evaluated, resource use and deterministic output provenance.
- Memory reads/writes by class, retention/deletion outcomes and authorization denials.
- Agent lifecycle counts, evaluation pass rates, policy denials and resource budgets.
- Governance decisions ALLOW / DENY / REQUIRE_APPROVAL / ESCALATE and emergency-stop transitions.
- Assurance: audit-chain continuity, checkpoint age, failed checks, vulnerabilities, test evidence and release provenance.

All charts require metric definition, source, time window, freshness, sample size and missing-data treatment. Distinguish product growth (users, active sessions, tasks, adoption) from cognitive capability quality (benchmark performance, groundedness, calibration, robustness, latency/cost). Never infer capability growth from raw usage volume.

## 8. Security and governance requirements

- All admin endpoints authenticate a verified session and enforce server-side Owner/admin/auditor permissions. Client-side route hiding is not authorization.
- Default deny; least privilege; step-up authentication for sensitive changes; session revocation and CSRF/Origin protection.
- Read access is separately scoped from mutation; auditor is read-only; no owner self-demotion/deletion via the admin API.
- Every mutation binds actor, target, capability, scope, reason, policy version, request ID, approval ID (if required), idempotency key and outcome.
- Append-only audit records; never log passwords, session tokens, API keys, private prompts, raw sensitive payloads or credential values.
- Secrets are never returned to the browser. Configuration views show presence, version and redacted diff only.
- Emergency stop must be obvious, guarded, audited and governed by existing G0/Kernel rules; the UI cannot clear or bypass it.
- No cross-project access to ARNA resources or shared credentials.
- Owner-only destructive actions require re-authentication, explicit target confirmation and separate approval when policy requires it.

## 9. API modules to design and implement in dependency order

Keep existing W1 endpoints backwards-compatible. Add versioned modules only after the corresponding backend authority exists:

1. `/v1/admin/ops/*` — command catalog, command requests, job status/output, read-only system telemetry.
2. `/v1/admin/observability/*` — metric catalog, time-series queries, traces, redacted logs and audit references.
3. `/v1/admin/cognitive/*` — task lifecycle and adapter/evaluator telemetry; no authority-bearing model output.
4. `/v1/admin/agents/*` — agent manifests, validation, evaluation, approvals, lifecycle and revocation.
5. `/v1/admin/learning/*` — dataset registry, lineage, evaluation runs, learning proposals and gated promotion.
6. `/v1/admin/config/*` — typed settings, proposal/diff/approval/apply/rollback lifecycle.

Each API route must have an OpenAPI contract, permission matrix, schema validation, bounded pagination/body/timeouts, negative authorization tests, audit assertions and exact-SHA CI.

### MCC-2 implementation note (initial read-only slice)

The first MCC-2 API slice exposes an authenticated, admin-only allowlist at
`GET /v1/admin/ops/commands` and synchronous read-only dispatch at
`GET /v1/admin/ops/commands/{command_id}`. The implemented IDs are
`system.health.read`, `system.readiness.read`, `system.version.read`, and
`system.capabilities.read`. Dispatch accepts no user-supplied command arguments,
rejects unknown IDs, bounds the database readiness probe to two seconds, and
writes an audit event for successful reads. This slice does not create queued
jobs, invoke providers, mutate services, or expose shell/SQL execution. Job
lifecycle and observability endpoints remain unimplemented until durable queue
and telemetry sources are available.

## 10. Delivery stages and exit gates

- **MCC-0 — Reconcile:** inspect PR #174 and W1 contracts, current Plesk deployment, route mapping, API health/readiness and exact-SHA workflows. Do not duplicate or supersede existing frontend work.
- **MCC-1 — Mobile console shell:** implement navigation, responsive dashboard, status freshness, route guards and real W1-backed admin views. No mock data.
- **MCC-2 — Operations and observability:** typed command catalog (read-only first), job lifecycle and metric/trace/log APIs with audit.
- **MCC-3 — Cognitive Studio:** expose existing BRAIN/INGA contracts and truthful instrumentation; do not claim training or provider execution.
- **MCC-4 — Agent Factory:** implement G07 agent manifests and lifecycle only after G02/G08/G09 delegation contracts are accepted.
- **MCC-5 — Learning Lab:** evaluation and feedback first; training only after G10 dataset/model governance and reproducible pipeline are accepted.
- **MCC-6 — Controlled activation:** independent security review, exact-SHA test evidence, deployment handoff, rollback plan and separate Owner release authorization.

For every stage record exact base/head SHA, changed paths, one-at-a-time workflow inventory, workflow/run IDs, job/test evidence, artifact checksums, blockers, and readiness. Passing CI does not establish production readiness.

## 11. Plesk deployment boundary

Target hostname: `iroka.maalearna.com.et`. The public site currently responds with the static welcome page. Public checks of `/health` and `/v1` returned the same static page, so reverse-proxy/API reachability is unverified. The existing deployment handoff specifies a separate IROKA document root, isolated service identity/database, loopback API listener and Plesk-managed HTTPS proxy.

Repository changes prepare source, API contracts and exact-SHA release artifacts only. The operator retains Plesk host changes, service activation, production database provisioning/migrations, secrets and Owner bootstrap. Do not perform production migrations, bootstrap, key provisioning or service activation from the web console.

## 12. Acceptance criteria

- A phone can navigate every console section without horizontal overflow or desktop-only interactions.
- All displayed operational state is backed by live API responses with timestamps and provenance; absent telemetry is explicit.
- Existing W1 user/role/session/audit behavior remains compatible and is tested.
- No browser endpoint accepts arbitrary shell, SQL, filesystem paths, executable names, or unbounded output.
- Every mutation is server-authorized, reviewable, idempotent where appropriate and audit-correlated.
- Agent and learning workflows cannot grant authority or silently change model weights.
- Emergency-stop, Owner approval, G0/G11 audit and Kernel boundaries cannot be bypassed.
- Exact-SHA frontend/API/security tests pass; Plesk route/proxy checks are performed against the actual host before activation.
