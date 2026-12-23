# INGA → BRAIN Integration — D4 BRAIN Integration Specification

- **Contract ID:** `iroka.brain.inga-integration`
- **Design revision:** `0.2.0`
- **Status:** OWNER-ACCEPTED design baseline; design only; no implementation authorization
- **Parent:** D1 `iroka.brain.neural-model-adapter` v`1.0.0`; D2 `iroka.g05.memory` v`1.0.0`; D3 G10 `g10.evaluation-record` v`1.0.0` / D3 design v`0.2.0`
- **Repository:** `akefadaka-git/iroka`
- **Branch:** `docs/inga-g05-g10-integration-design`
- **Prior D4:** `INGA-BRAIN-D4-BRAIN-INTEGRATION-SPECIFICATION-v0.1.0.md`, commit `19215a6ad1077000b2463a4d8e3f120592b1eeca`
- **Design baseline before this revision:** `19215a6ad1077000b2463a4d8e3f120592b1eeca`
- **BRAIN source inspected:** `crates/iroka-brain/src/lib.rs`, BRAIN PR #27 verified source line, commit `5c551a7ab023b05adf98022903cdc0ea8640ae02`
- **INGA baseline:** `docs/inga/INGA-IMPLEMENTATION-BASELINE-v1.1.0.md`, blob `892b497bb386806ec4d049e1253c90730cf9a0a4`, read at design baseline `d209b5e48bd1819339f2bfe59400c980cadf4062`

## 1. Purpose, status and decision boundary

D4 specifies how BRAIN registers, negotiates, invokes, supervises and observes a versioned INGA neural ModelAdapter. This revision reconciles D4 v0.1.0 against the accepted D1 adapter contract, the Owner-approved IGACMS/G01–G02 authority boundaries, the G01/G02 Kernel composition evidence, the G02 signed-policy lifecycle, and the G11 audit/checkpoint design.

This remains a design artifact. It does not authorize source implementation, dependency changes, runtime activation, provider/network access, persistence, migrations, workflow changes, merge, release, deployment, production key provisioning or production trust activation. D5 implementation authorization remains a separate explicit Owner gate.

The governing sequence remains:

`intelligence proposes → governance decides → authorization permits → execution acts → assurance verifies`.

Neural output, adapter completion, BRAIN critique, G10 evaluation pass, or CI success is not an authorization, approval, release decision or execution grant.

## 2. Authoritative source reconciliation

### 2.1 Controlling design and domain sources

| Source | Authority established | D4 consequence |
|---|---|---|
| D1 accepted contract `iroka.brain.neural-model-adapter` v`1.0.0` (Owner-accepted design baseline, 2026-12-23) | Version negotiation; typed request/result; validation/execution separation; immutable validated input; bounded execution; provenance; resource accounting; structured failures; exact adapter/INGA build and circuit identity pinning | D4 composes this contract; it does not redefine it. Unsupported major versions reject; no silent fallback. |
| IGACMS v1.0.0 A2 Owner-approved baseline, commit `a709fc473b23494839417449e34bebf4cb8be77a` | Twelve chromosome ownership; identity/authority/authorization/execution separation; G01 identity, G02 governance, G03 cognition, G11 assurance, G12 evolution | BRAIN/INGA cannot create parallel authority or promote inference into proof/permission. |
| IGACMS A2 Owner approval record, commit `a709fc473b23494839417449e34bebf4cb8be77a` | D01–D14 approved; D14 expressly withholds implementation absent separate Owner authorization | D4 acceptance cannot be interpreted as D5 implementation authorization. |
| G01–G02 Kernel Authority Boundary, commit `d5d88b1deb6c28b081045508325572abbe96929a` | G01 authenticates principals and resolves current tenant/membership context; G02 owns Owner authority, governance policy, approvals, signed policy lifecycle and emergency stop; G11 owns durable audit; G09 revalidates before effects | Use opaque G01-verified principal and server-resolved tenant context; G02 policy is not a BRAIN-owned policy; G11 decision audit is not optional when required. |
| G01→tenant→G02→G11 composition, `crates/iroka-kernel/src/composition.rs`, commit `d5d519ee8b29e9cf8c618b3b357825e7740fe86a` | Credential verification, tenant membership resolution, active G02 policy/Owner approval, then G11 decision append; audit failure does not yield positive authorization | This is current composition evidence, not a new BRAIN API contract. G09 must independently revalidate before protected effects. |
| G02 signed policy lifecycle, `crates/iroka-kernel/src/policy_lifecycle.rs`, commit `7e925e49383864944ecad3eea7b790e3f3bc031d` | Owner-signed, JCS/domain-separated, versioned/epoch-bound policy snapshots; pending state is not active until G11 confirmation; rollback/revocation/expiry fail closed | No BRAIN policy cache or locally fabricated G02 approval. Current implementation describes a global active policy for its Kernel store, not tenant-specific policy partitioning. |
| G05 G01/G02/G11 integration amendment, `IROKA-G05-INT-001` v`0.1.0`, commit `0e8009bee94b321211636656448837a0636232fd` | Owner-approved D1–D6: G01 reviewer proof, G02 organization authority, exact-tuple one-time authorization, separate versioned lifecycle event family, fail-closed consistency, content-free audit; canonical organization-authority provider remains unidentified | These rules govern memory/reviewer workflows. They do not create an organization reviewer API for BRAIN. G05 operations stay behind G05. |
| G11/K-04 audit integrity design, `IROKA-G11-K04-DESIGN-001`, exact branch-head commit `40688709c62303c75c03f5aad54e827157c14a86` (`architecture/k04-independent-audit-checkpoints`) | G11 decision AuditEvent is distinct from future lifecycle event families; local SQLite chain is not independent external anchoring; witness and checkpoint controls have separate gates | BRAIN telemetry is not G11 audit. D4 cannot invent or overload G11 event schemas. |
| G11 K-04 Owner decisions, `IROKA-G11-K04-OWNER-DECISIONS-001`, exact commit `40688709c62303c75c03f5aad54e827157c14a86` | OD01 three independent witnesses/two-of-three quorum; OD03 dual triggers but no numeric defaults; OD04 high-risk operations block if quorum stale/unconfigured; OD05 synchronous local append, asynchronous remote anchoring, no emergency override; OD08 one opaque stream for pilot; OD11 retention/jurisdiction unresolved | No per-task external checkpoint assumption, multi-tenant stream or numeric freshness/retention default is introduced by D4. |

### 2.2 Binding authority interpretation

- **G01** authenticates the principal, verifies credentials/trust state, and owns the verified principal. The G01 tenant resolver binds a requested tenant selector to current server-side membership and returns an opaque `TenantContext`. Caller-supplied subject, tenant, role, membership version, credential status or reviewer claim is never proof.
- **G02** owns Owner authority, signed governance/policy snapshots, approval records, capability policy, policy activation/revocation and emergency stop. G02 may authorize signed membership mutations but does not mint G01 identity or tenant proof.
- **Tenant context** is resolved by the canonical G01 resolver against the membership ledger. The currently inspected composition uses a local SQLite store and a global active policy snapshot; it does not establish production multi-node readiness or tenant-specific policy partitioning.
- **G11** owns durable audit/evidence acceptance. A decision requiring audit is not complete if the required append fails. The current G11 `AuditEvent` is decision-oriented and carries a `DecisionCode`; it must not be overloaded with cognitive lifecycle events.
- **G09** independently revalidates current membership and active policy immediately before any protected effect. A Kernel ALLOW or BRAIN result is not a G09 execution grant.
- **G05** alone owns memory classification, consent, retrieval, persistence and lifecycle. The G05 amendment's G01/G02 reviewer proof and G11 lifecycle-event decisions are memory-specific; they do not authorize INGA to access memory directly.
- **G10** records learning inputs, change proposals and evaluation evidence. An evaluation `pass` is not approval to train, promote, mutate or activate a model/circuit.
- **G12** owns approved version lineage, mutation governance and anti-rollback. No runtime adapter can mutate canonical genome/circuit state.

## 3. D1 adapter contract — binding integration requirements

The accepted D1 contract ID is `iroka.brain.neural-model-adapter`, version `1.0.0`. Its normative requirements are:

1. Negotiate the adapter contract version explicitly. Reject unsupported major versions; do not silently downgrade or substitute.
2. Bind a stable adapter identity to the exact INGA implementation/build and immutable circuit/network identity or digest.
3. Use typed request and result contracts with explicit schema/version identity.
4. Separate request validation from execution. Execution receives only an immutable validated input snapshot.
5. Enforce bounded execution and resource limits independently at the runtime boundary; adapter cooperation is additional, not the sole enforcement.
6. Preserve provenance and version-bound evidence for the exact adapter/build/circuit used.
7. Account for resource usage and distinguish measured runtime usage from adapter-reported claims.
8. Return structured terminal outcomes: `completed`, `rejected`, `failed`, `timed_out`, `cancelled`, `unsupported`.
9. Keep INGA outside memory authority, consent, G10 approval, tools, G09 protected effects and policy/trust-root mutation.

D4 is a composition contract, not a second definition of D1. If an implementation cannot satisfy a D1 invariant, it must reject the integration rather than weaken the D1 contract.

## 4. Adapter registry and deterministic selection

### 4.1 Registry ownership

A static, immutable, composition-root-owned allowlist is used for each runtime build. No task, model, provider, adapter or user input may register, replace, disable or modify an adapter at runtime.

Each descriptor binds:

- D1 contract ID/version compatibility;
- stable adapter ID and implementation/build identity;
- exact INGA build identity;
- exact circuit/network identity and immutable digest;
- declared capability set and typed input/output schema IDs;
- bounded resource envelope and cancellation/deadline support;
- determinism/reproducibility declaration;
- provenance and version-bound evidence references.

Reject duplicate IDs, ambiguous descriptors, unknown schemas, unsupported versions, missing evidence, stale/mismatched build or circuit digests, and any descriptor that exceeds the trusted runtime resource envelope.

### 4.2 Initial integration profile

For the first D4 implementation, permit **one explicitly pinned deterministic INGA circuit per build/profile**. This is a conservative integration restriction, not a claim that INGA has only one circuit. A multi-circuit allowlist, dynamic routing, provider federation or fallback requires a later versioned design and explicit acceptance.

The current INGA baseline describes deterministic synthetic computation and fixed-point neural structures; it explicitly excludes production model providers, real-user/production data, training, live weight mutation, memory-content ingestion, agent delegation and G09 effects. D4 preserves those exclusions.

### 4.3 Selection sequence

1. Validate task schema/version, requested capabilities, classification, bounds and required evidence.
2. Resolve D1 contract version; reject unsupported versions.
3. Match the requested computation capabilities to the one pinned descriptor.
4. Verify exact adapter/build/circuit identity and immutable digest against the trusted build manifest.
5. Verify resource/deadline/cancellation compatibility.
6. Emit an immutable selection record bound to task ID, correlation ID, adapter ID, D1 version, implementation/build identity and circuit digest.

No match or any mismatch is a typed rejection. There is no “closest model” routing, implicit downgrade, automatic alternate circuit, runtime hot swap or retry.

Adapter capability matching is a computation-routing decision, not a G02 authorization decision. G02 authorization is required for separately governed domain access or external/protected operations; those are outside the initial INGA integration.

## 5. Canonical authority composition and domain access

### 5.1 Pure bounded computation

A pure, local, deterministic INGA computation over already-authorized immutable input does not invent a separate reviewer, tenant, policy or agent principal for the adapter. The BRAIN request boundary must authenticate/resolve the caller through the canonical host composition where the calling operation requires it. The adapter itself receives only the minimum validated computation payload and execution control.

### 5.2 Tenant-scoped or protected domain input

Where a task requests tenant-scoped information or a governed operation, the trusted host must compose the canonical G01 → tenant → G02 → G11 path. D4 does not create a BRAIN-owned identity provider or policy engine.

The current source evidence establishes these implementation concepts:

- G01 credential verification produces an opaque verified principal.
- G01's tenant resolver binds that principal to a current, active, fresh membership record and returns an opaque `TenantContext`.
- G02 loads the current verified Owner-signed policy snapshot and applies capability/approval/emergency-stop rules.
- G11 records the resulting decision with tenant, membership-version, policy-version and correlation context.
- Audit failure must not be converted into a positive authorization result.
- G09 independently revalidates immediately before a protected effect.

The current Kernel composition uses SQLite and a global active policy for its store. It is single-node evidence, not a production multi-node or tenant-partitioned contract. D4 must not infer stronger consistency or scope.

### 5.3 Organization reviewer and memory paths

The G05 amendment confirms that G01 reviewer proof and G02 organization-scoped reviewer delegation are separate authorities. The canonical organization-authority provider remains unidentified; organizational reviewer designation and organizational durable-memory activation remain default-deny until the provider and owning-domain contracts are established.

These reviewer contracts are not needed to select or execute the initial pure INGA circuit. They are required only if a future task invokes the corresponding G05 organizational durable-memory workflow. Such a task must use G05's two-phase retrieval/authorization and lifecycle controls; INGA receives no storage credentials or direct repository access.

## 6. Runtime orchestration

BRAIN owns task orchestration; INGA owns bounded neural computation; the D1 adapter is the only computation boundary.

1. **Receive:** accept a task through BRAIN. Validate task and correlation IDs under the versioned task contract.
2. **Authenticate/resolve context:** use canonical G01 and tenant authority when the requested operation is principal- or tenant-scoped. Never trust caller-supplied identity, tenant, role, policy or membership assertions.
3. **Validate:** validate task schema/version, capability set, classification, input references, input size, required evidence and resource limits.
4. **Freeze:** create an immutable validated request snapshot. The adapter cannot mutate it or relax constraints.
5. **Resolve:** negotiate D1 and select the single pinned adapter/circuit under §4.
6. **Validate adapter request:** adapter-side validation is a pure validation phase; it must not execute neural work, read memory, access network, write state or cause side effects.
7. **Execute:** invoke the validated request with trusted monotonic deadline and cancellation control. The runtime enforces hard bounds independently of adapter cooperation.
8. **Validate output:** validate D1 result schema/version, attribution, adapter/build/circuit digest, provenance, evidence and output/resource limits. Discard any malformed, mismatched, stale or late output.
9. **Critique:** BRAIN may perform its bounded cognitive critique. This is not G11 independent assurance and cannot upgrade missing evidence or an unsuccessful adapter outcome.
10. **Compose result:** emit a terminal BRAIN result preserving the D1 adapter outcome, BRAIN result status, termination reason, attribution, resource measurements, uncertainty and verification state.
11. **Audit/assurance:** use G11 only through an approved G11 event contract. Do not overload decision `AuditEvent` for adapter telemetry or invent a new event schema. Where a G02 authorization decision requires G11 append, the decision remains non-positive/escalated if append fails.
12. **Close:** release execution-scoped resources. A terminal result is immutable; late adapter results cannot replace it.

The current BRAIN runtime already has a generic injected `ModelAdapter`, task validation, monotonic deadline/cancellation control, output bounds, attribution and a terminal result envelope. It does not yet implement the D1-specific registry/negotiation, INGA adapter, separate adapter validation phase, typed terminal preservation or G11 cognitive-event integration.

## 7. BRAIN result compatibility and terminal mapping

The existing BRAIN result status enum is not equivalent to D1's six adapter terminal statuses. In particular, BRAIN currently has `completed`, `partial`, `abstained`, `denied`, `cancelled`, `timed_out`, `budget_exhausted` and `failed`; it has no distinct `unsupported` or `rejected` adapter outcome. Mapping these only into status or free-text error text would lose D1 semantics.

**D4 decision:** retain the existing BRAIN result v1 contract unchanged for existing consumers and define a versioned BRAIN result v2 before integrating D1. Result v2 must include a typed, mandatory adapter outcome for an invoked/negotiated adapter and preserve the exact D1 terminal status, stable error code, adapter identity/version and circuit/build digest. It must not overload free-text fields.

Required mapping:

| D1 adapter outcome | BRAIN result-v2 handling |
|---|---|
| `completed` | Continue BRAIN output validation and critique; BRAIN may return completed/partial/abstained, but records adapter outcome `completed`. |
| `rejected` | BRAIN terminal denial/rejection; preserve adapter outcome `rejected` and structured reason. |
| `unsupported` | BRAIN terminal denial/rejection; preserve adapter outcome `unsupported`; no fallback. |
| `failed` | BRAIN terminal failure; preserve adapter failure code and attribution. |
| `timed_out` | BRAIN terminal timeout; discard late output. |
| `cancelled` | BRAIN terminal cancellation; discard late output. |

A task rejected before adapter selection has no adapter terminal outcome; result v2 must distinguish `not_invoked` from the six D1 outcomes. The exact result-v2 schema and compatibility fixtures are implementation prerequisites, not changes to D1.

## 8. Failure, retry and resource semantics

All failures are typed, attributable and fail-closed. No exception, timeout, cancellation, malformed response or evidence gap becomes success.

- Unsupported D1 major/version, unknown schema, missing adapter, ambiguous descriptor or digest mismatch: reject before invocation.
- Missing/stale G01 principal or tenant membership for a scoped operation: deny/escalate under the canonical authority contract; do not infer identity or membership.
- Missing/inactive/expired/revoked G02 policy, emergency stop or required approval: deny/escalate; no local substitute.
- G11 append failure for a decision that requires audit: no positive authorization decision.
- Missing organization authority for G05 reviewer workflow: default-deny that workflow; unrelated pure computation may proceed if independently valid.
- Adapter unavailable, malformed output, attribution mismatch, invalid provenance or invalid resource accounting: fail and discard output.
- Deadline, cancellation or resource exhaustion: terminal stop; late output discarded.
- Internal invariant violation: fail with sanitized stable diagnostic code.

No automatic retry is permitted in v0.2.0. A future retry requires a separately specified bounded, idempotent, deadline-aware policy and evidence that no duplicate effect can occur.

The runtime enforces input/output/iteration, compute/memory, concurrency and elapsed-time limits independently of adapter claims. Trusted monotonic time comes from the composition root; caller timestamps are descriptive only. Adapter-reported resource usage is metadata, not the authoritative measurement. No numeric deployment limits, queue depth, concurrency ceiling or SLO is invented here.

## 9. G11 audit, checkpoint and telemetry boundary

### 9.1 Decision audit versus operational telemetry

The current G11 `AuditEvent` is decision-oriented and contains a decision code (`ALLOW`, `DENY`, `REQUIRE_APPROVAL`, `ESCALATE`). The current SQLite sink is an append-only local hash chain with idempotency/uniqueness controls; local hash chaining does not provide external anchoring or prove the newest history after truncation/rollback.

Therefore:

- Adapter resolution, execution spans, latency, cancellation, resource usage and diagnostic telemetry are operational observability, not G11 audit records.
- Do not map adapter lifecycle events to G11 decision codes.
- Do not send prompts, raw output, memory content, Restricted data, secrets, credentials or signing material to telemetry.
- Any future cognitive lifecycle audit event requires a G11-approved typed event schema/version and owner-reviewed producer/consumer contract. The G05 lifecycle amendment does not automatically authorize BRAIN/INGA event names or payloads.
- If a G02 decision requires G11 audit append, failure must not result in a positive decision. G11's local append is synchronous for that decision path.

### 9.2 Checkpoint policy

G11 K-04 Owner decisions establish three independently administered witnesses and a two-of-three receipt quorum; dual time/event triggers; no numeric cadence/freshness defaults; high-risk operations block when the required quorum is stale or unconfigured; local append is synchronous/fail-closed and remote anchoring asynchronous; the initial pilot uses one opaque stream; multi-tenant streams remain disabled until identity and stream provisioning are defined.

D4 does not require a remote checkpoint quorum for every pure, local, non-protected neural computation. It does not weaken G11's configured high-risk gate for protected operations or any domain policy that explicitly requires assurance. D4 introduces no stream ID, witness topology, checkpoint cadence, retention period or emergency override.

### 9.3 Metrics and trace metadata

BRAIN may expose bounded-cardinality operational metrics: executions by terminal status, adapter resolution failures, execution latency, timeouts/cancellations, resource-limit terminations, output-validation failures and in-flight work. Trace context links task/execution IDs, adapter contract, build/circuit digest and terminal outcome. Identifiers with unbounded cardinality or sensitive identity/tenant content must not be metric labels.

Retention, export, residency, sampling and deployment SLOs remain deployment/security decisions. Operational telemetry is not an authoritative audit ledger.

## 10. Conformance and adversarial test matrix

| Invariant | Required test/evidence |
|---|---|
| D1 version negotiation | Supported and unsupported versions; major rejection; no downgrade/fallback |
| Registry integrity | Duplicate IDs, ambiguous descriptors, unknown adapter, immutable registry |
| Exact artifact pinning | Adapter/build/circuit digest match and mismatch rejection |
| Typed validation boundary | Invalid request rejected before execution; validation phase has no side effects |
| Immutable input | Adapter cannot mutate validated request or change constraints |
| Capability routing | Declared capability subset only; routing never treated as authorization |
| G01 identity | Forged/caller-supplied principal rejected; opaque verified principal required for scoped operation |
| Tenant binding | Forged tenant selector, missing/inactive/stale/future membership rejected; membership version bound to trace/decision |
| G02 policy | Missing/expired/revoked/rollback/emergency-stop policy fails closed; no local policy cache/substitute |
| G11 decision audit | Required append failure cannot produce positive authorization; decision event not overloaded |
| G11 checkpoint | No invented cadence/stream/quorum; high-risk stale/unconfigured checkpoint policy enforced by G11/G09 owner path |
| G05 isolation | No direct store/credential access; Restricted content not passed to INGA; memory access uses G05 authorization |
| G10 boundary | Evaluation pass cannot authorize training, promotion or activation |
| G12 boundary | No unapproved circuit/genome mutation or rollback |
| Terminal semantics | All six D1 statuses preserved in BRAIN result v2; pre-invocation rejection distinct |
| Bounded execution | Pre/mid cancellation, timeout, non-cooperative adapter, late-result discard, hard resource bounds |
| Provenance | Missing, stale or mismatched evidence rejected; no fabricated attribution |
| Observability privacy | No prompts, outputs, memory payloads, credentials, secrets or Restricted content in telemetry |
| Assurance distinction | BRAIN critic never claims G11 independent assurance |

## 11. Remaining blockers — explicitly not resolved by inference

1. **G02 organization authority:** the canonical organization-delegation provider/source remains unidentified. This blocks organizational reviewer designation and organizational durable-memory activation, not the initial pure INGA circuit.
2. **G11 cognitive event contract:** no authoritative G11 event schema for BRAIN/INGA cognitive lifecycle events has been identified. No such event family is invented in this revision. Operational telemetry remains separate.
3. **G11 production anchoring:** production signer custody, independent witness deployment/evidence, checkpoint numeric cadence/freshness, retention and jurisdiction remain open under K-04. The local SQLite chain is not production external anchoring.
4. **G01/G02 deployment profile:** inspected Kernel composition is SQLite single-node and the active policy snapshot is global to that Kernel store. Shared transactional/multi-node semantics and tenant-specific policy partitioning are not established by this evidence.
5. **BRAIN result v2:** schema, code, compatibility fixtures and tests are not implemented. D5 must implement and test this before D1 adapter integration can be accepted.
6. **INGA adapter evidence:** the inspected INGA baseline is deterministic/synthetic and not yet connected to BRAIN's runtime. Exact circuit/build digest and D1 adapter conformance evidence must be produced on the implementation branch.
7. **Operational limits:** numeric compute/memory/concurrency/queue/deadline limits and telemetry retention/export/SLOs require a declared deployment profile; no defaults are guessed.

## 12. D4 exit and authorization gates

D4 v0.2.0 was explicitly accepted by the Owner on 2026-12-23. This accepts the D4 integration design baseline only and permits progression to the next sequential design stage, subject to its own scope and acceptance gates.

**D5 remains a separate implementation-authorization gate.** No implementation begins until the Owner explicitly authorizes D5 with a defined scope. D5 authorization must not be inferred from D4 review or acceptance.

D4 acceptance does not authorize:
- source/runtime implementation or dependency/lockfile changes;
- provider/network access, model download, training, real-user data or production data;
- memory persistence/ingestion, consent or reviewer lifecycle activation;
- production key provisioning, witness deployment or trust-root activation;
- migrations, workflow changes, merge, release, deployment or protected effects.

## 13. Current disposition

**D4 v0.2.0 — OWNER-ACCEPTED DESIGN BASELINE (2026-12-23).** The D1 contract, G01/G02 authority boundary, current Kernel composition, G02 signed policy lifecycle, G05 integration amendment, and G11 audit/checkpoint constraints are reconciled. The seven blockers in §11 remain explicit. No source implementation, CI workflow, database, production configuration or runtime activation is changed by this document.
