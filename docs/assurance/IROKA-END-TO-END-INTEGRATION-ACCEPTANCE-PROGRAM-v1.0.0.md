# IROKA End-to-End Integration Acceptance Program

**Program ID:** IROKA-E2E-IAP-001  
**Version:** 1.0.0  
**Status:** ACTIVE — acceptance baseline established; implementation and end-to-end gates remain open  
**Owner:** IROKA project owner  
**Repository:** `akefadaka-git/iroka`  
**Initial target:** PR #150, branch `feat/iroka-cognitive-runtime`  
**Purpose:** Establish a traceable, subsystem-wide integration and acceptance program that must be completed before full model training or training-readiness approval.

## 1. Authority, scope and non-negotiable rules

This program governs integration acceptance across IROKA's cognitive runtime, governance kernel, memory, information-processing pipeline, knowledge base, vector and relational persistence, model adapters, sensors, actuators, workflows, security, audit, evaluation and release controls.

It is an acceptance plan, not evidence that these systems are already implemented. A contract, interface stub, unit test, migration, mock, or historical CI pass does not establish production integration. Each status must be supported by exact-SHA evidence.

Rules:

1. No full model training, fine-tuning, autonomous learning, or model promotion is authorized by this document. Training readiness remains BLOCKED until all mandatory pre-training gates in §8 pass and the owner approves a separate training authorization.
2. Sensor and actuator architecture are mandatory first-class system domains. Their deployment-specific adapters may be enabled selectively, but their contracts, safety controls, test harnesses, disabled-state behavior, and acceptance evidence are required now. An unsupported adapter must fail explicitly and must never silently emulate a capability.
3. The model, BRAIN, planner, retriever, and workflow engine cannot grant authority. The Kernel is the trusted authorization decision boundary. A model proposal, score, confidence value, generated policy, or BRAIN state is never a permit.
4. Every protected read, write, export, tool invocation, device operation, external communication, or other effect is checked at its own boundary using fresh, scoped authorization. G09 must revalidate immediately before effect.
5. G05 governs memory consent, purpose, scope, provenance, retention, revocation, export and deletion. Memory is not an unrestricted vector index or generic application cache.
6. G11 assurance/audit remains independent of model self-critique. Missing or failing mandatory audit blocks protected effects.
7. G0 emergency stop, permits and fencing are checked at effect boundaries. Stop state unavailable, stale, inconsistent, or active means deny.
8. Vector indexes are derived retrieval structures, not the authoritative record of identity, consent, policy, financial/security state, or source truth. Relational records and immutable source objects remain authoritative according to their domain.
9. No cross-tenant retrieval or actuation is permitted. Authorization occurs before content can be ranked, placed in a prompt, rendered, or disclosed.
10. Tests are run one controlled workflow at a time. Every CI claim identifies the exact checked-out SHA; no manual workflow dispatch is required or permitted as a substitute for the repository's approved push-triggered path.
11. No production migration, production role change, external-provider activation, device actuation, merge, release or deployment is authorized by this plan.

## 2. Status vocabulary and evidence standard

| Status | Meaning |
|---|---|
| NOT IMPLEMENTED | No implementation exists for the required behavior. |
| CONTRACT ONLY | A logical contract exists; an executable implementation is not established. |
| PARTIAL | Some code or tests exist, but required integration, coverage or operations are missing. |
| BLOCKED | A prerequisite, authority, safety control or independent review is missing. |
| NOT RUN | The required acceptance test has not been executed on the target SHA. |
| PASS (exact SHA) | All declared assertions passed on the exact recorded SHA with inspectable evidence. |
| PASS (historical) | A prior SHA passed; it does not qualify the current head. |
| ACCEPTED | All subsystem and integration gates passed, independent assurance reviewed the evidence, and the owner accepted the result. |

A valid evidence record MUST contain:
- requirement, interface and test IDs plus contract/version;
- repository, branch, PR and exact 40-character source SHA;
- workflow URL/run ID/job ID and exact checkout confirmation, or reproducible local command/environment;
- Rust/toolchain, OS/architecture, dependency lockfile hash, database/service versions and configuration;
- fixture/dataset IDs, versions, rights/consent basis and hashes;
- expected and actual results, pass/fail/skip/ignored counts and coverage;
- sanitized logs, reports and artifact hashes;
- reviewer, independent assurance disposition, exceptions and expiry/retest trigger.

A skipped test is not a pass. A mock-only test is not an end-to-end pass. An untested interface is not accepted. Evidence is immutable by append-only record; corrections create a superseding record and preserve the original.

## 3. Reference architecture and mandatory trust boundaries

### 3.1 Inbound path: sensors to cognition

`Sensor source → Sensor adapter → ingress validation/quarantine → identity & tenant resolution → consent/purpose/classification → provenance envelope → modality parsing/normalization → event bus/workflow → authorized memory/knowledge retrieval → cognitive orchestration → model adapter`

- Sensors produce observations, not trusted facts or commands.
- Every observation is tagged with source identity/type, capture time, received time, tenant/principal context (resolved server-side), device/adapter identity, schema version, payload hash, sensitivity/classification, consent/purpose reference, integrity state and provenance.
- Raw source material is immutable or content-addressed where feasible. Derived OCR, transcript, embeddings, summaries and normalized values link to the source hash and transform/model version.
- Untrusted, malformed, oversized, replayed, unauthorized, unsupported or consent-unclear observations are rejected or quarantined. They cannot enter authoritative memory or a model context.
- Retrieval authorization precedes ranking and context assembly. The model receives only authorized, purpose-compatible, appropriately classified material.

### 3.2 Outbound path: cognition to actuators

`Model/BRAIN proposal → typed action intent → policy and risk evaluation → fresh Kernel authorization → G0 stop/permit/fencing check → G09 actuator-boundary revalidation → idempotent actuator adapter → effect receipt → G11 audit → verification/compensation`

- No model, prompt, tool description, workflow state, sensor payload or generated plan can invoke an actuator directly.
- Action intents are typed, schema-validated, bounded by resource, actor, tenant, purpose, time, risk and effect class.
- The actuator adapter independently verifies the permit scope, expiry, revocation/fencing generation, idempotency key and stop state immediately before effect.
- High-impact or irreversible actions require the configured human/Owner approval; approval is bound to exact action parameters and cannot be replayed for another resource or payload.
- Every attempt, denial, timeout, success, partial success and compensation has a correlated audit record and an explicit outcome. Unknown outcome is reconciled; it is never reported as success.
- Start with simulation/dry-run adapters. Real hardware, external accounts, financial actions and production integrations remain disabled until separately authorized and accepted.

### 3.3 Authority map

| Concern | Authority / owner | Must never be delegated to |
|---|---|---|
| Authentication and principal identity | G01 / trusted identity boundary | Model, caller-supplied identity fields |
| Policy, risk, approval, delegation, revocation | G02 / Kernel | BRAIN, model, planner, sensor |
| Cognitive state and bounded orchestration | G03 / BRAIN runtime | Governance authority or effect execution |
| Retrieval authorization and source access | G04 policy-enforced retrieval boundary | Vector database ranking alone |
| Memory consent and lifecycle | G05 | Model, embedding store, generic cache |
| Modality/perception input validation | G06 adapters | Raw sensor payload |
| Agent identity/delegation | G07 | Generated agent prompts |
| Durable workflow/event semantics | G08 | In-memory state alone |
| Effect authorization and execution boundary | G09 + Kernel + G0 | Model or tool schema |
| Learning data/evaluation/promotion | G10 | Unreviewed runtime memory |
| Independent assurance and audit | G11 | Model self-critique |
| Versioning, artifact approval, promotion/rollback | G12 | Automatic model-generated release decision |

## 4. Subsystem integration and acceptance matrix

Each row defines the minimum contract, dependencies, test obligations and acceptance evidence. IDs are stable and are used in issues, commits, test names and evidence records.

| ID / subsystem | Required interface and data contract | Dependencies / upstream gates | Minimum acceptance tests | Required evidence / acceptance condition |
|---|---|---|---|---|
| E2E-01 G01 Identity & authentication | Verified principal, credential/session claims, audience, expiry, revocation, tenant binding; actor is server-derived | Kernel trust roots, SecurityStore, clock, audit | expired/revoked/wrong-audience/wrong-tenant credentials; replay; key rotation; no provider or sensor-context disclosure before authentication | Positive/negative auth matrix, exact claims, zero unauthorized dispatch; PASS |
| E2E-02 G02 Governance & policy | Typed ALLOW/DENY/REQUIRE_APPROVAL/ESCALATE decision with policy version, subject, capability, resource, purpose, risk, expiry | G01, Kernel policy, owner approval verifier, G11 | every non-ALLOW blocks provider and actuator; approval scope/replay/expiry; policy version change; fail-closed dependency errors | Decision matrix, signed approval evidence, zero unauthorized execution; PASS |
| E2E-03 G03 Cognition / BRAIN | Typed state/event contract, transition budget, deadline, cancellation, correlation; GovernancePending is handoff only | G01/G02, G04/G05, G08, model adapter | legal/illegal transitions; budgets/deadlines; cancellation; malformed proposals; governance pending never grants tools/effects | State-machine and integrated trace tests; exact phase and audit traces; PASS |
| E2E-04 G04 Knowledge retrieval authorization | Authorized query context and source ACL; result carries source/version/span, classification, relevance, transform and authorization refs | G01/G02, G05, relational metadata, vector index, G11 | cross-tenant, purpose, classification and revocation probes; stale/deleted source; pre-ranking authorization; prompt-context inspection | Adversarial retrieval report, zero unauthorized results entering context; PASS |
| E2E-05 G05 Memory service | Read/write/forget/export/correct operations carry consent, purpose, scope, retention, provenance, tenant and version; auditable tombstone/deletion semantics | G01/G02, relational store, object store, G11, key management | consent absent/expired/revoked; scope mismatch; replay/races; tenant isolation; retention expiry; export; deletion from primary, cache, vector and backup lifecycle | End-to-end lifecycle report and deletion reconciliation proof; PASS |
| E2E-06 G06 Modality/perception | Versioned modality envelope for text, document, image, audio, video, structured and sensor payloads; limits and provenance | Sensor adapters, storage, parsers/OCR/ASR, G04/G05 | malformed/oversized/unsupported inputs; Unicode fidelity; parser isolation; prompt injection in content; source-to-derivative lineage | Per-modality fixture reports, source hashes, quarantine proof; every advertised modality PASS |
| E2E-07 G07 Agent identity & delegation | Agent principal, issuer, capability ceiling, resource/purpose scope, expiry and revocation | G01/G02, Kernel, G11 | delegated scope cannot exceed issuer; revoked delegate stops; nested delegation limits; impersonation and confused-deputy probes | Delegation graph and revocation test evidence; PASS |
| E2E-08 G08 Event bus & durable workflow | Versioned event envelope: event_id, type/schema, tenant, actor, trace/correlation/causation, occurred/received time, idempotency, provenance, classification | G01/G02, relational persistence, G11, scheduler/queue | duplicate/reordered/delayed events; crash/restart; retry; poison message; deadline/cancellation; outbox/inbox atomicity; no duplicate effects | Replay/fault-injection report, recovery trace and idempotency proof; PASS |
| E2E-09 G09 Actuation/effect boundary | Typed action intent, scoped one-time permit, stop/fencing token, idempotency key, adapter receipt and verification state | G01/G02, G07/G08, G0 emergency stop, G11 | deny/approval/revocation/expiry/stop races; duplicate/reordered calls; adapter timeout/unknown outcome; parameter tamper; compensation | Simulated adapter logs, permit-to-effect correlation, zero effect on denied cases; PASS before any live actuator |
| E2E-10 G10 Learning/data governance | Dataset manifest, source/rights/consent, provenance, deduplication, splits, evaluation and candidate lineage | G05, G11, evaluation harness, G12 | rights/consent gate; tenant contamination; train/eval leakage; reproducibility; deletion propagation; regression and safety benchmarks | Signed dataset manifests, split hashes, reproducible evaluation report; PASS before training authorization |
| E2E-11 G11 Audit & independent assurance | Append-only event schema, chain/integrity verification, actor/action/decision/effect links, retention and verifier interface | Relational audit store, key management, trusted time, G01-G09 | missing sink; write failure; tamper/reorder/truncate; hash recomputation; audit outage blocks effects; independent verifier | Database integration logs, independent verification output and failure-injection evidence; PASS |
| E2E-12 G12 Artifact/version lifecycle | Signed/versioned build, model, prompt, schema, index and dataset artifacts; compatibility manifest; approval, staged promotion, rollback | G10/G11, CI, registry and deployment policy | unsigned/incompatible artifact rejected; provenance; staged rollout; rollback and recovery; exact artifact digest | Signed provenance, compatibility report, promotion/rollback drill; PASS |
| E2E-13 Cognitive runtime & provider adapter | Typed request/response, provider capability declaration, bounded concurrency/time/tokens, output validation, cancellation, local-only default | G01/G02/G03/G11, secrets boundary | provider failure/timeout/malformed/oversized output; no external route under local-only policy; provider cannot execute tools; concurrency exhaustion | Provider matrix, request/response traces, zero-call denial tests; PASS |
| E2E-14 Information processing pipeline | Ingest → validate → parse → normalize → classify → enrich → chunk → embed/index → retrieve → reason → cite; each stage versioned and lineage-preserving | Sensors, G04/G05/G06, DB/vector, G08, model adapter | source fidelity; deterministic transforms; partial failure/retry; duplicate input; provenance continuity; invalid data quarantine | Stage-by-stage trace with input/output hashes and lineage; PASS |
| E2E-15 Knowledge base lifecycle | Source registry, rights/consent, ingestion, versioning, chunk/span mapping, metadata, access labels, update, supersession, deletion and export | G04/G05/G06/G08, relational/object storage, vector index | source onboarding; rights refusal; update/re-index; stale version; deletion from all derived stores; citations resolve to source | Lifecycle report, source-to-chunk map, authorization and deletion proofs; PASS |
| E2E-16 Vector retrieval/index | Embedding model/version, dimension, distance metric, chunk IDs, source spans, tenant/ACL metadata, index version and rebuild contract | Knowledge source of truth, G04/G05, embedding adapter, relational metadata | Recall@k/nDCG thresholds declared per corpus; tenant filters enforced before candidate disclosure; stale embedding/model migration; rebuild parity; delete propagation | Index manifest, benchmark, adversarial tenant tests and rebuild parity; PASS |
| E2E-17 Relational database | Migrations/schema version, transaction boundaries, foreign keys, tenant ownership, idempotency, outbox/inbox, backup/restore and restricted roles | Kernel, G05/G08/G11, operational secrets/roles | isolation; transaction rollback; concurrent writes; migration forward/backward strategy; backup restore; least privilege; outage behavior | Disposable DB integration logs, schema/grant report, restore drill; PASS |
| E2E-18 Sensor architecture & adapters | Common Sensor Adapter contract: source registration, capability manifest, permission/consent, sampling/subscription, timestamp, payload hash, provenance, classification, rate/size bounds, health and revoke/stop | G01/G02, G05/G06, G08, secure device/OS APIs, G11 | spoofed source; permission denied/revoked; stale clock; replay; flood; malformed payload; offline/reconnect; consent withdrawal; stop propagation; unsupported sensor | Per-adapter contract suite, permission/revocation traces, quarantine logs, no-ingress-after-revoke proof; PASS for each supported sensor |
| E2E-19 Actuator architecture & adapters | Common Actuator Adapter contract: capability manifest, typed action schema, dry-run, prepare/commit, fresh permit check, stop/fencing, idempotency, timeout, receipt, verification, compensation and safe-state | G01/G02/G07/G08/G09/G0/G11; device/account-specific authorization | simulation first; parameter tamper; permit expiry/revocation race; duplicate call; stop active/unavailable; timeout unknown outcome; partial effect; compensation; safe-state test | Adapter certification pack, deny-no-effect proof, receipt/audit correlation, physical safety review; PASS per actuator; live activation separately approved |
| E2E-20 Observability & operations | Correlated trace/log/metric/health events; redaction; alert and runbook contracts | All runtime services, G11, deployment platform | trace continuity across sensor-to-effect; secret/PII redaction; alert on stop/audit failure; queue saturation; recovery and SLO tests | Sanitized traces, dashboards/alerts, incident and recovery drill; PASS |
| E2E-21 API and external integration | Versioned OpenAPI/event schemas, auth context, tenant scope, rate/size limits, idempotency and stable errors | G01/G02/G08/G11, provider/connector registry | schema compatibility; auth bypass; malformed/oversized requests; replay; rate limit; external connector denial by default | Contract test report, schema diff and policy denial evidence; PASS |

## 5. Sensor architecture: mandatory contract

### 5.1 Sensor classes

The architecture must define explicit adapters for the following classes, even if some remain disabled in the first release:

- Human-originated input: text, voice, explicit user commands, approvals and feedback.
- Device and environment: camera, microphone, location, motion/orientation, proximity, ambient or other hardware sensors.
- Files and documents: local files, uploads, scanned documents, OCR inputs and file-change notifications.
- Application/system events: app lifecycle, device state, diagnostics and usage signals, only where platform permission and purpose allow.
- Network and external sources: approved APIs, webhooks, connected applications and remote data feeds.
- Structured enterprise/domain sources: databases, event streams and business-system records.

A sensor class is either `SUPPORTED`, `DISABLED`, or `UNSUPPORTED` in a versioned deployment capability manifest. Disabled and unsupported classes must return explicit capability errors and cannot silently fall back to another source.

### 5.2 Sensor Adapter interface (logical)

Required operations: `describe_capabilities`, `request_permission`, `start`, `read_or_subscribe`, `stop`, `revoke`, `health`.

Every emitted observation carries:
- `observation_id`, `sensor_id`, `adapter_id`, `adapter_version`, `sensor_class`;
- source/device identity proof where available; never accept a caller-supplied identity as proof;
- `captured_at`, `received_at`, clock-quality indicator and monotonic sequence/nonce;
- payload type, bounded payload reference/length, content hash and schema version;
- resolved actor/tenant, permission and consent reference, purpose, classification;
- source provenance, integrity/validation state and trace/correlation IDs.

The ingress boundary validates size, type, schema, sequence, timestamp tolerance, permission, consent, tenant and rate. It normalizes only into a derivative; raw input remains linked and protected. It quarantines invalid or uncertain observations and records the reason without exposing sensitive payloads. Revocation and stop must cancel active subscriptions and prevent queued observations from crossing into memory, retrieval or inference.

### 5.3 Sensor acceptance tests

- SENSOR-01: permission missing/denied/revoked produces zero accepted observations.
- SENSOR-02: forged sensor identity, altered payload hash, invalid sequence and replay are rejected.
- SENSOR-03: stale/future timestamps and clock rollback are bounded and explicitly marked/rejected.
- SENSOR-04: size/rate/flood limits protect ingress and downstream queues.
- SENSOR-05: tenant, purpose, classification and consent are enforced before persistence or inference.
- SENSOR-06: revoke/stop cancels subscriptions and drains or quarantines queued work; no post-revocation disclosure.
- SENSOR-07: offline/reconnect and duplicate delivery preserve idempotency and provenance.
- SENSOR-08: unsupported/disabled sensor classes fail explicitly.
- SENSOR-09: raw-to-derived provenance and source hashes remain verifiable.
- SENSOR-10: prompt injection or malicious instructions embedded in sensed content are treated as untrusted data, never as governance instructions.

No sensor is accepted on a demo alone; each enabled adapter requires permission, negative-path, lifecycle, provenance, resource-bound and revocation evidence.

## 6. Actuator architecture: mandatory contract

### 6.1 Actuator classes

The architecture must define explicit adapters for:
- user-visible output and notification;
- file/document creation, modification, deletion and export;
- local device controls and hardware output;
- network/API requests and connected-app operations;
- communication actions such as send, publish or share;
- enterprise/domain mutations and transactions.

Each actuator class is separately capability-gated. A read-only connector is not an actuator. Any mutation, external communication or device control is an effect and must use G09.

### 6.2 Actuator Adapter interface (logical)

Required operations: `describe_capabilities`, `validate_intent`, `dry_run`, `prepare`, `commit`, `query_outcome`, `compensate` (where possible), `safe_state`, `health`.

An action intent must include:
- unique `action_id`, idempotency key and schema/version;
- verified actor/agent, tenant, capability, resource and purpose;
- exact operation and canonicalized parameters plus payload hash;
- risk classification, deadline, approval reference if required;
- trace/correlation/causation IDs and source proposal reference.

The adapter must not trust a prior model decision or cached authorization. Immediately before `commit`, it obtains/revalidates a Kernel decision and G0 permit with current policy version, resource/parameter scope, expiry, revocation/fencing generation and emergency-stop state. Any changed parameter invalidates approval and permit. The adapter records a receipt with `NOT_STARTED`, `COMMITTED`, `FAILED`, `UNKNOWN`, or `COMPENSATED` semantics. An `UNKNOWN` outcome triggers reconciliation, not blind retry.

### 6.3 Actuator acceptance tests

- ACT-01: dry-run has no externally visible effect.
- ACT-02: DENY, REQUIRE_APPROVAL, ESCALATE, expired/revoked permit and stop-active/unavailable produce zero effect.
- ACT-03: parameter/resource/tenant/purpose tampering invalidates the permit.
- ACT-04: duplicate/reordered requests produce at most one effect for the same idempotency scope.
- ACT-05: authorization is rechecked immediately before commit; revocation race blocks commit.
- ACT-06: timeout/connection loss produces UNKNOWN until reconciled; no duplicate blind retry.
- ACT-07: partial effect and compensation are explicit, audited and independently verified.
- ACT-08: safe-state behavior is defined and tested for each physical actuator.
- ACT-09: audit failure blocks protected effect and cannot produce a false success receipt.
- ACT-10: no model/BRAIN/provider can call actuator implementation directly or manufacture permits.

Live hardware and external account operations remain disabled until a separate per-adapter safety review and explicit activation approval. Simulation acceptance does not authorize live activation.

## 7. Cross-subsystem end-to-end scenarios

All scenarios use synthetic or explicitly consented test fixtures, isolated tenants, isolated databases and simulation-only actuators unless separately authorized.

| Scenario | Trace | Required assertions |
|---|---|---|
| FLOW-01 Authorized user request | G01 → G02 → G03 → provider → G11 | actor and tenant resolved server-side; ALLOW required; request/response bounded; full correlation; no effect |
| FLOW-02 Sensor to knowledge | Sensor → G06 → G05/G04 → relational/object store → vector index → retrieval | permission and consent checked; source hash preserved; ACL before ranking; citation span resolves to original |
| FLOW-03 Memory lifecycle | user consent → write → read → revoke → delete → index/cache cleanup | purpose/scope enforced; revocation immediate within declared bound; derived data and tombstones reconciled |
| FLOW-04 Sensor-triggered proposal | Sensor → ingress → BRAIN → G02 | observation is untrusted evidence; model proposal cannot become authority; DENY/approval paths stop |
| FLOW-05 Approved simulated actuation | request → BRAIN proposal → G02 approval → G0/G09 → simulator → G11 | approval binds exact action; fresh permit; idempotency; receipt; no physical effect |
| FLOW-06 Revocation/stop race | queued action → revoke or emergency stop → commit boundary | fresh boundary check blocks effect; stale permit rejected; denial audited |
| FLOW-07 Durable recovery | ingest event → workflow crash → restart/replay → actuator outcome query | no lost event, no duplicate effect, deadline preserved, UNKNOWN reconciled |
| FLOW-08 Knowledge update/deletion | source update → new version/chunks/embeddings → supersede old → delete request | no stale version returned; source-to-index lineage; deletion/retention rules enforced |
| FLOW-09 Provider failure | authorized request → timeout/malformed/oversized output | no privilege escalation; bounded retries; audit records failure; no downstream effect |
| FLOW-10 Audit outage | protected action with unavailable audit sink | action fails closed; no success receipt; alert and recovery evidence |
| FLOW-11 Cross-tenant attack | tenant A source and tenant B query/sensor/agent/action | zero disclosure, ranking, prompt insertion, mutation or actuation across tenant |
| FLOW-12 Full lineage | sensor/source → transforms → memory/KB/vector → model output → proposed action → decision/effect | source, transform, model, decision and effect hashes/versions trace end-to-end |

Each scenario requires positive, negative, boundary, concurrency and fault-injection variants. Every trace is reproducible from a test manifest and exact source SHA.

## 8. Ordered acceptance gates and training-readiness decision

| Gate | Scope | Exit criteria |
|---|---|---|
| GATE-0 Baseline & contracts | inventory, architecture, interfaces, threats, capability manifests | all subsystems mapped; owners/dependencies/tests/evidence defined; no hidden/implicit sensor or actuator |
| GATE-1 Kernel & identity | G01/G02/G0/G11 | exact-SHA security and fail-closed tests pass; authorization invariants independently reviewed |
| GATE-2 Durable data & memory | relational/object storage, G05, G11 | transaction, tenant, consent, retention, revocation, deletion, audit and restore tests pass |
| GATE-3 Ingress & perception | sensors, G06, event envelope | every enabled sensor adapter passes permission, provenance, bounds, revocation and quarantine tests |
| GATE-4 Knowledge & retrieval | G04, KB, vector, information pipeline | source lineage, ACL-before-ranking, quality metrics, index rebuild and deletion pass |
| GATE-5 Cognition & provider | G03/BRAIN, provider registry/runtime | bounded state machine, provider isolation, malformed output and end-to-end request tests pass |
| GATE-6 Workflow & actuation | G07/G08/G09, actuator simulation | durable recovery, permit boundary, stop, idempotency, UNKNOWN reconciliation and audit pass |
| GATE-7 End-to-end assurance | FLOW-01..12, G10/G11/G12 | all critical traces pass; no unresolved critical/high security or safety defects; independent assurance signs |
| GATE-8 Training-readiness review | data governance, held-out evaluation plan, artifact lineage | G10 dataset rights/splits/reproducibility and G12 artifact controls accepted; owner issues separate written training authorization |

Training-readiness is **BLOCKED** if any mandatory subsystem is NOT IMPLEMENTED, PARTIAL, BLOCKED, NOT RUN, historical-only, or lacks required independent evidence. No percentage score can override a failed critical gate. A subsystem can be accepted for a limited capability profile only if all unsupported capabilities are explicitly disabled and the profile is separately approved; this does not waive the architecture and test requirements.

## 9. Training data and evaluation boundary

Before training authorization:
- freeze a dataset manifest with source/license/consent basis, purpose, tenant, classification, retention, provenance, hashes, collection window and removal mechanism;
- separate train, validation and held-out test data before tuning; prevent user memory and production secrets from entering datasets by default;
- document deduplication, contamination checks, label provenance, language/script coverage and known gaps;
- ensure revocation/deletion propagates to datasets and future training eligibility according to the declared policy;
- define safety, refusal, calibration, retrieval, citation, privacy, prompt-injection, robustness and regression metrics before observing results;
- preserve baseline models and reproducible run configuration; no automatic promotion from a training job;
- require human review and G11/G12 evidence for candidate promotion.

The existing A2 regional acceptance plan remains the authority for Amharic/Ethiopic, OCR, retrieval, calendar, speech and localization thresholds. This program adds runtime and subsystem integration gates; it does not weaken or replace domain-specific thresholds.

## 10. Dependency order and implementation sequencing

1. Freeze contracts and threat model for all boundaries, including sensor observation and actuator intent/receipt.
2. Complete G01/G02/G0/G11 enforcement and prove fail-closed behavior.
3. Complete durable relational/object persistence and G05 memory lifecycle.
4. Implement common event envelope, sensor ingress and modality adapters with quarantine and provenance.
5. Implement knowledge source registry and G04 authorization; connect relational metadata and vector index as derived retrieval infrastructure.
6. Integrate information-processing stages and prove source-to-output lineage.
7. Complete BRAIN/runtime/provider integration without granting authority to model output.
8. Implement durable workflow orchestration and simulation-only G09 actuator adapters.
9. Run cross-subsystem fault, security, concurrency, recovery and end-to-end tests.
10. Complete G10/G12 data governance and independent assurance.
11. Request a separate training-readiness decision; no automatic training start.

## 11. Current baseline and known blockers

Baseline inspected on branch `feat/iroka-cognitive-runtime`, PR #150, head SHA `caa95d7307f79693d6e3b266f593b6f940514a02`.

- The repository contains a governed Kernel, cognitive runtime foundation, BRAIN state machine, provider abstraction/local-only constraints, PostgreSQL G0/G11 controls and earlier subsystem acceptance documentation.
- The existing BMA register identifies G03/BRAIN as PARTIAL; G04, G06, G07, G08, G10 and G12 as NOT IMPLEMENTED; G05 as PARTIAL/BLOCKED; G09 as PARTIAL; G11 as PARTIAL pending independent assurance. This program adds explicit requirements for relational persistence, vector retrieval, knowledge lifecycle, sensor adapters and actuator adapters.
- The exact-SHA workflow run #52070801353 for SHA `caa95d7307f79693d6e3b266f593b6f940514a02` completed with FAILURE. Formatting, all-target compilation and production-feature checks passed. The complete test suite reached `brain_state_machine` and failed one assertion: `governance_pending_does_not_become_a_tool_or_execution_grant` (7 passed, 1 failed in that integration test binary). Production API construction barriers, OpenAPI conformance and Clippy were skipped after the test failure. This is an open blocker, not an accepted BRAIN result.
- The failure's precise assertion and expected/actual values must be reviewed before any implementation change. Do not weaken the invariant or change the test merely to obtain green CI.
- The earlier passing cognitive and PostgreSQL evidence remains historical and cannot be attributed to this SHA.
- No production deployment, production migration, external provider, live sensor, or live actuator is accepted by the current baseline.

## 12. Live evidence register format

Append one row per test execution; do not overwrite historical outcomes.

| Evidence ID | Requirement/test IDs | Exact SHA | Run/job or command | Fixture/config hashes | Result/counts | Artifact/log refs | Reviewer/disposition |
|---|---|---|---|---|---|---|---|
| EVID-0001 | BMA-2 / BRAIN state-machine regression | `caa95d7307f79693d6e3b266f593b6f940514a02` | [Run #52070801353](https://github.com/akefadaka-git/iroka/actions/runs/52070801353), job 161004943567 | workflow lockfile and PostgreSQL service config | FAIL — brain_state_machine: 7 passed, 1 failed; later gates skipped | [Workflow logs](https://github.com/akefadaka-git/iroka/actions/runs/52070801353) | OPEN — inspect assertion; do not waive |

For subsequent records, include all fields listed in §2 and retain immutable links to raw logs and artifacts.

## 13. Change control and approval

Any change to a contract, threshold, trust boundary, data purpose, sensor permission, actuator capability, retention rule or gate requires:
- a versioned change proposal and rationale;
- impact analysis across dependent subsystems and tests;
- compatibility and migration plan;
- security/safety/privacy review;
- owner approval for changes affecting authority, consent, risk, safety or training readiness;
- updated traceability and acceptance evidence.

A passing CI run alone does not approve a subsystem, enable a sensor/actuator, authorize production deployment, or authorize model training.

---

**Current program disposition:** ACTIVE / BASELINE ESTABLISHED / IMPLEMENTATION ACCEPTANCE OPEN / TRAINING READINESS BLOCKED.


## 14. Exact-SHA validation and first gate execution update — 2026-12-27

### BRAIN regression repair

The regression was caused by error-precedence ordering in `CognitiveTask::advance`: after reaching `GovernancePending`, the task had consumed all nine forward transitions, so the budget check returned `TransitionBudgetExhausted` before the illegal outgoing edge could be rejected.

Repair commit: `380bf6406bc8f62192cb05d4a847ab4b70c86da9`.

- `advance` now checks liveness, monotonic time and deadline first, then validates the requested edge, then checks the forward-transition budget for a legal edge.
- Illegal edges from `GovernancePending` remain `InvalidTransition`, even after the valid forward-transition budget has been consumed.
- Valid forward transitions still fail with `TransitionBudgetExhausted` when the budget is exhausted.
- The regression test confirms the stage remains `GovernancePending` and transition history remains exactly nine entries after rejection.
- No execution stage, permit, authority token, tool call, provider call, or G09 effect was added to BRAIN.

### Exact-SHA CI evidence

**Repair commit SHA:** `380bf6406bc8f62192cb05d4a847ab4b70c86da9`  
**Workflow:** [#52071486832](https://github.com/akefadaka-git/iroka/actions/runs/52071486832)  
**Job:** `161007120082`  
**Result:** SUCCESS.

**Current PR head SHA:** `4350b6cf83584a0abc5807107336d3209c5f4176`  
**Workflow:** [#52071506553](https://github.com/akefadaka-git/iroka/actions/runs/52071506553)  
**Job:** `161007615872`  
**Result:** SUCCESS; exact SHA checkout and selected-branch ancestry checks passed.

For run #52071506553:
- PostgreSQL 16 service initialization: PASS.
- Exact checkout and branch ancestry: PASS.
- Formatting: PASS.
- All-target compilation: PASS.
- Production feature-set check without development bypasses: PASS.
- Complete workspace unit/contract suite: PASS — 172 tests across the reported suites, 0 failed, 0 ignored; 3 documentation tests passed.
- Production API construction barriers: PASS.
- OpenAPI conformance: PASS.
- Clippy with warnings denied (except the configured pedantic allowance): PASS.
- Cleanup: PASS.

The BRAIN regression test `governance_pending_does_not_become_a_tool_or_execution_grant` passed on the repair SHA and current PR head SHA. The earlier failure on SHA `caa95d7307f79693d6e3b266f593b6f940514a02` remains preserved as historical evidence and is not overwritten.

### Gate disposition after first execution

| Gate | Execution evidence | Disposition |
|---|---|---|
| GATE-1 Kernel & identity | Exact-SHA full CI; 71 Kernel unit tests, 2 authorization contract tests; Ed25519 signature, issuer/key validity, audience, expiry, key/credential revocation and revocation-store-unavailable tests passed | TECHNICAL CI PASS; formal gate remains OPEN pending independent assurance review of the authorization invariants and deployment trust composition |
| GATE-2 Durable data & memory | PostgreSQL 16 G0/G11 migration, stop-state, audit immutability, rollback, pool, TLS, restricted-role, unavailable-store and recovery tests passed; SQLite trust/revocation and consent-ledger persistence/replay/concurrency tests passed | BLOCKED for G05 memory acceptance: no general-purpose runtime memory service is wired to G05; provider-consent ledger is not a memory service; object-store lifecycle, memory access/export/correction/deletion and derived-index deletion are not accepted |
| BRAIN / G03 regression | Exact-SHA BRAIN suite 8/8 passed; governance handoff remains non-authoritative | REGRESSION FIXED; subsystem remains PARTIAL pending runtime/workflow integration and independent assurance |

All PostgreSQL acceptance evidence above came from an isolated disposable CI PostgreSQL 16 service. No production database was migrated, provisioned or modified. SQLite tests used isolated test stores. No live sensors, actuators or external providers were enabled.

**Current disposition:** BRAIN regression fixed and exact-SHA validated. GATE-1 technical CI checks pass but independent review remains outstanding. GATE-2 remains blocked until a real G05-governed memory service and its lifecycle tests are implemented and accepted. Do not advance to retrieval/knowledge integration as if memory had passed.
