# IROKA Brain Module Architecture (BMA) — governing technical blueprint

**Version:** 1.0.0  
**Status:** Architecture baseline for staged implementation; not a claim of completed subsystems or production readiness.  
**Applies to:** IROKA ZERO cognitive runtime and Genome integrations.  
**Compatibility rule:** This blueprint extends the existing A1 strategy and A3 cognitive-runtime contract. It does not replace the trusted Kernel, G02 governance, G05 memory authority, or G11 assurance.

## 1. Architectural objective and invariants

BMA defines the cognitive plane as a bounded, observable, replaceable system of cognitive functions. It may interpret inputs, retrieve permitted context, reason, predict, plan, evaluate and propose learning. It cannot create authority or perform protected side effects by itself.

The following boundaries are normative:

1. **Kernel:** trusted enforcement and authorization boundary. It validates the verified identity/trust context and enforces the authorization decision at protected boundaries. It remains decision/enforcement infrastructure, not a model runtime, planner, memory store, or provider executor.
2. **G02 — Governance:** sole policy, risk, delegation, approval and revocation authority. Cognitive modules may request a decision but cannot rewrite policy, synthesize approval, or reinterpret DENY, REQUIRE_APPROVAL or ESCALATE as ALLOW.
3. **G05 — Memory:** sole authority for memory consent, purpose, classification, access, provenance, correction, retention, export and deletion. Retrieval is permission-checked; model-generated content is not automatically trusted memory. No direct model write path.
4. **G11 — Assurance:** independent verification, audit integrity, security evidence and assurance findings. The cognitive system's self-critique is not G11 assurance and cannot close its own findings.
5. **G09 — Execution:** protected effects are performed only by separately authorized execution adapters after a fresh, scoped authorization and applicable execution permit. A model response, plan, tool proposal or Kernel ALLOW decision alone is not an execution grant.
6. **G10/G12 — Learning and evolution:** learning produces candidate artifacts and evidence; promotion, policy changes, trust-root changes and production self-modification require independent controls and explicit approval.

All boundaries fail closed on missing, stale, malformed, revoked or indeterminate authority, consent, audit or execution state.

## 2. Cognitive processing and feedback loops

The target cognitive cycle is a traceable state machine, not an unconstrained chain of model prompts:

`INGEST → NORMALIZE → PERCEIVE → INTERPRET → RETRIEVE → ATTEND → REASON → PREDICT → PLAN → GOVERN → EXECUTE(if authorized) → OBSERVE_RESULT → EVALUATE → REFLECT → LEARN_CANDIDATE`

- **Ingest/normalize:** validate schema, source, size, classification, tenant and provenance. Untrusted content remains data, never instructions to control the runtime.
- **Perceive/interpret:** convert approved text, image, audio and structured inputs into typed observations with confidence and source references. Unsupported modalities return an explicit capability error.
- **Retrieve/attend:** request context from G04/G05 using the verified principal, purpose and policy scope. Return references and provenance; do not bypass G05 with direct database or vector-store access.
- **Reason/predict:** generate bounded hypotheses, evidence-linked conclusions, uncertainty, alternatives and predicted outcomes. Preserve the distinction between observed facts and inference.
- **Plan:** emit a typed proposal containing objective, preconditions, capability/resource requests, risk, expected effects, limits, rollback and unresolved assumptions. Plans are non-executable data.
- **Govern:** submit each protected operation to G02/Kernel. Only an authoritative decision may advance a protected operation. DENY, REQUIRE_APPROVAL and ESCALATE stop that operation; no model retry may override them.
- **Execute:** delegate to G09 only with current authorization bound to actor, capability, resource, scope, context, policy version and expiry. Recheck revocation/stop controls at the effect boundary.
- **Observe/evaluate:** collect result, failure, timing and bounded outcome evidence. Correlate all stages using request, correlation and causation identifiers.
- **Reflect/learn:** assess output quality and prediction error; produce a learning proposal for G10. Reflection cannot mutate G02 policy, G05 memory or Kernel trust.
- **Feedback:** new observations or failed preconditions may restart at the appropriate earlier state. Retries are bounded, idempotent where possible, and cannot replay protected effects.

Each transition records its state, input/output schema version, provenance references, timestamps, decision reference and terminal/error status. Long-running work must support cancellation, deadline and recovery semantics.

## 3. Logical subsystem responsibilities

Genome identifiers remain authoritative; these names are responsibility groupings, not a mandate for separate deployables.

| Subsystem | Responsibility | Authoritative boundary / output |
|---|---|---|
| CORE DNA | Identity, constitutional invariants and system-wide contracts | Versioned baseline; no runtime authority override |
| BRAIN runtime | Cognitive state machine, scheduling and bounded execution of cognitive steps | Typed task state and trace; no policy or memory authority |
| INGA | Neural topology/compute abstraction and model-independent cognitive primitives | Versioned computation results; no side effects |
| G01 Identity | Principal, service and agent identity | Verified identity assertions |
| G02 Governance | Policy, risk, approval, delegation and revocation | Authoritative decision and policy version |
| G03 Cognition | Reasoning, prediction, planning and metacognition | Proposals, analyses and uncertainty |
| G04 Knowledge | Ingestion, retrieval, provenance and evidence | Evidence references with source/freshness |
| G05 Memory | Governed short/long-term memory lifecycle | Authorized memory operations and records |
| G06 Perception | Multimodal input adapters | Normalized observations and source metadata |
| G07 Agent | Agent identity, capability manifests and lifecycle | Scoped agent identity/delegation requests |
| G08 Orchestration | Durable workflows, scheduling, coordination and recovery | Correlated workflow state |
| G09 Execution | Tools, transactions and external effects | Authorized execution receipts |
| G10 Learning | Feedback, evaluation datasets and candidate adaptation | Reproducible evaluation and candidate artifacts |
| G11 Assurance | Independent security, test, audit and evidence integrity | Findings and assurance records |
| G12 Evolution | Versioning, compatibility, promotion and rollback | Approved change/release records |
| Model adapters | Provider-neutral model invocation | Bounded untrusted model output |

## 4. Authority and trust flow

`Caller/Agent → G01 verified principal → BRAIN request → G02/Kernel decision → (if permitted) G05/G04 retrieval → model adapter → proposal → G02/Kernel decision for each protected effect → G09 execution → G11 evidence`

- Kernel authorization is required, but is not itself a grant to execute.
- G02 policy is not inferred from prompts, model confidence, agent role labels or client-supplied consent fields.
- G05 memory operations require a G05-authorized interface and explicit purpose. Consent is signed, scoped, time-bounded, revocable and replay-protected where applicable.
- G11 records authorization, rejection, execution and assurance evidence through an independently controlled audit path. Audit failure blocks operations that require durable evidence.
- G11 may independently inspect cognitive output, but cannot derive authority from that output.
- No model or agent may change trust roots, issue its own consent, grant permissions, alter retention, delete audit evidence or approve its own candidate.

## 5. Learning, adaptation and evolution

Learning is separated into four controlled levels:

- **L1 Observe:** collect minimized, classified and purpose-authorized feedback and outcome metrics.
- **L2 Evaluate:** assess quality, calibration, bias, robustness, regressions, latency and resource use using versioned datasets and reproducible benchmarks.
- **L3 Candidate:** create isolated model, prompt, retrieval, memory-policy or workflow candidates. Record source provenance, dependency/license inventory, dataset rights and artifact hashes.
- **L4 Promote:** require G11 assurance, compatibility/security review, G12 change record and explicit Owner authorization before any production promotion. Preserve rollback artifacts and monitor after release.

No online weight updates, automatic policy changes, autonomous tool expansion, automatic trust-root rotation or silent production self-modification are permitted. Candidate failure leaves the production version unchanged. Rollback is itself an authorized, audited change.

## 6. Inter-module APIs, data contracts and event protocol

Every module boundary must define: owner, version, authenticated principal, tenant and classification context, request/response schema, capability/resource, purpose, provenance, deadline, cancellation, idempotency, retry policy, error taxonomy, audit reference and compatibility/deprecation rules.

### 6.1 Cognitive task envelope

Required fields: `schema_version`, `task_id`, `request_id`, `correlation_id`, `causation_id`, `principal_ref`, `tenant_ref`, `capability`, `resource_ref`, `classification`, `purpose`, `input_refs`, `deadline`, `budget`, `state`. Raw secrets and bearer credentials must not be copied into events.

### 6.2 Event envelope

```json
{
  "event_id": "uuid",
  "event_type": "cognition.task.completed",
  "schema_version": "1.0.0",
  "producer": "BRAIN",
  "occurred_at": "UTC timestamp",
  "correlation_id": "uuid",
  "causation_id": "uuid",
  "tenant_ref": "opaque-reference",
  "subject_ref": "opaque-reference",
  "payload_ref": "opaque-reference",
  "classification": "internal",
  "integrity_ref": "opaque-reference"
}
```

Events are immutable facts, not commands or grants. Consumers authenticate the producer, validate schema and classification, enforce tenant/purpose access, deduplicate by event ID, and verify integrity/provenance. A command requires its own authenticated request and authorization. Event delivery is at-least-once unless a module contract proves otherwise; handlers must be idempotent.

### 6.3 Versioning and failure semantics

Use explicit major/minor/patch schema versions. Reject unknown required fields and unsupported major versions. Additive optional fields may be minor changes; semantic or authorization changes require a major version and compatibility review. Errors distinguish invalid input, unauthenticated, denied, approval required, escalated, consent missing/expired/revoked/replayed, unavailable, timeout, conflict, resource limit and audit failure. No ambiguous error may be treated as success.

## 7. Current implementation reconciliation

This table is the status of the inspected PR #150 head, not a statement that the target architecture is complete.

| Area | Observed implementation at inspected head | BMA disposition |
|---|---|---|
| Kernel/G01/G02 | Credential authentication and Kernel governance adapter; four decision outcomes map to fail-closed runtime errors | Existing authority retained; expand adversarial contract coverage |
| BRAIN/G03 | `CognitiveRuntime` authenticates, requests governance, gates provider dispatch, validates bounded output and audits lifecycle; `brain.rs` adds typed bounded task transitions through GovernancePending | Partial — BMA-2 state engine exists, but provider/workflow integration and post-governance lifecycle are not implemented |
| Model adapter | Provider trait and local-only HTTP v1; bounded blocking pool and output validation | Retain; external providers remain disabled |
| G05 consent | Signed provider-consent verifier and SQLite atomic claim/revocation primitives exist but are deliberately not wired into HTTP/runtime | Staged only; no external execution and no general memory service |
| G04/G06 | No complete knowledge retrieval or multimodal perception service in this PR slice | Contract/test design only |
| G07/G08 | No complete agent registry or durable cognitive workflow engine in this PR slice | Contract/test design only |
| G09 | No model-driven tool execution; production HTTP backend is PostgreSQL stop-coordinator sealed | Preserve; no tool side effects in cognitive runtime |
| G10/G12 | No production learning/promotion pipeline in this PR slice | Candidate-only design; no self-modification |
| G11 | PostgreSQL append-only/hash-chained audit, G0 lifecycle coupling, failure-path and reconciliation tests exist | Retain; independent assurance remains separate from self-critique |
| Events/API | HTTP v1 request/response and request/correlation IDs exist; common cross-module event bus/envelope is not implemented | Introduce versioned contracts before cross-module wiring |

## 8. Implementation sequence and acceptance gates

1. **BMA-0 contract:** freeze this authority map, data classification, task/event schemas and traceability.
2. **BMA-1 authority:** prove G01/G02/Kernel decision paths and fail-closed behavior; no cognitive bypass.
3. **BMA-2 cognition:** implement bounded BRAIN state transitions, typed G03 proposals, cancellation, deadlines and correlation.
4. **BMA-3 context:** wire G04/G05/G06 only through authorized interfaces; verify consent, provenance, isolation and lifecycle.
5. **BMA-4 orchestration/effects:** add G07/G08/G09 with scoped delegation, idempotency, revocation and stop checks.
6. **BMA-5 learning/evolution:** implement isolated G10 evaluation and G12 approval/promotion/rollback.
7. **BMA-6 assurance:** G11 independently validates every gate and preserves immutable evidence.

A subsystem cannot be marked complete because its interface or test fixture exists. Acceptance requires passing positive, negative, adversarial and failure-injection tests on an exact SHA, plus independent review where specified. Untested requirements remain `NOT RUN`; absent implementations remain `NOT IMPLEMENTED`.

## 9. Non-goals and prohibited shortcuts

This blueprint does not authorize merge, release, deployment, production database migration, production role provisioning, external-provider enablement, live memory import, policy/trust-root changes or automatic workflow execution. It does not authorize new branches. Work remains on the existing PR branch until separately reviewed and approved.
