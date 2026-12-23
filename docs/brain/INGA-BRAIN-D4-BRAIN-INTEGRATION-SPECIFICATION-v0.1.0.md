# INGA → BRAIN Integration — D4 BRAIN Integration Specification

- Contract ID: `iroka.brain.inga-integration`
- Design version: `0.1.0`
- Status: Draft for Owner review; design only
- Parent: D1 `iroka.brain.neural-model-adapter` v1.0.0; D2 G05 memory integration v1.0.0; D3 G10 evaluation integration v0.2.0
- Repository: `akefadaka-git/iroka`
- Design branch: `docs/inga-g05-g10-integration-design`
- Baseline branch HEAD at drafting: `d209b5e48bd1819339f2bfe59400c980cadf4062`
- BRAIN source inspected: `crates/iroka-brain/src/lib.rs` at `5c551a7ab023b05adf98022903cdc0ea8640ae02`
- INGA implementation baseline: `docs/inga/INGA-IMPLEMENTATION-BASELINE-v1.1.0.md`

## 1. Purpose and decision boundary

D4 specifies how BRAIN registers, selects, invokes, supervises and observes a versioned INGA neural ModelAdapter. It composes the accepted D1 adapter contract with BRAIN's existing cognitive runtime and preserves the G01–G12 ownership boundaries.

D4 is a design artifact only. It does not authorize source implementation, dependency changes, runtime activation, provider/network access, persistence, migrations, workflow changes, merge, release or deployment.

The integration must preserve the constitutional sequence:

`intelligence proposes → governance decides → authorization permits → execution acts → assurance verifies`.

A neural output, successful adapter call, BRAIN critic result, or G10 evaluation result is not an authorization or release approval.

## 2. Verified starting point and gap

The inspected BRAIN B01 implementation currently provides:

- A generic `ModelAdapter` trait with `adapter_id()` and bounded `generate(task, control)`.
- A generic `CognitiveRuntime<A>` constructed with one injected adapter.
- Task schema/version validation, local input/output bounds and a maximum iteration count.
- Trusted monotonic deadline and cooperative cancellation through `ExecutionControl`.
- Adapter error handling for unavailable, malformed output, cancellation and timeout.
- Output attribution and a terminal `ResultEnvelope` carrying task/correlation IDs, status, resource usage and verification state.
- A deterministic fake adapter used by synthetic tests.

The inspected implementation does not yet provide an INGA-specific adapter registration/resolution system, capability negotiation, a version-pinned INGA circuit binding, multi-adapter routing policy, independent runtime telemetry/export, or a complete structured failure taxonomy. BRAIN currently rejects non-empty domain input references because domain adapters are unavailable. No D4 text may imply those capabilities are implemented.

INGA currently provides bounded deterministic feed-forward neural computation and circuit contracts. It is not yet integrated into `CognitiveRuntime`; no production cognition, persistent learning, training, or autonomous effects are claimed.

## 3. Adapter registration and resolution

### 3.1 Registration model

Use an explicit, composition-root-owned registry of adapter descriptors. Registration is static and allowlisted for a given build/runtime instance; no model, task, plugin, user input or adapter may register itself or alter the registry at runtime.

Each descriptor must bind, at minimum:

- Adapter contract ID and supported major/minor version range.
- Stable adapter ID and implementation/build identity.
- INGA implementation version and exact circuit/network identity or immutable digest.
- Declared capabilities and supported input/output schema IDs.
- Resource envelope and supported cancellation/deadline semantics.
- Execution mode and deterministic/reproducibility declaration.
- Provenance/evidence references required by D1.

The registry rejects duplicate adapter IDs, ambiguous matches, unsupported contract majors, invalid descriptors and unresolved circuit/build identities. No silent fallback or implicit downgrade is permitted.

### 3.2 Negotiation and selection

Selection is deterministic and based only on validated task requirements and trusted composition-root configuration:

1. Validate the task envelope and immutable validated input.
2. Resolve the requested adapter contract version; reject unsupported major versions.
3. Match the requested capability set against the descriptor's declared capabilities.
4. Verify the exact INGA build and circuit identity pinned by the deployment/configuration manifest.
5. Confirm the adapter's resource and cancellation capabilities satisfy the runtime execution envelope.
6. Produce a selection record bound to task ID, correlation ID, adapter ID, contract version, implementation/build identity and circuit digest.

If zero or multiple eligible adapters remain, return a structured fail-closed result. Do not choose a “closest” model, silently substitute an adapter, or weaken task constraints.

Adapter selection is routing, not authorization. G02/G09 remain the authorities for any protected operation; this D4 integration has no protected-effect capability.

### 3.3 Registry lifecycle

Registry construction and validation occur at trusted runtime initialization. Registry contents are immutable for the lifetime of an execution. A changed adapter, model, circuit or compatibility declaration requires a new versioned build/configuration and corresponding verification evidence; no hot replacement during an in-flight task.

## 4. Runtime orchestration

The BRAIN runtime owns orchestration. INGA owns bounded neural computation. The adapter is the only integration boundary between them.

Normative execution sequence:

1. **Receive:** accept a task through the BRAIN entry point; assign/validate task and correlation identifiers under the existing task contract.
2. **Validate:** validate schema/version, requested capabilities, input size, classification and resource limits. Treat caller-provided identity, tenant, policy and deadline fields as untrusted references, not authority.
3. **Freeze:** create an immutable validated request snapshot. Adapter code must not mutate the original task or relax its constraints.
4. **Resolve:** select exactly one registered adapter under §3. A missing or ambiguous match fails closed.
5. **Preflight:** confirm the required G01/tenant/G02/G11 authority context is available from the canonical composition root wherever the operation requires it. No local substitute authority is allowed. If the required authority interface is not implemented or unavailable, reject/abstain rather than infer permission.
6. **Execute:** invoke the adapter with the immutable request and trusted execution control. Enforce deadline, cancellation and resource bounds independently of adapter cooperation.
7. **Validate output:** validate output schema/version, attribution, circuit/build binding, provenance references, output size and declared resource accounting. Reject malformed, incomplete, stale or mismatched output.
8. **Critique:** BRAIN may perform its bounded cognitive critique. This is not G11 independent assurance.
9. **Compose result:** return a terminal BRAIN result preserving task/correlation identity, adapter and circuit attribution, termination reason, measured resource usage, uncertainty and verification state.
10. **Emit assurance evidence:** coordinate required content-free lifecycle/assurance events through G11's canonical interface. If durable assurance is required but unavailable or fails, protected activation remains non-active; the integration must not fabricate an audit success.
11. **Close:** release execution-scoped resources and prevent late adapter results from replacing an already-terminal outcome.

The current BRAIN synthetic runtime can support parts of this sequence, but the domain authority composition and durable G11 event path remain unresolved dependencies. D4 does not invent their APIs.

## 5. Authority and data-flow boundaries

| Domain/component | D4 responsibility | Prohibited responsibility |
|---|---|---|
| G01 | Supplies verified principal/key/delegation proof through canonical composition | BRAIN/INGA inventing identity or trust roots |
| Tenant authority | Supplies server-resolved tenant/membership context | Caller-supplied tenant claims treated as authority |
| G02 | Supplies policy, operation authorization, reviewer/delegation decisions | BRAIN/INGA making or caching approval decisions as authority |
| G03 / BRAIN | Validates tasks, orchestrates cognition, selects adapter, composes result | Granting permissions or authorizing protected effects |
| INGA | Performs the bounded computation declared by its pinned circuit | Registry mutation, memory access, policy decisions, tool execution, self-approval |
| G05 | Owns memory records, classification, consent, retrieval and lifecycle | INGA direct storage access or BRAIN bypassing G05 |
| G10 | Owns learning inputs/proposals/evaluation records under canonical schemas | Adapter self-approval, policy approval, model promotion or live weight activation |
| G11 | Owns independent assurance and durable lifecycle assurance | BRAIN internal critique represented as independent assurance |
| G12 | Owns version lineage/change governance and approved evolution | Runtime adapter silently mutating canonical genome/circuit |

Memory requests must route through G05 with canonical G01 → tenant → G02 authorization composition and G11 assurance as specified in D2. INGA receives only the bounded computation input it is authorized to receive; it receives no G05 credentials or storage handles.

Evaluation evidence must conform to D3/G10 v1.0.0 schemas. G10 `pass` means only that the evaluation result is pass; it is not policy approval, adaptation approval, release approval or authorization to activate a model/circuit.

## 6. Failure handling and terminal semantics

Failures are explicit, attributable and fail-closed. No exception, timeout, cancellation or malformed response may be converted into a successful answer.

| Failure condition | Required behavior |
|---|---|
| Unsupported adapter contract major/version | `unsupported`; no fallback |
| No eligible adapter / ambiguous registration | `rejected`; no invocation |
| Invalid task, schema or capability request | `rejected`; no invocation |
| Missing required canonical authority or assurance interface | `rejected` or `failed` as appropriate; no protected activation |
| Adapter unavailable before execution | `failed`; preserve provider/adapter failure code |
| Adapter malformed output or attribution mismatch | `failed`; discard output |
| Deadline exceeded | `timed_out`; late output discarded |
| Cancellation | `cancelled`; late output discarded |
| Resource limit exceeded | `failed` with a distinct resource-limit reason; terminate bounded work |
| Provenance/evidence invalid or incomplete | `rejected`/ `failed`; never fabricate evidence |
| G11 durable assurance coordination failure where required | fail closed; no protected activation |
| Internal orchestration invariant violated | `failed`; emit sanitized diagnostic and assurance event if available |

The D1 adapter terminal statuses are authoritative at the adapter boundary: `completed`, `rejected`, `failed`, `timed_out`, `cancelled`, `unsupported`. BRAIN maps these explicitly to its existing result envelope without collapsing distinct failure causes. If the existing BRAIN result schema cannot preserve the distinction, a versioned result-contract amendment is required before implementation; do not silently overload free-text fields.

Retry policy: no automatic retry by default. A future retry policy must be explicitly specified, bounded, idempotent, deadline-aware, and must not replay non-idempotent effects. D4's INGA computation path has no protected effects.

## 7. Resource and concurrency controls

- The composition root supplies trusted monotonic deadlines; caller timestamps are descriptive only.
- The runtime enforces hard input, output, iteration, memory/compute and concurrency limits independently of adapter claims.
- The adapter must check cancellation/deadline between bounded work units; runtime cancellation cannot depend solely on adapter cooperation.
- Every execution has an isolated resource budget. Concurrent executions cannot borrow or expand one another's budget.
- Output size and actual elapsed/resource usage are measured by the runtime where possible; adapter-reported usage is retained as attributed metadata, not blindly trusted.
- Queueing, admission control, fairness, backpressure and maximum in-flight execution counts require explicit deployment-profile values; D4 does not invent numeric defaults.
- No unbounded queue, unbounded retry, or unbounded parallel circuit evaluation is permitted.

## 8. Observability and evidence

Observability is designed around metadata and integrity, not indiscriminate content logging.

### 8.1 Correlation and trace context

Every execution and sub-operation must carry a correlation/trace context linked to task ID, execution ID, adapter ID, contract version, INGA build/circuit digest and terminal status. Trace context is correlation metadata, never an authorization credential.

### 8.2 Required events

Record structured lifecycle events for: task accepted/rejected; validation completed; adapter resolution success/failure; execution started; cancellation/timeout/resource stop; adapter terminal result; output validation; critique completion; result composition; assurance coordination outcome; execution closed.

Events must include timestamp from the trusted runtime clock, correlation identifiers, component/version identity, bounded duration/resource measurements, stable error code and outcome. Content, prompts, memory payloads, secrets, credentials, raw model outputs and Restricted information must not be emitted to ordinary logs or metric labels.

### 8.3 Metrics

Define bounded-cardinality metrics for execution counts by terminal status, adapter selection failures, adapter latency, total runtime latency, cancellation/timeouts, resource-limit terminations, output-validation failures, in-flight executions and assurance coordination failures. Do not use task IDs, principal IDs, tenant IDs, raw circuit names or other unbounded/sensitive values as metric labels.

### 8.4 Assurance and retention

Operational logs/metrics are not the authoritative audit ledger. G11 owns assurance evidence and durable audit coordination; G12 owns version/change lineage. Events must be content-minimized and integrity-protected according to those contracts. Retention, export destination, sampling, numeric SLOs and deployment-specific telemetry backend remain unresolved and must not be invented in D4.

## 9. Required conformance and adversarial tests

Before implementation can be accepted, tests must cover at least:

- Exact adapter contract negotiation; unsupported major/minor combinations; no silent fallback.
- Duplicate IDs, ambiguous matches, unregistered adapters and invalid descriptors.
- Exact build/circuit digest pinning and mismatch rejection.
- Capability subset matching and rejection of undeclared capabilities.
- Immutable request behavior and prevention of adapter mutation of validated input.
- Concurrent task isolation and registry immutability during execution.
- Pre-cancelled, mid-execution cancellation, deadline expiry, non-cooperative adapter and late-result discard.
- Input/output/resource limit enforcement independent of adapter-reported values.
- Every D1 adapter terminal status maps distinctly to BRAIN terminal status/reason.
- Malformed output, missing attribution, wrong contract version and invalid provenance.
- No automatic retry and no duplicate execution on replay.
- G05 access only through its canonical interface; Restricted data not exposed to INGA.
- G10 evaluation result cannot authorize model/circuit promotion or activation.
- BRAIN critique cannot claim G11 independent assurance.
- G11 assurance unavailable/failure behavior is fail-closed where required.
- Trace correlation and structured event completeness without content/secret leakage.
- No INGA path to tools, G09 effects, policy mutation, trust-root mutation or canonical G12 genome mutation.

## 10. Open decisions requiring authoritative resolution

These items must be resolved from canonical contracts or explicit Owner decisions before implementation; D4 does not guess:

1. Exact D1 contract document path and complete capability-negotiation schema, if not already represented in the accepted D1 artifact.
2. Whether BRAIN's result envelope is amended/versioned to preserve all six D1 adapter statuses without loss.
3. Canonical G01/tenant/G02/G11 composition-root interface names and typed request/response contracts.
4. Whether the first integrated adapter is restricted to one pinned deterministic INGA circuit or supports a configured allowlist of circuits.
5. Concrete runtime resource dimensions and deployment-profile limits.
6. G11 event durability/acknowledgement contract and behavior for non-protected cognitive results when the assurance service is unavailable.
7. Telemetry schema, retention, export and deployment-specific SLOs.
8. Whether any bounded retry is ever permitted for pure computation; default remains no retry.

## 11. D4 exit criteria

D4 may be submitted for Owner acceptance only when:

- The D1 adapter contract, D2 G05 contract and D3 G10 contract are cross-referenced without contradiction.
- Every interface has a named owner and no parallel authority is introduced.
- Registration, negotiation, orchestration, terminal mapping, cancellation, resource enforcement and observability are specified sufficiently for implementation.
- Open decisions are either resolved from authoritative sources or explicitly retained as blockers.
- The conformance matrix traces each invariant to a test and evidence source.
- The final artifact is read back from the exact committed SHA and its branch/base relationship is verified.

D4 acceptance would authorize only the next sequential design stage. It would not authorize implementation. D5 implementation authorization and D6 exact-SHA verification remain separate gates.

## 12. Current status

**D4 v0.1.0 is a draft, not accepted.** The source review confirms the existing BRAIN generic adapter/runtime path and identifies the missing integration capabilities. Canonical authority composition, G11 durable event interfaces, exact capability negotiation details and deployment resource/telemetry values remain open. No source code, workflow, database, production configuration or runtime activation is changed by this specification.
