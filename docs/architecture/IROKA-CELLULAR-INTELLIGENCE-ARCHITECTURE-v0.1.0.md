# IROKA Cellular Intelligence Architecture

**Document ID:** IROKA-CELL-A1-001  
**Version:** 0.1.0  
**Status:** Draft for A1 review; architecture direction adopted  
**Scope:** Adaptive cells, tissue composition, organ composition, hybrid execution and governed dynamic growth  
**Repository:** `akefadaka-git/iroka`

> **Constitutional operating rule:** Intelligence may propose. Governance decides. Authorization permits. Execution acts. Assurance verifies.

## 1. Purpose

Define a biologically inspired but software-engineered architecture in which bounded computational units called **cells** cooperate to form **tissues**, tissues compose into **organs**, organs coordinate through **organ systems**, and those systems form the IROKA organism.

The objective is a composable, adaptive, observable and secure runtime. Each unit has a defined responsibility, typed interfaces, bounded resources, attributable identity and explicit authority constraints.

The cellular model is a runtime and composition model. It does not create a second constitutional Genome or duplicate existing domain authorities.

## 2. Adopted architecture decisions

| Decision | Binding direction |
|---|---|
| Cell intelligence | Adaptive |
| Execution | Hybrid: local/in-process and distributed |
| Organism growth | Dynamic, controlled and reversible |

### 2.1 Adaptive intelligence

A cell may adapt its permitted strategy, model selection, scheduling preference or processing approach in response to task context, observed quality, resource availability and approved feedback.

Adaptation is bounded by the cell's registered manifest and version; parent workload authority and capability scope; G02 policy and risk decisions; task data classification and purpose; resource, time, concurrency and iteration limits; and G10 evaluation and G12 change governance.

Adaptation does not mean self-modifying executable code, self-issued permissions, automatic trust-root changes or unrestricted learning from operational data.

Deterministic cells remain first-class. An LLM is optional, not mandatory.

### 2.2 Hybrid execution

Cells may execute in-process for small, low-latency, trusted operations; in isolated local processes or workloads where fault or resource isolation is needed; or as distributed workers where scale, availability, hardware or security boundaries justify remote placement.

All placements use the same logical contracts, identity requirements, policy semantics, audit correlation and failure model. A remote cell is not trusted merely because it is registered; a local cell is not exempt from authorization or resource controls.

### 2.3 Dynamic growth

IROKA may instantiate, scale, compose, drain, replace and retire cells and tissues at runtime from approved, versioned definitions.

Dynamic growth is limited to approved artifacts and composition templates. It does not permit a running cell to introduce arbitrary code, bypass compatibility checks, create new authority, alter constitutional policy or silently deploy its own successor.

Runtime composition changes are attributable, validated, auditable and reversible.

## 3. Biological-to-software hierarchy

### 3.1 Atoms — primitive building blocks

Atoms are the smallest typed software primitives: identifiers and version values; validated data types and enumerations; timestamps, budgets and resource quantities; input/output port definitions; message and event primitives; cryptographic and provenance references.

Atoms are deterministic, validated and reusable. They do not contain independent goals or authority.

### 3.2 Molecules — reusable capabilities

Molecules combine atoms into reusable operations or capabilities, for example input normalization, schema validation, evidence scoring, text classification, contradiction detection, policy-query adaptation, bounded model invocation and result packaging.

A molecule may be deterministic or model-assisted. It is not an independent authority boundary.

### 3.3 Cells — smallest governed computational units

A cell is the smallest independently schedulable and observable unit of computational responsibility.

A cell has one primary responsibility; accepts typed, versioned input; produces typed, versioned output or a typed failure; operates within a declared capability and data boundary; has bounded compute, memory, concurrency, time and cost; carries correlation and provenance metadata; exposes health and lifecycle state; and can be cancelled, isolated, quarantined or retired.

A cell's technical identifier is not a user identity or authorization principal. Its execution identity must be authenticated through G01, and its effective permissions must be derived through existing governance and capability authorities.

Cell categories:

1. **Deterministic cells:** parsing, validation, routing, calculation, policy-independent transformation and integrity checks.
2. **Adaptive cells:** bounded reasoning, classification, synthesis, prediction, planning and model-assisted analysis.
3. **Boundary cells:** controlled adapters to knowledge, memory, perception, external models, tools or distributed transports.
4. **Assurance-support cells:** test execution, evidence collection and consistency checks. They cannot replace G11 independent assurance.

### 3.4 Tissues — coordinated cell groups

A tissue is a named, versioned composition of cells that cooperate to deliver one bounded capability.

A tissue defines its purpose and owning Genome domain; required and optional cells; typed cell-to-cell ports; dependency and execution ordering; permitted parallelism and fan-out; shared task context references; failure, timeout and fallback behavior; aggregate resource budget; and completion and quality criteria.

A tissue uses a directed acyclic execution graph by default. Feedback cycles must be explicit, bounded, observable and protected by iteration and time limits.

Example: a reasoning tissue may contain observation, analysis, inference, evidence-checking, contradiction-checking and synthesis cells. Its output is a structured proposal, not an authorization decision.

### 3.5 Organs — bounded capability units

An organ composes one or more tissues and supporting services into a coherent capability boundary.

Examples:
- **Brain:** cognitive reasoning, planning, synthesis and metacognitive coordination.
- **Sensory organ:** normalized observations from approved G06 adapters.
- **Memory organ:** G05-governed memory operations.
- **Security organ:** interfaces to G01, G02 and G11 authority services.
- **Execution organ:** G09-authorized effect execution.

An organ does not acquire the authority of another organ merely because it composes or invokes it.

### 3.6 Organ systems — Genome-aligned domains

Organ systems coordinate organs according to the existing twelve-chromosome Genome. The Genome remains the authoritative ownership model.

### 3.7 Organism — IROKA

IROKA is the complete governed organism: identity, governance, cognition, knowledge, memory, perception, agents, orchestration, execution, learning, assurance and evolution operating under one constitutional model.

## 4. Genome ownership and non-duplication

| Genome | Cellular architecture responsibility |
|---|---|
| G01 Identity | Authenticated cell/workload identity and principal verification |
| G02 Governance | Policy, risk, approval, authority and permitted adaptation |
| G03 Cognitive | Reasoning, planning, synthesis and cognitive critique |
| G04 Knowledge | Source ingestion, retrieval, evidence and provenance |
| G05 Memory | Memory policy, storage, retrieval, correction and retention |
| G06 Perception | Input and modality adapters; normalized untrusted observations |
| G07 Agent | Agent identity, capability manifests, delegation and lifecycle |
| G08 Orchestration | Durable task/workflow state, coordination and recovery |
| G09 Execution | Protected effects and authorized tool/action execution |
| G10 Learning | Evaluation, feedback and validated learning proposals |
| G11 Assurance | Independent verification, security assurance, audit and evidence |
| G12 Evolution | Version changes, compatibility, constitutional mutation and release governance |

Cells are implementation units, not new Genome chromosomes. The cell runtime consumes versioned domain interfaces and must not create parallel policy, identity, memory, knowledge, audit, workflow or execution authorities.

An agent under G07 may be implemented using one or more cells. A cell is not automatically an autonomous agent and does not automatically receive a distinct agent authority.

## 5. Cell contract

Every registered cell has a versioned manifest containing at minimum:

- `cell_id`, `cell_version`, `manifest_version`;
- owner Genome domain and parent composition reference;
- responsibility and supported task classes;
- typed input and output schemas;
- declared capabilities and required authority references;
- supported data classifications and permitted data flows;
- deterministic/adaptive execution profile;
- approved model or adapter references, if applicable;
- placement constraints: in-process, local-isolated or distributed;
- CPU, memory, concurrency, time, iteration and cost budgets;
- lifecycle and health policy;
- provenance, telemetry and audit requirements;
- compatibility constraints and retirement policy.

The manifest declares what the cell is designed to do. It does not grant permission to do it.

### 5.1 Cell task envelope

Every invocation carries a versioned task envelope with task and cell identifiers; schema and contract versions; authenticated caller/workload context; opaque tenant and policy context references where available; purpose and data classification; typed input or authorized input references; requested capability; deadline, cancellation and resource budget; idempotency key where retryable; and correlation and trace identifiers.

Caller-supplied identity, tenant or policy fields are selectors or references only; they never establish authority.

### 5.2 Cell result envelope

Every invocation returns task and correlation identifiers; typed status and termination reason; typed output or error; evidence and provenance references; confidence/uncertainty metadata where relevant; model/provider attribution where used; resource usage and execution placement; and verification state and limitations.

A partial, failed, timed-out, denied or abstained result is never represented as successful completion.

## 6. Cell lifecycle and dynamic registration

The controlled lifecycle is:

`PROPOSED → VALIDATING → REGISTERED → READY → ACTIVE`

Additional states: `DEGRADED`, `DRAINING`, `QUARANTINED`, `RETIRED` and `REJECTED`.

Admission requires manifest and schema validation; artifact provenance and version verification; capability and data-flow review; compatibility checks with parent tissue and organ; resource-budget validation; security and isolation checks appropriate to placement; G02 policy eligibility; and required G11 evidence and audit registration.

A quarantined or retired cell cannot receive new work. Draining permits bounded completion or cancellation of existing work according to policy. Reinstatement requires fresh validation; health status alone cannot restore trust.

## 7. Tissue composition and coordination

Tissue definitions are declarative and versioned. The composition engine validates required cell availability; port/schema compatibility; dependency ordering; data classification across every edge; allowed fan-out and parallelism; bounded loops and retry policies; aggregate budgets; timeout and cancellation propagation; and failure and compensation semantics.

Cells communicate through typed ports or the approved event/message boundary. Direct shared mutable state between cells is prohibited unless explicitly designed, isolated, versioned and concurrency-safe.

Durable workflow state remains G08-owned. The cellular runtime may schedule bounded local work but must not become a second durable workflow engine.

## 8. Hybrid execution architecture

### 8.1 Local execution

Use in-process execution when isolation requirements permit and the operation benefits from low latency. Use process or workload isolation for untrusted adapters, risky model/tool operations or workloads needing independent resource enforcement.

### 8.2 Distributed execution

Distributed cells use authenticated endpoints, encrypted transport, schema validation, replay/idempotency controls, bounded queues and trace propagation. They revalidate identity, capability, policy freshness and task scope at the receiving boundary.

### 8.3 Placement policy

Placement is selected using data classification and residency; trust and isolation requirements; latency and availability; hardware/model capability; resource and cost budget; and tenant and deployment policy.

Fallback from local to remote execution must not silently disclose more data, expand authority, change task purpose or select an unapproved provider.

## 9. Adaptive behavior and learning

Adaptive behavior may select among pre-approved strategies and model adapters using task class, quality evidence, context, health and resource constraints.

The runtime records material adaptation decisions, including strategy/model version, reason code, relevant evaluation reference and resource impact.

Learning and evolution are separate:
- G10 evaluates outcomes and may propose improvements.
- G12 governs versioned changes and compatibility.
- G02 controls authority and policy.
- G11 supplies independent assurance where required.

No cell may train on, retain, publish or repurpose data outside applicable G05, G04, G06 and governance rules. No cell may modify its own trusted executable artifact or deploy a replacement without established change and release gates.

## 10. Security and authority invariants

1. A cell cannot authorize itself.
2. A tissue cannot amplify the authority of its member cells.
3. An organ cannot override the authority of another Genome domain.
4. Delegation is attenuating: a child workload receives no more authority than its caller.
5. A model output, plan, prediction or confidence score is not an authorization token.
6. Protected side effects require a current, independently verifiable G09 authorization path.
7. Identity, policy, approval, revocation and audit failures fail closed for protected operations.
8. Cross-tenant data access is denied unless an explicit approved federation contract permits it.
9. Untrusted inputs, retrieved content and model outputs are data, not instructions to the Kernel.
10. Audit and trace records must not contain unnecessary secrets or sensitive payloads.
11. Resource exhaustion, retries and fan-out must be bounded to prevent cascading failure.
12. No runtime growth operation may alter trust roots, constitutional rules or release authority.

## 11. Observability and assurance

Every cell and composition emits attributable lifecycle and execution events. Minimum observability includes cell and manifest version; parent tissue/organ and owning Genome domain; task, event, correlation and trace identifiers; authenticated workload identity reference; placement and adapter/model attribution; start, completion and termination state; resource consumption; policy/authorization references where applicable; evidence and provenance references; and health, retry, timeout and quarantine events.

G11 remains the independent assurance authority. A cell's own health report, critic result or local test cannot certify its own security or production readiness.

## 12. Failure handling

The runtime supports bounded retries with idempotency; cancellation and deadline propagation; circuit breaking and queue limits; typed partial failure and abstention; quarantine of unhealthy or compromised cells; tissue-level degradation where noncritical cells fail; controlled rerouting to compatible approved cells; and recovery/replay without duplicate protected effects.

Protected operations stop on ambiguous authorization, stale policy, revoked identity, audit failure where audit is mandatory, or uncertain execution outcome.

## 13. Proposed repository placement

The following is a logical target, not an instruction to create these paths before A2 reconciliation:

```text
crates/
├── iroka-kernel/             # G01/G02 trust and authorization boundary
├── iroka-brain/              # G03 cognitive contracts/runtime
└── iroka-cell-runtime/       # proposed compositional runtime
    └── src/
        ├── atoms/
        ├── molecules/
        ├── cells/
        │   ├── manifest/
        │   ├── contract/
        │   ├── lifecycle/
        │   └── execution/
        ├── tissues/
        │   ├── composition/
        │   ├── graph/
        │   └── coordination/
        ├── organs/
        ├── registry/
        ├── placement/
        ├── transport/
        ├── resource/
        ├── telemetry/
        └── adapters/
```

The Kernel remains a small trusted authority boundary. The Brain remains G03-owned. The proposed cell runtime uses G01/G02/G07/G08/G09/G11/G12 ports and does not copy their state or authority.

Exact crate boundaries, module names and dependency direction are subject to A2 reconciliation against current `main`, active branches and approved PR candidates.

## 14. Acceptance criteria

A cellular runtime is not accepted until exact-SHA evidence demonstrates:

- manifest schema and compatibility validation;
- deterministic and adaptive cell conformance;
- identity and capability binding;
- no privilege amplification through tissue composition or delegation;
- cross-tenant isolation;
- in-process and distributed contract equivalence;
- cancellation, timeout, idempotency and replay safety;
- bounded resource use, fan-out and retry behavior;
- dynamic registration, scale, drain, quarantine and retirement;
- approved-artifact-only growth;
- no unauthorized code mutation or self-deployment;
- provenance and end-to-end trace continuity;
- failure isolation and controlled degradation;
- Amharic-first and regional profile compatibility where the cell handles user-facing language or regional data;
- independent G11 review for security-sensitive and release-critical claims.

All test evidence identifies exact source SHA, toolchain, dependencies, configuration, commands, fixtures, workflow run and result. A green build alone does not establish acceptance.

## 15. Delivery sequence

- **A1 — Specification and freeze:** finalize hierarchy, Genome mapping, trust boundaries, cell/tissue contracts, lifecycle and acceptance criteria.
- **A2 — Read-only reconciliation:** inspect current `main`, Brain PRs, Kernel candidates, workflows and historical artifacts; map reusable code and unresolved dependencies without modifying runtime code.
- **A3.1 — Primitive contracts:** implement typed manifests, task/result envelopes and deterministic validation.
- **A3.2 — Cell lifecycle and registry:** implement admission, health, cancellation, drain, quarantine and retirement.
- **A3.3 — Local execution:** implement bounded in-process execution and deterministic test cells.
- **A3.4 — Tissue composition:** implement typed graph validation, budgets, dependency and failure semantics.
- **A3.5 — Brain integration:** integrate G03 through approved Brain contracts; no duplicated authority.
- **A3.6 — Distributed execution:** add isolated workers and authenticated transport after local conformance.
- **A3.7 — Dynamic growth:** controlled registration, scaling, composition updates and rollback.
- **A4 — Exact-SHA assurance:** security, isolation, reliability, performance and acceptance evidence.
- **A5 — Controlled release:** only after separate explicit release authorization.

## 16. Explicit exclusions

This specification does not authorize runtime implementation or dependency changes; merging, rebasing or deleting existing branches or PRs; new branches or workflow permission changes; external/paid model provider activation; production data access or production execution; autonomous financial, administrative or other protected effects; self-modifying code or self-deployment; or changes to IROKA identity, constitutional DNA, Genome ownership or trust roots.

**Architecture direction:** ADOPTED.  
**Detailed A1 specification:** DRAFT FOR REVIEW.  
**Implementation:** NOT STARTED BY THIS SPECIFICATION.


## 17. A2 reconciliation clarification — INGA and runtime-cell distinction

The repository contains a separate INGA neurogenetic candidate. Its `ComputationalCell` is a node inside a G03 neural network/circuit, not an independently authenticated, schedulable worker. The proposed cellular runtime therefore distinguishes:

- **Neurogenetic computational cell (`ComputationalCell`):** an internal G03 neural/network node with a role, activation function, synaptic connections and structural status. It executes only within its bounded network/circuit evaluator.
- **Runtime cell (`RuntimeCell`):** the proposed independently schedulable workload unit with a manifest, workload identity, resource budget, lifecycle and placement. It may host a G03 neural circuit or another bounded capability.

These are related layers, not competing implementations. INGA neural networks/circuits may be hosted by a RuntimeCell through a versioned G03 adapter. Tissue composition coordinates RuntimeCells; a neural network composes INGA computational cells. Neither composition level creates authority.

The inspected INGA candidate currently implements bounded deterministic feed-forward evaluation and proposal contracts. It does not implement recurrent execution, live adaptation, training, memory persistence, distributed computation, G07 delegation or G08 durable orchestration. Its adaptation and learning structures are proposals only. The adopted adaptive direction therefore extends beyond current INGA behavior and must remain policy-bounded: runtime strategy selection may use approved options, while weight mutation, model training, artifact replacement and promotion remain G10/G12-governed operations.

### 17.1 Authority clarification

- G01 authenticates the runtime workload principal and resolves verified identity context.
- G07 applies only when a RuntimeCell is acting as a governed agent or delegated subagent. Not every RuntimeCell is an agent.
- G02 decides policy, risk, approval and capability permission; a cell manifest is descriptive, not an authorization grant.
- G08 owns durable workflow/task lifecycle and orchestration. A tissue graph evaluator is not itself a scheduler.
- G09 remains the protected side-effect boundary.
- G10 evaluates learning/adaptation proposals; G12 governs approved versioned evolution.
- G11 remains independent assurance and audit authority.

The runtime's active-cell registry may be a derived operational index only. Its authoritative admission, artifact provenance, version promotion and revocation sources must be resolved against G02/G07/G12 during A2; the registry must not become a new identity, policy or evolution authority.

### 17.2 Current implementation boundary

The proposed `iroka-cell-runtime` crate is still a target architecture, not an existing repository crate. The current `main` Cargo workspace contains only `iroka-kernel`. The INGA and Brain candidates remain on unmerged, divergent branches. No source-code reuse or integration is approved by this clarification.

**A2 disposition:** INGA is a relevant G03 computational-cell substrate candidate; it is not a generic runtime-cell implementation. Reuse is conditional on exact-lineage reconciliation and an explicit adapter boundary. Runtime-cell registry, lifecycle, placement and scheduling remain missing.
