# IROKA Cellular Architecture — A2 Read-Only Repository Reconciliation

**Document ID:** IROKA-CELL-A2-001  
**Version:** 0.1.0  
**Status:** Read-only assessment complete for the inspected cellular/Brain/INGA/G07/G08 candidate set; overall IROKA A2 remains PARTIAL / NOT CLOSED  
**Repository:** `akefadaka-git/iroka`  
**Canonical main SHA:** `911e4e0dd75d0f51d5f4200666064217c54f1793`  
**Canonical main tree:** `8d1695475a9164543da5fb8340ab95706fef92b8`

## 1. Executive determination

The adopted cellular direction is compatible with the existing IROKA Genome and constitutional authority model, provided the implementation distinguishes an INGA neurogenetic **computational cell** from a proposed independently schedulable **runtime cell**.

The repository already contains useful source candidates for bounded cognition, neurogenetic network evaluation, G07 agent identity, G08 workflow-graph validation and G08 durable orchestration. None of these candidates is a merged generic runtime-cell system. The inspected candidates are on open, draft, unmerged branches and have divergent ancestry from current `main`.

**No existing candidate should be merged, rebased, cherry-picked or transplanted wholesale.** The immediate implementation blocker is not the absence of a neural cell data type; it is the absence of an integrated, authority-safe runtime-cell manifest/registry/lifecycle/placement/scheduling boundary on current `main`.

## 2. Scope and method

Read-only inspection covered:
- current `main` tree, workspace manifest, Kernel source and architecture contracts;
- the Owner-ratified A1 and current A2 reconciliation artifacts;
- Brain PRs #26–#30 and G04 adapter PR #31;
- INGA PR #44 and its neurogenetic source/baseline;
- G07 PRs #118/#119;
- G08 workflow-graph PR #121 and durable coordinator PR #63, including trusted-time remediation PR #138.

Repository files, branch heads, PR metadata, commit comparisons, exact-head check-run metadata and selected workflow job steps were read. No source/runtime code, dependency, workflow, trust root, migration, production setting or existing PR state was changed. This report does not claim a fresh test run.

## 3. Canonical main baseline

### 3.1 Exact repository state

- `main`: `911e4e0dd75d0f51d5f4200666064217c54f1793`
- Tree: `8d1695475a9164543da5fb8340ab95706fef92b8`
- Recursive tree: 90 entries; response not truncated.
- `Cargo.toml` workspace members: `["crates/iroka-kernel"]`.
- Existing crate: `crates/iroka-kernel`.
- No `iroka-brain`, `iroka-inga` or `iroka-cell-runtime` crate exists on this main tree.
- No RuntimeCell manifest, runtime cell registry, tissue composition engine, organ runtime, cell placement scheduler or distributed cell transport exists on this main tree.

### 3.2 Existing Kernel and contracts

Current main contains Kernel modules for identity/credential verification, policy and governance, authorization decisions, Owner approval, security/trust lifecycle, audit storage and IGACMS/Genome handling. It also contains the normative G01, G02 and G11 contracts and cross-domain API/event/authorization documents.

These are a foundation, not proof that every production authority is complete. In particular, the current main policy primitive is not equivalent to the signed/versioned policy lifecycle proposed on PR #29. The A2 contracts require server-derived identity and tenant authorization, typed versioned boundaries, idempotency and correlated audit.

### 3.3 Main advanced since the A2 PR #146 base

The A2 PR #146 base is `6b7004c897907f5ca40de58fee7222732fd7cde0`. Current main is exactly two commits ahead and zero behind that base. The two-commit delta adds `.github/workflows/iroka-production-readonly-preflight.yml` (154 lines). This is a read-only preflight workflow; it does not change the cellular runtime architecture.

PR #146's branch is therefore stale relative to current main and must not be treated as an exact-current-main integration base without a separately authorized reconciliation. No rebase was performed.

## 4. Existing candidate reconciliation

### 4.1 Brain cognitive core — PR #27

- Branch: `feat/brain-a3-b01-cognitive-core`
- Current head: `5c551a7ab023b05adf98022903cdc0ea8640ae02`
- PR: open / draft / unmerged; base `main` at `1a6f30cc3e64b8551f8e725c4cad8fcc3fa2c472`.
- Comparison to current main: 13 commits ahead, 6 behind; diverged.
- Changed files: workspace manifest/lockfile and `crates/iroka-brain` crate/source.
- Exact-head check: run `46128473927`, completed SUCCESS; formatting, all-target compile, production feature check, workspace tests and Clippy passed.

**Disposition — REUSE AS A SOURCE CANDIDATE, NOT AS A MERGE BASE.** The Brain provides typed task/result/plan/critic contracts, bounded execution controls and a deterministic fake adapter. It rejects caller-supplied identity/tenant/policy references and excludes external providers, persistence, delegation and protected effects in its first slice. It is G03 cognitive runtime, not a general cell registry or scheduler.

### 4.2 INGA neurogenetic model — PR #44

- Branch: `feat/inga-neurogenetic-a3-foundation`
- Current head: `760cba77d38c4bab26045a39c4af16651fe91034`
- Base: Brain PR #27 head `5c551a7ab023b05adf98022903cdc0ea8640ae02`.
- PR: open / draft / unmerged.
- Comparison to current main: 43 commits ahead, 6 behind; diverged.
- Changed files: Rust workflow, Brain integration, `crates/iroka-brain/src/neurogenetic.rs`, and `docs/inga/INGA-IMPLEMENTATION-BASELINE-v1.1.0.md`.
- Exact-head workflow: run `46232867237`, exact SHA `760cba77...`, completed SUCCESS. Job steps confirm formatting, all-target compilation, production-feature exclusion, complete tests and Clippy.

The INGA source defines `ComputationalCell`, `CellKind`, `BrainRegion`, `CellStatus`, activation functions, synapse polarity, bounded `NeuralNetwork` and `NeuralCircuit`, plus memory, learning and adaptation proposal contracts. The inspected baseline explicitly retains G01–G12 ownership and excludes memory persistence, G07 delegation, G08 durable workflow state, G09 protected effects, live training, neural-weight mutation and autonomous adaptation.

**Critical semantic distinction:** INGA's `ComputationalCell` is a node inside a G03 neural network/circuit. It is not an independently authenticated, schedulable workload. The new architecture must use distinct concepts:
- `ComputationalCell`: an INGA/G03 neural node within a bounded network/circuit.
- `RuntimeCell`: the proposed independently schedulable workload with manifest, workload identity, resource budget, lifecycle and execution placement.

A RuntimeCell may host an INGA neural circuit through a versioned G03 adapter. Tissue composition coordinates RuntimeCells; neural-network topology composes INGA computational cells. These layers must not be conflated.

**Disposition — ADAPT / PRESERVE.** Reuse INGA's bounded neural structures and proposal types through an adapter. Do not replace or rename its computational cells as runtime workers. The successful exact-head CI is scoped to this branch and does not establish compatibility with current main.

### 4.3 G07 agent principal — PR #118; CI matrix — PR #119

PR #118:
- Head `f8bbb60f0c27e6e84ec277f9cef79652f5ad17ea`.
- Base: `implementation/a3-g06-perception-transform` at `90a98583385db70599f9d567bb5627bfd096fb5a`.
- Open / draft / unmerged; exact-head run `44144073056` SUCCESS.
- Adds G07 agent principal identity binding, runtime-instance binding and credential-registry snapshot checks.

PR #119:
- Head `bbd971f35cf6b19be53921cfbb75c1a54912250c`.
- Base: PR #118 head.
- Open / draft / unmerged; Rust, GENESIS and supply-chain checks passed on the stated exact head (runs `44230909623`, `44230909526`, `44230909625`).

Both are on a stacked Genome A3 line and diverged from current main. G07 agent identity does not grant capability or execution authority.

**Disposition — ADAPT CONDITIONALLY.** G07 applies when a RuntimeCell acts as a governed agent or delegated subagent. Not every RuntimeCell is an agent. Generic workload identity remains a G01 concern; G07 must not become the universal cell identity provider.

### 4.4 G08 workflow graph — PR #121

- Head: `0dbe0d58f312ef5ddf2be5d3f6b7dde6569d566b`.
- Base: PR #119 head `bbd971f35cf6b19be53921cfbb75c1a54912250c`.
- Open / draft / unmerged; diverged from current main (445 ahead, 6 behind).
- Exact-head Rust, GENESIS, supply-chain and G08 graph checks passed; Rust run `44237721339`, GENESIS `44237721347`, supply-chain `44237721471`, G08-specific `44237722359`.

The G08 workflow-graph evaluator validates immutable graph structure, registry binding, provenance, dependency semantics, checkpoints and deterministic topological ordering. Its source explicitly says it does not schedule, invoke, authorize or perform node operations.

**Disposition — ADAPT CONDITIONALLY.** This is a potential static tissue-graph validation substrate, not the runtime-cell scheduler, transport or executor. It must be reconciled to current main and its authoritative registry interfaces before reuse.

### 4.5 G08 durable coordinator — PR #63 and PR #138

- PR #63 current head: `ab067f988c0b69944aa1eac5b289ec10e69bef63`.
- Base: main at `1a6f30cc3e64b8551f8e725c4cad8fcc3fa2c472`.
- Open / draft / unmerged; diverged from current main (87 ahead, 6 behind).
- Exact-head run `46168294772` SUCCESS.
- PR #138 trusted-time remediation was merged into the PR #63 branch, not into main; it closed after exact-head run `44897779739` SUCCESS on `c7815f1c7772fff618fd08328e35037ac75064bb`.

PR #63 provides a durable workflow/task coordinator, worker proof/replay controls, trusted-clock integration and SQLite persistence. Its own scope notes remaining production anti-rollback anchoring, production time-source custody, live G01/G02/G05/G11 integration and independent security review.

**Disposition — ADAPT CONDITIONALLY.** G08 is the durable orchestration owner. A cell runtime must not build a second workflow database or scheduler-of-record. The PR #63 candidate is not a current-main runtime baseline and must not be merged wholesale.

### 4.6 Brain architecture and G04 adapter proposals — PRs #26 and #31

PR #26 is open/draft/unmerged on `architecture/brain-a1-a2-proposal`, based on the Owner-approved IGACMS architecture branch; current head `774bc75f751b8e80e6135c349fb78394c02cf4fa`. Against current main it is 26 ahead and 121 behind. PR #31 is stacked on this Brain architecture branch and is also diverged. These documents establish G03 ownership and explicit G04/G05/G06/G07/G08/G09/G10/G11/G12 boundaries, but are not integrated runtime code.

**Disposition — PRESERVE AS ARCHITECTURE SOURCE.** Do not use the old branch as a code integration base without exact lineage reconciliation.

## 5. Cellular ownership model confirmed by A2

| Concern | Owner / boundary | Cellular implication |
|---|---|---|
| Runtime workload identity | G01 | Authenticate the workload; cell ID alone is not identity |
| Agent identity/delegation | G07 | Applies only to agent/subagent cells |
| Policy, risk, approvals, capability permission | G02 | Manifest never grants permission |
| Cognitive reasoning and neural cells | G03 / Brain / INGA | INGA computational cells are internal neural nodes |
| Knowledge and evidence | G04 | Cell uses authorized references; no private source store |
| Memory | G05 | No cell-owned canonical memory database |
| Perception | G06 | Observations remain typed, provenance-bound and untrusted until validated |
| Durable workflow/task lifecycle | G08 | No duplicate workflow engine in cell runtime |
| Protected effects | G09 | Side effects only through separately authorized boundary |
| Learning/evaluation | G10 | Outcomes and adaptation proposals evaluated under G10 |
| Independent assurance/audit | G11 | Cell self-checks cannot self-certify |
| Versioned evolution/promotion | G12 | Runtime growth cannot self-modify or self-promote |

### 5.1 Registry authority remains an A2 decision

A runtime registry may maintain a derived operational index of currently admitted cells and health/placement state. It must not become a new source of identity, policy, agent authority or constitutional version truth.

The authoritative source for cell artifact admission, manifest approval, compatibility, promotion and revocation must be explicitly assigned across G02/G07/G12 with G11 evidence. The current inspected code does not establish a complete, integrated owner-approved cell registry contract. **Do not implement the registry until this decision is resolved.**

## 6. Reuse / adapt / missing / blocked register

| Component | Disposition | Evidence / reason |
|---|---|---|
| Kernel identity, governance and audit primitives | Reuse through verified interfaces | Present on main, but full operational authority is not complete |
| Brain task/result/plan/critic contracts | Adapt | PR #27; exact-head CI passes, but branch is divergent and unmerged |
| INGA computational cells, neural networks/circuits | Reuse through G03 adapter | PR #44; exact-head CI passes; not generic RuntimeCells |
| G07 agent principal | Adapt for agent/subagent RuntimeCells only | PR #118/#119; stacked branch, not universal workload identity |
| G08 graph validator | Adapt for static tissue DAG validation | PR #121; validator only, not scheduler |
| G08 durable coordinator | Reuse only after dependency and lineage review | PR #63/#138; stale branch and integration/security blockers |
| RuntimeCell manifest and task/result contract | Missing | No current-main implementation |
| Cell admission/registry and lifecycle engine | Missing / authority decision open | No current-main implementation; registry authority not frozen |
| In-process execution supervisor | Missing | No current-main implementation |
| Distributed worker transport and placement | Missing | No current-main implementation or integrated G01/G02/G11 boundary |
| Tissue/organ composition runtime | Missing | G08 graph candidate validates graphs only; no runtime composition |
| Resource isolation, quotas and failure containment | Missing as an integrated cell-runtime capability | Existing bounded components are scoped to their own subsystems |
| Dynamic controlled growth | Missing | No approved cell admission/promotion/revocation runtime |

## 7. A2 blockers and stop conditions

1. **Cell terminology:** preserve the distinction between INGA `ComputationalCell` and RuntimeCell in all schemas, code and documentation.
2. **Registry authority:** resolve who owns canonical admission, manifest signing, compatibility, revocation and promotion; the active runtime registry must be derived, not sovereign.
3. **G01 workload identity:** verify a supported workload principal lifecycle for generic RuntimeCells; do not require G07 agent identity for every cell.
4. **G02 policy lifecycle:** current-main policy primitives are not sufficient proof of a production signed policy lifecycle; PR #29 remains a candidate.
5. **G08 orchestration:** distinguish static graph validation from durable workflow execution. PR #63 is not merged and its branch is six commits behind current main.
6. **Distributed trust:** define remote worker authentication, replay prevention, policy freshness, audit delivery and fail-closed behavior before distributed execution.
7. **G10/G12 adaptation:** adaptive runtime behavior must be limited to pre-approved strategies. Learning, weight changes, artifact promotion and self-replacement require their own owner-approved gates.
8. **Branch ancestry:** PRs #27–#31, #44, #118/#119 and #121 are divergent/stacked candidates. Passing branch CI is not current-main compatibility evidence.
9. **A2 PR #146 lineage:** the existing A2 reconciliation branch was based on main `6b7004c...`; current main is two commits ahead. The branch was not rebased.

## 8. Recommended A3 entry sequence — proposal only

After A2 Owner disposition of the registry and identity boundaries:

1. Pin exact current-main SHA and selected, narrowly ported source interfaces.
2. Define RuntimeCell manifest/task/result schemas with strict validation and no embedded authority.
3. Define G01 workload identity binding and G02 admission-policy interface.
4. Define derived registry and lifecycle transitions with G11 audit hooks and G12 artifact/version governance.
5. Implement deterministic local RuntimeCell supervisor first; no distributed workers or provider activation.
6. Add tissue graph validation using the approved G08 graph contract, then delegate durable state to G08.
7. Integrate one INGA neural circuit as a G03 workload hosted by a RuntimeCell.
8. Add adaptive strategy selection only from approved manifests/strategies; keep learning and promotion external to G10/G12.
9. Add distributed execution only after local conformance, remote identity, replay, audit, policy freshness and isolation are independently verified.

This sequence is a proposed dependency order, not A3 authorization.

## 9. Final disposition

- **Architecture direction:** adopted by Owner: adaptive cells, hybrid execution, dynamic controlled growth.
- **Cellular A1 document:** saved as draft for review at `docs/architecture/IROKA-CELLULAR-INTELLIGENCE-ARCHITECTURE-v0.1.0.md`.
- **A2 cellular repository inspection:** complete for the candidate set listed in this report.
- **A2 registry-authority decision:** OPEN.
- **A2 current-main integration readiness:** PARTIAL / NOT CLOSED.
- **A3 cellular runtime implementation:** NOT STARTED.
- **Merge, deployment, production activation and external provider activation:** NOT performed or authorized by this report.

No source implementation, dependency, workflow, branch rebase, merge or deployment was performed as part of this reconciliation.
