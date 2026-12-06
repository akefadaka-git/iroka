# IROKA RuntimeCell — Owner Decision and A3.1 Contract Slice

**Decision ID:** IROKA-CELL-A2-OWNER-001  
**Implementation slice:** A3.1  
**Status:** Owner-approved boundary; contract implementation in progress  
**Repository:** ake fadaka-git/iroka

## 1. Owner decision

The Owner approves the following ownership map for the RuntimeCell architecture:

| Concern | Authority owner | RuntimeCell boundary |
|---|---|---|
| Runtime workload identity | G01 | Authenticates the workload principal; a cell identifier is not identity |
| Policy, risk, approval and capability permission | G02 | A manifest declares design intent but never grants permission |
| Agent identity and delegation | G07 | Applies only when a RuntimeCell is acting as a governed agent/subagent |
| Durable task/workflow lifecycle | G08 | RuntimeCell contracts do not create a second durable workflow authority |
| Protected side effects | G09 | No effect execution in the A3.1 contract slice |
| Learning and adaptation evaluation | G10 | Adaptation proposals are not self-approved or directly applied |
| Independent assurance and audit | G11 | Cell-local checks cannot self-certify or replace independent evidence |
| Artifact versioning, compatibility, promotion and evolution | G12 | No self-modification, self-promotion or autonomous artifact replacement |

This approval closes the A2 ownership-map decision for the cellular contract boundary. It does not assert that every owner service is already integrated or production-ready.

## 2. Authority invariants

1. RuntimeCellManifest is a declaration of responsibility, schemas, capabilities, data classes, execution modes and resource bounds. It is not an admission certificate, credential or permission grant.
2. cell_id, caller references, tenant/policy references and correlation identifiers are selectors. They do not authenticate a principal.
3. G01 must authenticate the workload principal; G02 must independently decide whether a requested capability is permitted in context.
4. G07 is conditional: ordinary computational RuntimeCells do not become agents by virtue of being cells.
5. G08 remains the durable workflow/task authority. A3.1 only defines invocation/result envelopes and deterministic shape/bounds checks.
6. G09 effects, G10 learning decisions, G11 independent assurance and G12 artifact promotion remain outside this contract implementation.
7. The operational registry, when later implemented, is a derived index only. Canonical artifact admission, compatibility, promotion and revocation must use the approved G02/G12 authorities with G11 evidence; no registry authority is introduced by A3.1.
8. INGA ComputationalCell remains a G03 neural-network node. RuntimeCell is a distinct workload contract and may host an INGA circuit through a later versioned adapter.

## 3. A3.1 implementation scope

A3.1 adds authority-neutral Rust contracts in the existing iroka-kernel crate:
- typed RuntimeCellManifest;
- bounded ResourceBudget;
- typed CellTaskEnvelope;
- typed CellResultEnvelope;
- deterministic manifest, task and result envelope validation, including input/output schema-reference binding (JSON payload validation is delegated to a later schema-aware adapter);
- explicit task status, termination, execution placement, data classification, model attribution and producer verification-claim types (only unverified or locally checked; G11 assurance remains external);
- unit tests for valid manifests/tasks/results, malformed versions, undeclared capabilities, resource escalation, correlation mismatch and false success envelopes.

A3.1 intentionally does not add a registry, lifecycle engine, scheduler, worker, transport, model/provider adapter, memory store, autonomous learning, protected effect executor, migration or production configuration. It adds no dependency and does not modify the Genome or trust roots.

## 4. Acceptance and stop conditions

A3.1 is complete only when the exact candidate SHA passes formatting, locked all-target compilation, production-feature checks, the full workspace test suite and Clippy with warnings denied. Review must confirm that task validation is structural only and never presented as authentication or authorization.

Stop if a proposed change adds authority to the manifest, trusts caller-supplied identity/policy fields, merges INGA computational cells with RuntimeCells, creates a second durable workflow authority, or introduces any excluded execution/effect/provider capability.

## 5. Branch and release discipline

Work remains on the existing branch architecture/a2-implementation-contract-reconciliation. No new branch, rebase, PR merge, deployment or production activation is part of this approval. PR #146 remains a draft reconciliation vehicle; current-main ancestry must be re-evaluated before any merge decision.
