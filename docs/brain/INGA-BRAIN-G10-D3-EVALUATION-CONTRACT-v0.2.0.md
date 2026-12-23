# INGA → BRAIN Integration — D3 G10 Evaluation Contract

- **Artifact:** D3 integration design contract
- **Design revision:** 0.2.0 (Owner-accepted integration design; does not amend the canonical G10 gene contract)
- **Owner decision:** ACCEPTED on 2026-12-23
- **Acceptance scope:** D3 integration design only; no implementation or production authorization
- **Canonical target:** `g10.evaluation-record` v`1.0.0`
- **Parent designs:** D1 `iroka.brain.neural-model-adapter` v`1.0.0`; D2 G05 memory reconciliation v`1.0.0`
- **Repository:** `akefadaka-git/iroka`
- **Status:** Reconciled to the Owner-approved IGACMS v1.0.0 design baseline; integration details not specified by that baseline remain explicitly open.

## 1. Recovered canonical authority and provenance

The prior D3 v0.1.0 proposal incorrectly treated G10 as a general evaluation-governance authority and introduced a policy/approval lifecycle not present in the recovered source. Those claims are withdrawn.

The controlling source is:

1. **IGACMS v1.0.0 — IROKA ZERO Genetic Architecture and Constitutional Marker Specification**, A2 Owner-approved design baseline at commit `a709fc473b23494839417449e34bebf4cb8be77a`, file `docs/constitutional/IGACMS-V1.0-A2-OWNER-APPROVED-BASELINE.md`.
2. **Owner approval record** `IGACMS-A2-OWNER-APPROVAL-001`, dated 2026-11-07, approving D01–D14 without conditions at the same baseline.
3. The approval covers the 12-chromosome Genome and G10 as the **Learning** chromosome. It does not claim that a standalone G10 service, evaluation-policy authority, approval API or runtime is implemented. D14 expressly withholds A3 implementation authorization until a separate Owner authorization.

The Owner-approved G10 chromosome is defined as:

- **Purpose:** learning inputs, change proposals and evaluated adaptations.
- **Core genes:** `g10.learning-input`, `g10.change-proposal`, `g10.evaluation-record`, each v`1.0.0`.
- **Dependencies:** G01, G02, G03, G04, G11 and G12.
- **Gene boundary:** G10 may propose learning/adaptation; it cannot approve its own proposal or mutate constitutional roots.
- **Gene metadata:** the Genome manifest identifies `g10.evaluation-record` as owned by “IROKA Owner”, `review_state: APPROVED_DESIGN`, `permitted_effects: [none]`, `authority_requirements: [none]`, required evidence `provenance` and `version-bound-evidence`, and fail-closed failure semantics.

Canonical references:

- [Owner-approved IGACMS baseline at exact commit](https://github.com/akefadaka-git/iroka/blob/a709fc473b23494839417449e34bebf4cb8be77a/docs/constitutional/IGACMS-V1.0-A2-OWNER-APPROVED-BASELINE.md)
- [Owner approval record at exact commit](https://github.com/akefadaka-git/iroka/blob/a709fc473b23494839417449e34bebf4cb8be77a/docs/constitutional/IGACMS-A2-OWNER-APPROVAL-001.md)
- [Canonical Genome manifest](https://github.com/akefadaka-git/iroka/blob/implementation/genesis-a3-owner-ratified-contracts/crates/iroka-kernel/igacms/genome-v1.0.0.json)
- [G10 evaluation input schema](https://github.com/akefadaka-git/iroka/blob/implementation/genesis-a3-r03-nested-object-contracts/crates/iroka-kernel/igacms/schemas/genes/evaluation-record.input.schema.json)
- [G10 evaluation output schema](https://github.com/akefadaka-git/iroka/blob/implementation/genesis-a3-r03-nested-object-contracts/crates/iroka-kernel/igacms/schemas/genes/evaluation-record.output.schema.json)

## 2. Canonical G10 evaluation-record v1.0.0 contract

The normative gene identity is `g10.evaluation-record` v`1.0.0`. This D3 document does not mint a second G10 contract identifier or version.

### 2.1 Input shape

The approved input schema requires exactly these top-level fields:

- `proposal_id`
- `suite_digest`
- `baseline_metrics`
- `candidate_metrics`
- `evaluator_id`
- `environment_digest`
- `provenance`
- `version_bound_evidence`

Both metric sets contain a non-empty `metrics` array. Each metric has `metric_id`, numeric `value`, non-empty `unit`, `aggregation` and positive `window_seconds`. The aggregation enum is `mean`, `median`, `min`, `max`, `sum`, `count`, `p95` or `p99`.

The top-level object and metric objects are closed. `provenance` and `version_bound_evidence` are required non-empty objects. Their internal member-level semantics are not fully specified by the current schema and must not be guessed by an adapter.

### 2.2 Output shape

The approved output schema requires:

- `evaluation_id`
- non-empty `results`
- `regressions`
- `decision`
- `evidence_digest`
- `evidence` containing non-empty `provenance` and `version_bound_evidence`

Each result binds a unique `test_id` to a status from `passed`, `failed`, `skipped`, `error` or `inconclusive`, plus nullable baseline/candidate values, unit and evidence reference. Skipped or error results cannot be represented as pass.

Each regression binds a unique `regression_id` and `metric_id` to baseline value, candidate value, delta, severity and evidence reference. Delta must equal candidate minus baseline under the declared metric semantics.

The aggregate `decision` enum is exactly `pass`, `fail` or `inconclusive`. It is an evaluation result, **not** an authorization, policy approval, release decision, adaptation approval or constitutional mutation approval.

### 2.3 R-03 metric comparability

The R-03 validator adds cross-field rules for `g10.evaluation-record` input:

- baseline and candidate metric identifiers must match;
- each paired metric must have matching unit, aggregation and measurement window;
- a changed measurement window is rejected as non-comparable.

The schema and conformance fixture therefore define a measured comparison, not a generic evaluator workflow or policy-decision engine.

## 3. Correct authority allocation

| Concern | Canonical authority | D3 integration consequence |
|---|---|---|
| Identity and verified principal | G01 | Evaluator identity must be resolved by canonical identity services; a string field is not proof. |
| Approval policy, governance and organizational authority | G02 | G10 does not own approval policy or reviewer designation. D3 must consume the applicable G02 authority where a governed approval is separately required. |
| Reasoning and inference | G03 | BRAIN may assemble and reason over evidence; it cannot promote an evaluation result into an authority decision. |
| Knowledge provenance and source rights | G04 | Evidence derived from knowledge must retain G04 provenance/permission semantics. |
| Learning inputs, change proposals and evaluation records | G10 | G10 records the evaluation result and learning/adaptation evidence; it has no permitted effects or authority requirements in the approved gene manifest. |
| Assurance and conformance | G11 | G11/ASSURE owns independent assurance and durable assurance evidence according to its canonical contract; G10 output is not self-authenticating. |
| Mutation, version lineage and anti-rollback | G12 | Any governed adaptation/promotion must follow G12 mutation policy and lineage; G10 pass is not promotion. |

The A2 API/data contract also defines an ASSURE `record_evaluation` operation that records immutable evidence tied to suite, dataset, commit and metrics, and lists `evaluation.completed` as an event family. This is an assurance-recording boundary; it does not transfer G02 policy authority or G12 mutation authority to G10. Existing event envelope and G11 sink requirements apply. Any richer G10-specific event payload requires a versioned G11/A2 schema extension, not an invented parallel event bus.

## 4. INGA → BRAIN → G10 interaction (bounded mapping)

1. **Identify proposal and subject.** BRAIN correlates the learning/change proposal and evaluated subject. The canonical G10 input currently exposes `proposal_id`, `suite_digest`, `environment_digest`, `provenance` and `version_bound_evidence`; exact required inner fields for repository, commit, build, adapter and circuit identity remain a schema-level gap.
2. **Produce evidence.** INGA may provide bounded computation measurements and test results. INGA is an evidence producer only; it cannot decide or approve its own proposal.
3. **Compare metrics.** BRAIN/authorized evaluator supplies baseline and candidate metrics using identical metric IDs, units, aggregation and windows.
4. **Record evaluation.** The G10 evaluation-record contract receives the approved input shape and produces the approved output shape: results, regressions, digest, evidence and `pass`/`fail`/`inconclusive`.
5. **Assure the record.** Route the immutable evidence record through the existing G11/ASSURE boundary and its canonical identity, provenance, audit and durability requirements. Do not treat a local digest or CI badge as independent assurance.
6. **Apply separate governance.** If a result is later used to approve a proposal, alter an artifact or activate an adaptation, resolve that action through the existing G02 and G12 authorities and any applicable G09 protected-execution gate. G10's `pass` alone grants no capability or permission.
7. **Bind BRAIN use.** BRAIN may use the evaluation record as evidence only within the verified subject/provenance scope. It must not synthesize missing G10 fields, upgrade `inconclusive` to `pass`, or reinterpret `pass` as approval.

This is an integration mapping over existing contracts. It does not define a new G10 network API, database, evaluator service or runtime state machine.

## 5. Evidence provenance and limitations

The current schemas require non-empty provenance and version-bound evidence objects, and an evidence digest. The A2 ASSURE contract requires immutable evaluation evidence tied to exact suite/dataset/commit/metrics. However, the present G10 JSON schemas do not define the inner provenance object fields or a canonical signature format.

Therefore the following remain unresolved and must be sourced from existing canonical G01/G02/G11/G12 contracts or approved by the Owner before a stricter wire contract is added:

- exact inner provenance and version-bound evidence fields, including repository/commit/build/toolchain/adapter/circuit identity;
- digest canonicalization and signature/attestation verification mechanism;
- evaluator identity resolution and the authority to invoke evaluation;
- policy identity/version, acceptance thresholds and who approves policy changes;
- evidence freshness, expiry, revocation and re-evaluation semantics;
- G11 event payload and durable outbox/assurance integration;
- whether an additional decision/approval lifecycle is required beyond the gene's `pass`/`fail`/`inconclusive` result.

No parallel trust root, reviewer registry, policy registry, decision ledger, evaluation database or approval API may be introduced.

## 6. Implementation and verification evidence recovered

### Canonical design evidence

- IGACMS v1.0.0 A2 baseline and Owner approval record establish the G10 Learning chromosome, its three genes, dependencies and the no-self-approval/no-constitutional-root-mutation boundary.
- Genome manifest marks `g10.evaluation-record` v1.0.0 as `APPROVED_DESIGN`, with no permitted effects and no authority requirements.

### Schema/conformance implementation evidence

- GENESIS R-03 PR #143: [open draft PR](https://github.com/akefadaka-git/iroka/pull/143), branch `implementation/genesis-a3-r03-nested-object-contracts`.
- Exact verified head: `61354cfa06fb2b17d488c248e9cb6939e192097a`.
- Workflow run #241 / ID `45036603765`: [GENESIS gene schema closure](https://github.com/akefadaka-git/iroka/actions/runs/45036603765) — **SUCCESS** on that exact push SHA.
- Job `resolve-and-conform` passed:
  - all 72/72 Genome schema references resolved;
  - all 72 schemas matched approved field sets, requiredness, types and enums;
  - all 36 gene cases had 72 positive and 72 missing-field negative vectors;
  - 565 generated invalid-type/enum/array-item/unknown-field mutations rejected;
  - 24 R-03 nested unknown-field/missing-required mutations rejected;
  - 9 R-03 inconsistent cross-field mutations rejected;
  - zero generic array fields remained unresolved in that validator report;
  - all 53 collection item contracts and 67 semantic integration assertions passed.
- The G10-specific R-03 checks verify baseline/candidate metric comparability and reject a mismatched measurement window.

**Evidence boundary:** this proves schema/reference/conformance validation at the cited exact SHA. It does not prove a running G10 evaluator, production persistence, G02 policy integration, G11 durable event integration, cryptographic signing, policy approval, G12 promotion or live learning/adaptation.

PR #143 remains OPEN / DRAFT / UNMERGED. No merge or deployment is authorized. The earlier PR #142 was closed without merge; its work was carried forward in the R-03 line. No production activation is claimed.

## 7. Required D3 acceptance tests

Tests for this integration mapping must preserve the canonical schemas and authority boundaries:

- reject missing/unknown required input fields and unknown fields in closed objects;
- reject empty metrics, duplicate metric IDs where prohibited by the approved semantic validator, invalid aggregation and non-positive measurement windows;
- reject baseline/candidate metric ID mismatch and differences in unit, aggregation or measurement window;
- reject duplicate result test IDs and duplicate regression IDs;
- reject result statuses outside the exact enum;
- ensure skipped/error/inconclusive results cannot be converted to aggregate pass contrary to the canonical collection rule;
- verify each regression delta equals candidate minus baseline under declared semantics;
- preserve the exact `pass`/`fail`/`inconclusive` decision enum;
- reject missing, empty or unverifiable provenance/version-bound evidence under the canonical verification rules once their inner schemas are defined;
- prove G10 cannot approve its own proposal, change G02 policy, authorize G09 effects, bypass G11 assurance or promote through G12;
- ensure BRAIN cannot upgrade `fail` or `inconclusive` to `pass`, nor interpret `pass` as authorization;
- verify exact subject/evidence binding and assurance event durability when the authoritative interfaces are specified.

Do not add lifecycle states such as `ACCEPTED`, `REVOKED` or `SUPERSEDED` to G10 v1.0.0 output; they are not in the approved schema. If later required, they need a versioned G10 contract amendment and explicit Owner approval.

## 8. Status and restrictions

D3 v0.2.0 is **OWNER-ACCEPTED as the INGA → BRAIN integration design baseline** on 2026-12-23. This acceptance does not create or amend a standalone G10 contract: the canonical G10 gene remains v1.0.0. The accepted design aligns the integration with the Owner-approved Genome, canonical schemas and R-03 conformance evidence.

This acceptance authorizes D3 as the design baseline for the next sequential design stage only. It does **not** authorize source runtime implementation, a policy engine, database or migration changes, workflow changes, production data operations, key provisioning, merge, release, deployment or activation. Those actions require separate explicit authorization.
