# INGA → BRAIN Integration — D3 G10 Evaluation Contract

- Contract ID: `iroka.g10.evaluation`
- Design version: `0.1.0` (proposal; not locked)
- Status: Initial design proposal pending reconciliation with the canonical Owner-approved G10 contract
- Parent designs: D1 `iroka.brain.neural-model-adapter` v1.0.0; D2 `iroka.g05.memory` v1.0.0
- Repository baseline: D2 artifact commit `6f91028fdec70c586d7225b560b46ab1222e57f2`
- Scope: Evaluation policy, evidence provenance, evaluation decisions and BRAIN enforcement of evaluation outcomes

## 1. Purpose and authority boundary

D3 defines how INGA/BRAIN evaluation evidence is submitted, assessed and decided by G10.

**Proposed authority rule:** G10 is the evaluation-governance authority. It owns evaluation criteria/policies, evidence admissibility, evaluation status and the authoritative evaluation decision. INGA may produce computation and test evidence; BRAIN may assemble and submit evidence; neither may approve its own evaluation.

G10 evaluation approval is not:
- identity or organizational authorization (G01/G02);
- memory permission or lifecycle approval (G05);
- permission to execute a protected action;
- production deployment/release authorization;
- proof of consciousness, human-level intelligence or unrestricted capability.

The exact scope of G10 authority must be reconciled with its canonical approved contract before this proposal is locked.

## 2. Contract identity and versioning

Proposed contract identifier: `iroka.g10.evaluation`.

Use semantic versioning:
- Major: incompatible decision semantics, evidence schema or security boundary.
- Minor: backward-compatible optional evidence fields or policy capabilities.
- Patch: compatible clarifications and corrections.

Every evaluation binds an exact G10 contract version, evaluation policy ID/version, subject build identity, adapter contract/version, INGA build identity, circuit identity/version, test-suite identity/version and evidence integrity digest.

Unknown policy versions, unsupported contract major versions and ambiguous subject identities are inadmissible.

## 3. Evaluation subject and evidence envelope

The subject is an exact, immutable software/circuit identity, not a branch name or mutable tag.

Proposed evidence envelope:

| Field | Meaning |
|---|---|
| `evaluation_id` | Unique evaluation correlation ID |
| `contract_id` / `contract_version` | G10 interface identity |
| `policy_id` / `policy_version` | Exact approved evaluation policy |
| `subject_kind` | Adapter, circuit, model package or integration |
| `repository` | Canonical repository identity |
| `subject_commit_sha` | Exact immutable commit |
| `build_identity` | Reproducible build identifier/digest |
| `adapter_contract_version` | D1 version used |
| `inga_build_identity` | Exact INGA implementation |
| `circuit_id` / `circuit_version` | Circuit identity, where applicable |
| `test_suite_identity` | Test suite and version |
| `test_results` | Structured pass/fail/skip outcomes |
| `execution_measurements` | Resource and determinism observations |
| `provenance` | Source, runner, toolchain and evidence origin |
| `limitations` | Known gaps, exclusions and unsupported claims |
| `evidence_digest` | Integrity binding over submitted evidence |
| `created_at` | Trusted time observation/reference |

Evidence must distinguish tests that passed, failed, were skipped, were not run, or were blocked. A missing test result is never a pass. Skips require explicit reason, policy allowance and count accounting.

## 4. Evidence provenance and integrity

Evidence is admissible only when its origin and subject are verifiable.

Minimum requirements:
- exact commit SHA and repository identity;
- exact workflow/run identity and job identity where CI is the source;
- immutable artifact digest and retrieval reference;
- test command, suite identity, toolchain and relevant environment identity;
- timestamps from trusted sources;
- complete test counts and skip reasons;
- linkage from each result to the evaluated subject;
- tamper-evident evidence digest or signature under the canonical trust model;
- explicit statement of unavailable or unverified evidence.

A green workflow badge or a user-authored summary is not, alone, sufficient evidence. G10 defines admissibility rules. G10 must not invent a parallel identity/key trust root; proof verification must use the canonical security/key authority.

## 5. Evaluation policy

A policy must be immutable once used for a decision and include:
- policy ID and version;
- evaluation scope and subject kinds;
- mandatory test suites and acceptance thresholds;
- required security, resource, determinism and compatibility checks;
- permitted skips and required skip justifications;
- evidence freshness/expiry rules;
- provenance and integrity requirements;
- failure severity and disposition rules;
- reviewer/approver authority model;
- reevaluation triggers.

Policy changes create a new version. A decision records the exact policy version used. Retroactive reinterpretation of an earlier decision is prohibited; a changed policy requires a new evaluation or explicit superseding decision.

## 6. Evaluation lifecycle

Proposed states:

- `DRAFT`: evidence package being assembled; no decision.
- `SUBMITTED`: immutable evidence package submitted.
- `VALIDATING`: admissibility and completeness checks in progress.
- `INSUFFICIENT_EVIDENCE`: required evidence absent, stale or unverifiable.
- `REJECTED`: policy or integrity requirements failed.
- `ACCEPTED`: G10 accepted the subject against the stated policy and scope.
- `REVOKED`: previously accepted decision invalidated by an authorized G10 process.
- `SUPERSEDED`: replaced by a newer evaluation decision.

Only G10 may issue authoritative evaluation decisions. Submission, validation progress, or CI success does not imply acceptance.

An ACCEPTED decision must bind the exact subject/build, evidence digest, policy version, scope, decision timestamp, validity/expiry conditions and decision authority. Any material subject change invalidates applicability unless policy explicitly defines a narrower immutable subject.

## 7. Decision model

Proposed normalized outcomes:

| Outcome | Meaning | BRAIN behavior |
|---|---|---|
| `ACCEPTED` | Evidence satisfies the named policy and scope | May use only within the approved scope and validity |
| `REJECTED` | Policy/integrity requirement failed | Deny evaluation-dependent use |
| `INSUFFICIENT_EVIDENCE` | Cannot establish compliance | Deny evaluation-dependent use |
| `REVOKED` | Acceptance withdrawn | Stop relying on the decision |
| `SUPERSEDED` | Newer decision replaces it | Resolve current authoritative decision |

BRAIN must verify decision authenticity, exact subject binding, policy version, validity and revocation before relying on acceptance. It must not locally upgrade a non-accepted state.

## 8. Separation from other authorities

| Domain | Authority | G10 may not replace |
|---|---|---|
| Identity and proof | G01 | Credential verification/key authority |
| Tenant and organization policy | Canonical tenant authority / G02 | Membership, delegation or operation authorization |
| Memory | G05 | Consent, memory retrieval, approval or lifecycle |
| Evaluation | G10 | Its own evaluation decision authority |
| Lifecycle assurance | G11 | Required authoritative audit/event persistence |
| Cognitive orchestration | BRAIN | Runtime task orchestration |
| Neural computation | INGA | Computation itself; INGA supplies evidence, not approval |

An accepted evaluation does not grant access to G05 memory. It does not grant G02 capabilities. It does not authorize external tools, protected effects, release, deployment or production activation.

## 9. Fail-closed behavior

- Missing policy: no acceptance.
- Unknown policy version: reject or mark inadmissible.
- Unsupported contract major version: reject.
- Missing exact subject SHA/build identity: insufficient evidence.
- Evidence digest mismatch: reject.
- Missing mandatory tests: insufficient evidence or reject per policy; never accept by default.
- Unjustified or disallowed skips: reject.
- Stale evidence: insufficient evidence.
- Conflicting decisions: stop relying on acceptance pending authoritative reconciliation.
- G10 unavailable: no new approval; existing decisions usable only if policy explicitly permits offline verification and validity/revocation can be established.
- Revocation status unavailable: fail closed for evaluation-dependent use unless canonical policy explicitly defines a safe cached-verification window.
- Changed subject or build: acceptance does not transfer automatically.

## 10. INGA/BRAIN integration protocol

1. BRAIN identifies the exact evaluation subject and applicable G10 policy.
2. INGA/BRAIN generate test and execution evidence with immutable provenance.
3. BRAIN assembles a complete evidence envelope and computes its integrity digest.
4. BRAIN submits the envelope to G10.
5. G10 validates schema, provenance, subject identity, completeness, policy and authority.
6. G10 issues a signed/authoritative decision under the canonical trust model.
7. BRAIN verifies the decision and binds it to the exact subject and scope.
8. Runtime policy determines whether the evaluated capability may be used; no protected effect is authorized by evaluation alone.

## 11. Required acceptance tests

- Unknown policy and contract versions rejected.
- Mutable branch/tag without immutable commit identity rejected.
- Evidence digest mismatch rejected.
- Wrong repository, commit, build or circuit binding rejected.
- Missing tests cannot become passes.
- Skipped tests require explicit reasons and policy allowance.
- Test totals reconcile with passed/failed/skipped/not-run counts.
- Untrusted or unverifiable provenance rejected.
- Expired evidence cannot satisfy freshness requirements.
- A changed build cannot inherit an earlier acceptance.
- INGA cannot submit an authoritative approval.
- BRAIN cannot locally convert pending/insufficient/rejected into accepted.
- Revoked and superseded decisions are not treated as current.
- G10 unavailability cannot create approval.
- G10 acceptance cannot authorize G05 access, G02 actions, tools, release or deployment.

## 12. Unresolved canonical G10 reconciliation

Repository code/document search performed during preparation did not surface the canonical Owner-approved G10 contract. Therefore this document is intentionally a **proposal**, not an accepted G10 specification.

Before locking D3, recover and reconcile:
1. canonical G10 contract ID, version and owner approval;
2. exact G10 mandate and decision authority;
3. existing evaluation policy and approval/reviewer model;
4. canonical signature/key authority and revocation source;
5. G11 audit/event requirements for evaluation decisions;
6. existing evaluation schemas, implementation and test baselines;
7. any explicit constraints on evaluation freshness, expiry and revocation.

No parallel trust root, reviewer registry, evaluation database or approval API may be invented if a canonical authority already exists.

## 13. Status and restrictions

D3 v0.1.0 is an initial design proposal only. It must be reconciled with the canonical G10 owner-approved baseline before acceptance.

No source implementation, CI workflow, schema/migration, production data, merge, release, deployment or production activation is authorized by this artifact.
