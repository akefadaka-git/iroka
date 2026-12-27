# BMA subsystem acceptance and evidence register

**Register version:** 1.0.0  
**Target:** PR #150, branch `feat/iroka-cognitive-runtime`  
**Baseline inspected SHA:** `a47072088e443f873a175492571cf3493c33654a`  
**Purpose:** trace BMA requirements to existing implementation, executable tests and exact-SHA evidence. This is a live register; historical passes are not current-head passes.

## Status vocabulary

- `PASS (historical)`: named test or workflow passed at the stated older SHA only.
- `NOT RUN`: acceptance requirement has not been executed against the current BMA candidate SHA.
- `PARTIAL`: some contract/code exists, but required integration or coverage is missing.
- `NOT IMPLEMENTED`: no implementation is present in the inspected PR slice.
- `BLOCKED`: cannot be accepted until a dependency, authority or independent review gate is satisfied.

## Subsystem acceptance matrix

| ID | Acceptance requirement | Existing evidence / test anchor | Current disposition |
|---|---|---|---|
| KERNEL | Authorization decisions are deterministic; no model/provider can authorize; stop and audit dependency errors fail closed | `crates/iroka-cognitive/tests/http_adapter.rs`; `tests/audit_failure_paths.rs`; Kernel integration suite | PARTIAL — historical exact-SHA CI pass; new BMA gate NOT RUN |
| G01 | Invalid, expired, wrong-audience and revoked credentials never reach provider | Credential rejection test; Kernel identity tests | PARTIAL — expand revoked/expiry matrix at runtime boundary |
| G02 | DENY, REQUIRE_APPROVAL and ESCALATE never dispatch; caller cannot supply authority or approval | `concrete_adapter_preserves_kernel_denial_without_provider_execution`; HTTP request contract excludes consent | PARTIAL — denial covered; approval-specific regression test added in this change; current SHA NOT RUN |
| G03/BRAIN | Each cognitive transition is typed, bounded, correlated, cancellable; proposals are not effects | `crates/iroka-cognitive/src/brain.rs`; `tests/brain_state_machine.rs`; existing `CognitiveRuntime` lifecycle tests | PARTIAL — deterministic BMA-2 state engine added in current candidate; provider/workflow integration and exact-SHA acceptance remain outstanding |
| INGA | Deterministic topology/compute contracts, resource bounds, numerical stability and model-independent outputs | No INGA implementation or test suite in PR #150 | NOT IMPLEMENTED |
| G04 | Retrieval enforces principal, tenant, purpose, classification, provenance and freshness | No complete G04 adapter in PR #150 | NOT IMPLEMENTED |
| G05 | Memory reads/writes require consent/purpose/scope; expiry, revocation, replay, deletion and tenant isolation are enforced | `consent.rs`, `consent_ledger.rs` provide staged provider-consent primitives; not wired to runtime | PARTIAL / BLOCKED — no general memory service; external-provider path remains disabled |
| G06 | Modality adapters reject malformed/oversized inputs and preserve source/provenance | No complete multimodal perception adapter in PR #150 | NOT IMPLEMENTED |
| G07 | Agent identity and delegation cannot exceed principal capability or survive revocation | No complete agent registry in PR #150 | NOT IMPLEMENTED |
| G08 | Durable workflows recover safely; event deduplication, idempotency, deadlines and cancellation hold | No durable cognitive workflow engine/common event bus in PR #150 | NOT IMPLEMENTED |
| G09 | Protected side effects require fresh scoped authorization and stop/permit checks; duplicate effects are prevented | Current runtime does not execute tools; PostgreSQL G0 coordinator tests cover dispatch permits/reconciliation | PARTIAL — model-to-tool execution intentionally absent |
| G10 | Learning datasets are rights-reviewed; evaluation is reproducible; candidate promotion is gated | No learning pipeline in PR #150 | NOT IMPLEMENTED |
| G11 | Audit is append-only, integrity-verified, complete and fail-closed; assurance is independent | PostgreSQL G11 hash-chain, rollback, failure and reconciliation tests; `audit_failure_paths.rs` | PARTIAL — code/CI tests historically passed; independent BMA assurance NOT RUN |
| G12 | Version compatibility, signed artifacts, approval, staged promotion and rollback are enforced | No promotion pipeline in PR #150 | NOT IMPLEMENTED |
| API/EVENT | Schema version, principal/tenant/classification, correlation/causation, provenance, idempotency and error contracts are enforced | HTTP v1 OpenAPI and Ruby validator; request/correlation IDs | PARTIAL — no shared event protocol |
| MODEL ADAPTER | Provider is replaceable, bounded, output validated; local-only policy enforced | Provider trait, HTTP adapter and local-only tests | PARTIAL — current HTTP supports local provider only |

## Mandatory acceptance test catalogue

The following tests are required before the corresponding subsystem can be accepted. Existing test names are anchors, not substitutes for the complete matrix.

| Test ID | Test / expected result | Evidence required | Status at baseline |
|---|---|---|---|
| BMA-K-01 | Provider cannot run unless G01 authentication succeeds and G02/Kernel returns ALLOW | Test log proving zero provider calls for every non-ALLOW outcome | PARTIAL |
| BMA-K-02 | Emergency stop active, unavailable or permit acquisition failure blocks dispatch | G0 integration log and provider-call counter | PARTIAL |
| BMA-G02-01 | DENY, REQUIRE_APPROVAL, ESCALATE and malformed decision each block provider dispatch | Exact test output and decision audit | PARTIAL |
| BMA-G02-02 | Caller-supplied role, consent, approval or policy fields cannot elevate authority | HTTP schema rejection and adversarial request tests | PARTIAL |
| BMA-G05-01 | Consent signature, key validity, principal/provider/capability/resource scope and expiry are verified | Signed-consent positive/negative test matrix | PARTIAL |
| BMA-G05-02 | Revocation races and concurrent nonce/request replay are atomic and rejected | SQLite/PostgreSQL concurrency test evidence | PARTIAL |
| BMA-G05-03 | Memory read/write, correction, export and deletion obey purpose, tenant, retention and audit rules | G05 integration test suite; currently no general memory implementation | BLOCKED |
| BMA-G11-01 | Missing audit sink or append failure blocks protected dispatch and records no false success | Failure-injection logs; existing audit failure suite | PASS (historical) |
| BMA-G11-02 | Persisted G11 rows recompute to valid hashes and chain links; mutation/reorder/truncation detected | Independent verifier output and database integration logs | PASS (historical) |
| BMA-G03-01 | Cognitive state transitions are bounded, typed and trace-correlated; malformed transition rejected | State-machine contract tests | NOT IMPLEMENTED |
| BMA-G03-02 | BRAIN accepts only ordered phases, enforces transition budget/deadline/cancellation and stops at governance submission | `tests/brain_state_machine.rs`; exact-SHA CI output | NOT RUN (new candidate) |
| BMA-INGA-01 | Topology, tensor dimensions, resource limits and deterministic baseline behavior are validated | INGA unit/property/benchmark suite | NOT IMPLEMENTED |
| BMA-G04-01 | Retrieval cannot cross tenant, classification, purpose or access scope; freshness/provenance survive | G04 adversarial integration tests | NOT IMPLEMENTED |
| BMA-G06-01 | Each supported modality validates size/format and retains provenance; unsupported modality fails explicitly | Per-modality test corpus | NOT IMPLEMENTED |
| BMA-G07-01 | Agent delegation cannot exceed issuer scope and revocation takes effect | Delegation/revocation tests | NOT IMPLEMENTED |
| BMA-G08-01 | Duplicate/reordered events do not duplicate task or effect; recovery respects deadlines | Durable workflow fault-injection suite | NOT IMPLEMENTED |
| BMA-G09-01 | Authorization is rechecked at effect boundary; revoked/expired permit blocks effect | Isolated execution-adapter integration suite | NOT IMPLEMENTED |
| BMA-G10-01 | Dataset rights, lineage, benchmark reproducibility and candidate regression gates hold | Dataset manifest, benchmark report and review record | NOT IMPLEMENTED |
| BMA-G12-01 | Unapproved/incompatible artifact cannot promote; rollback restores prior approved version | Promotion/rollback integration evidence | NOT IMPLEMENTED |
| BMA-API-01 | Unknown fields/unsupported major schema rejected; correlation/causation and idempotency verified | Contract test report and schema validator output | PARTIAL |

## Evidence record template

For every acceptance execution, append one immutable record with:

- Register/test ID and requirement version.
- Repository and exact 40-character commit SHA.
- Branch and PR number.
- Workflow/run URL and run ID, or exact local command and environment.
- Toolchain, dependency lockfile hash, database/service versions and test fixture identity.
- Expected result and actual result.
- Test counts: passed, failed, ignored, skipped.
- Sanitized logs/artifacts and cryptographic hashes.
- Reviewer, assurance disposition and unresolved limitations.
- Whether evidence is historical, current-candidate, staging or production.

Never infer a pass from a green run on a different SHA. Do not rerun stale/orphaned workflows. A current candidate requires a separately authorized safe exact-SHA validation.

## Baseline evidence

- PR #150 inspected as open/draft/unmerged.
- Baseline branch head: `a47072088e443f873a175492571cf3493c33654a`.
- A push-triggered Rust verification run associated with that exact SHA is recorded as run `51113862940`; job `157841084900` completed successfully. Completed steps included exact target checkout/branch ancestry, formatting, compilation, production feature-set check, complete tests, production API construction barriers, OpenAPI validation and Clippy.
- This run predates the BMA files/tests in this register. It is **baseline evidence only**, not validation of the new BMA change.
- Prior PR description records code SHA `2c3c4b3ef26a95268a250e4e12e7a5e593c6e35b` and run `51080196915`; that historical result is not promoted to current-candidate evidence.

## Closure rule

A subsystem is accepted only when all mandatory tests for its current scope pass on the exact candidate SHA, all evidence is attached, and the responsible authority signs off. `PARTIAL`, `NOT RUN`, `NOT IMPLEMENTED` and `BLOCKED` are not completion states. Production enablement remains separately gated.


## BMA-2 implementation candidate — bounded BRAIN task state

- Candidate implementation adds `crates/iroka-cognitive/src/brain.rs` and exports it as `iroka_cognitive::brain`.
- Typed task envelope binds schema version, task/request/correlation/causation references, opaque principal and tenant references, capability, resource, classification, purpose, exclusive deadline and bounded forward-transition budget.
- Legal path is fixed: Accepted → Normalized → Perceived → Interpreted → ContextRequested → Attended → Reasoned → Predicted → Planned → GovernancePending.
- Every transition records sequence, from/to stages, timestamp and correlation ID. Backward timestamps, illegal transitions, unsupported schema, malformed references, expired deadlines and exhausted budgets are rejected. Cancellation and deadline expiry are terminal.
- GovernancePending is the final BRAIN state in this slice. There is deliberately no execution stage, authorization token, G02 policy mutation, G05 memory access, provider invocation, or G09 side effect in this module.
- Acceptance tests added in `crates/iroka-cognitive/tests/brain_state_machine.rs`; exact-SHA CI status is NOT RUN until a push-triggered workflow completes. G03/BRAIN remains PARTIAL pending integration, independent assurance and further acceptance.


## Exact-SHA validation update — first BMA candidate

- Candidate SHA: `d83c9842d9fd5d5a38da3fe7c4ed59782eba5a4d`.
- Workflow run: [#52054181214](https://github.com/akefadaka-git/iroka/actions/runs/52054181214), job `160951981725`.
- Exact checkout and branch ancestry: PASS; workflow checked out the candidate SHA and confirmed it was the selected branch head.
- PostgreSQL 16 service startup: PASS.
- Formatting: FAIL. `cargo fmt --all -- --check` found one extra blank line immediately before the newly added approval-boundary test in `crates/iroka-cognitive/tests/http_adapter.rs`.
- Compilation, production feature-set check, full tests, API construction barriers, OpenAPI validation and Clippy: SKIPPED because the formatting step failed first. These are not passing results.
- Corrective commit: `a048e19b960ee035a5b080488c9c709e2967b38e`, removing the extra blank line in that test file.
- Revalidation of corrective commit: pending. Do not treat the formatting repair as validated until an exact-SHA run completes successfully.


## Exact-SHA validation result — corrective candidate

- Candidate SHA: `a048e19b960ee035a5b080488c9c709e2967b38e` (40-character exact checkout).
- Branch: `feat/iroka-cognitive-runtime`; PR #150; candidate is an ancestor of the current PR head recorded below.
- Workflow: [#52054369139](https://github.com/akefadaka-git/iroka/actions/runs/52054369139), job `160952587650`.
- Terminal result: **SUCCESS**; job and all 12 numbered workflow steps completed successfully.
- Exact checkout and selected-branch ancestry verification: PASS.
- PostgreSQL 16 service startup/health: PASS.
- Stable Rust toolchain installation: PASS.
- Formatting: PASS (`cargo fmt --all -- --check`).
- Compilation: PASS (all targets).
- Production feature-set check excluding development bypasses: PASS.
- Complete workspace unit/contract suite: PASS. Reported groups: 66, 8, 6, 8, 71, 2, and an additional 1-test group; all reported zero failures. Documentation tests: 3 passed, 0 failed. Total reported passing tests across these groups: 165; no reported failed or ignored tests.
- Production API construction barriers: PASS.
- OpenAPI 3.1 schema conformance: PASS — request, Unicode limits, local-only policy, response and error envelopes.
- Clippy: PASS (`cargo clippy --workspace --all-targets --all-features -- -D warnings -A clippy::pedantic`).
- PostgreSQL G0/G11 negative-path evidence: database logs show append-only mutation attempts rejected for G11 and lifecycle audit tables, injected G11 persistence failure exercised, and restricted-role TRUNCATE attempts denied. These are expected adversarial/failure-injection test events; the workflow completed successfully.
- Log caveat: PostgreSQL also emitted expected test-fixture warnings/errors for absent tables during negative/missing-store cases and transaction cleanup warnings. They did not fail the test suite or job.
- First candidate SHA `d83c9842d9fd5d5a38da3fe7c4ed59782eba5a4d` remains recorded separately as a formatting failure; corrective commit `a048e19...` resolves that specific issue.
- Scope: this is CI acceptance evidence for the tested SHA, not proof that every BMA subsystem is implemented or accepted. The subsystem matrix above remains PARTIAL / NOT IMPLEMENTED / BLOCKED where stated. G05 remains staged and unwired; external providers and model-driven tool execution remain disabled.
- PR head immediately before this evidence-record update: `6c2399f7b6d484f65f97e4b431c37c989bb9cf2f`, a docs-only descendant of the validated candidate. This register update is itself documentation-only. The CI pass is attributed to `a048e19...`, not silently transferred to a newer head.
- No merge, release, deployment, production role change or production migration was performed.


## Exact-SHA validation result — BMA-2 BRAIN candidate

- Candidate SHA: `16bcea27bba7990f7e49c2c28fc737d9e2f1d201` (exact 40-character checkout).
- Branch: `feat/iroka-cognitive-runtime`; PR #150; workflow checked out this exact SHA and verified it was the selected branch head at execution time.
- Workflow: [#52055300669](https://github.com/akefadaka-git/iroka/actions/runs/52055300669), job `160955612639`.
- Terminal result: **FAILURE** at formatting gate.
- Exact checkout and selected-branch ancestry verification: PASS; log reports requested, checked-out and branch-head SHA all equal to `16bcea27bba7990f7e49c2c28fc737d9e2f1d201`.
- PostgreSQL 16 service startup/health: PASS.
- Stable Rust toolchain installation: PASS — rustc 1.101.0, cargo 1.101.0.
- Formatting: FAIL — `cargo fmt --all -- --check` reports rustfmt diffs in `crates/iroka-cognitive/src/brain.rs` (match-arm wrapping, `matches!` formatting, `map_or` closure wrapping, and boolean-expression wrapping). This is a formatting failure; no compiler/test failure was observed because those steps did not execute.
- Compilation, production feature-set check excluding development bypasses, complete unit/contract suite, production API construction barriers, OpenAPI 3.1 validation and Clippy: SKIPPED after the formatting failure. They are **not validated** on this SHA. No test counts are available for this run.
- Security interpretation: exact-SHA/branch ancestry and isolated PostgreSQL service initialization completed; however, downstream production-feature, API barrier, PostgreSQL-backed test, and Clippy gates were skipped. This run does not establish BMA-2 security acceptance or a pass/fail result for those unexecuted checks.
- Immediate disposition: record this candidate as a formatting-gate failure; apply rustfmt-only correction on the same PR branch, then run the normal push-triggered exact-SHA workflow and inspect every downstream gate before accepting BMA-G03-02. Do not start another implementation slice before that revalidation is complete.
- Scope: BMA-2 remains PARTIAL. GovernancePending remains a non-authorizing handoff marker; Kernel/G02 authority, G05 memory controls, G11 independent assurance and G09 effect-boundary authorization remain separate. External-provider execution remains disabled.
- No merge, release, deployment, production migration, role change or provider activation was performed.



## Exact-SHA validation result — rustfmt correction candidate

- Candidate SHA: `ad3b7f1ee3b8c8fcd1920a77737c73fc01f73585` (exact 40-character checkout).
- Branch: `feat/iroka-cognitive-runtime`; PR #150; workflow checked out this exact SHA and verified it was the selected branch head at execution time.
- Workflow: [#52070202630](https://github.com/akefadaka-git/iroka/actions/runs/52070202630), job `161003045437`.
- Trigger: native `push` event; no manual dispatch.
- Terminal result: **FAILURE** at formatting gate.
- Exact checkout: PASS — checkout ref, checked-out HEAD and requested SHA equal `ad3b7f1ee3b8c8fcd1920a77737c73fc01f73585`.
- Selected-branch ancestry: PASS — workflow confirmed the candidate is an ancestor of `feat/iroka-cognitive-runtime`; current branch head at execution was the same SHA.
- PostgreSQL 16 service startup/health: PASS — service became healthy and accepted connections.
- Stable Rust toolchain installation: PASS — rustc 1.101.0, cargo 1.101.0.
- Formatting: FAIL — `cargo fmt --all -- --check` reports one remaining rustfmt diff in `crates/iroka-cognitive/src/brain.rs` around line 101: rustfmt removes the trailing comma after the braced match arm returning `None` for GovernancePending/Cancelled/Failed/DeadlineExceeded.
- Compilation, production feature-set check excluding development bypasses, complete unit/contract suite, production API construction barriers, OpenAPI 3.1 validation and Clippy: SKIPPED because formatting failed first. These checks are not validated on this SHA; no test counts are available.
- PostgreSQL log interpretation: isolated PostgreSQL 16 initialized and became healthy. No database-backed tests ran because the formatting gate stopped the job. Service initialization is not database security acceptance.
- Full job log inspection: completed. The log contains no subsequent compiler, test, API, OpenAPI or Clippy execution after the formatting failure; remaining lines are job cleanup and PostgreSQL initialization/stop logs.
- Comparison with prior BMA-2 candidate: this SHA corrected the previously reported formatting differences, but one trailing comma remained. The previous candidate's four-diff report and this candidate's single-diff report are both retained as separate historical records.
- Immediate disposition: apply the one-character rustfmt correction on this same PR branch, then await and inspect a fresh push-triggered exact-SHA workflow before accepting BMA-G03-02 or starting another implementation slice.
- Scope/security: BMA-2 remains PARTIAL. No compilation or runtime behavior is established by this run. GovernancePending remains a non-authorizing handoff marker; Kernel/G02 authority, G05 memory controls, G11 independent assurance and G09 effect-boundary authorization remain separate. External-provider execution remains disabled.
- No merge, release, deployment, production migration, role change or provider activation was performed.


## Exact-SHA regression repair and first acceptance-gate execution — 2026-12-27

### BRAIN regression

- Root cause: `CognitiveTask::advance` checked the forward transition budget before checking whether the requested edge was legal. The task had reached `GovernancePending` after consuming its nine allowed transitions; requesting `Failed` therefore returned `TransitionBudgetExhausted` rather than `InvalidTransition`.
- Repair SHA: `380bf6406bc8f62192cb05d4a847ab4b70c86da9`.
- Repair: preserve liveness/deadline/monotonic checks, validate the transition edge next, and only then enforce the budget for a legal edge. The regression test now also asserts no stage or history mutation.
- Authority boundary unchanged: `GovernancePending` remains a handoff marker only; no tool, provider, authorization or execution grant was added.
- Repair SHA validation: [run #52071486832](https://github.com/akefadaka-git/iroka/actions/runs/52071486832), job `161007120082`, SUCCESS.
- Current PR head `4350b6cf83584a0abc5807107336d3209c5f4176` validation: [run #52071506553](https://github.com/akefadaka-git/iroka/actions/runs/52071506553), job `161007615872`, SUCCESS; exact checkout and ancestry verified.
- Current-head results: formatting, all-target compilation, production feature check, full workspace tests, production API construction barriers, OpenAPI conformance and Clippy all passed. Reported total: 172 unit/contract tests plus 3 documentation tests, zero failures/ignored. BRAIN regression test passed.

### Gate execution status

| Gate | Evidence | Disposition |
|---|---|---|
| GATE-1 Kernel & identity | 71 Kernel unit tests + 2 authorization contract tests passed; includes Ed25519 signature, wrong audience, expiry, trust-window, revoked credential/key and unavailable revocation-store cases | TECHNICAL CI PASS; formal acceptance awaits independent assurance review and production trust-composition evidence |
| GATE-2 Durable data & memory | PostgreSQL 16 disposable-service G0/G11 integration tests passed; SQLite trust/revocation and consent-ledger durability, replay, revocation and concurrency tests passed | BLOCKED: consent ledger is not a general memory service; G05 runtime memory read/write/correct/export/delete, retention and derived-index deletion lifecycle remain unwired/unaccepted |
| G03/BRAIN | 8/8 state-machine tests passed on repair and current head; GovernancePending has no outgoing execution transition | Regression fixed; subsystem remains PARTIAL pending wider runtime/workflow integration and independent assurance |

No production database migration, production role provisioning, merge, deployment, external provider activation, or live sensor/actuator operation occurred. Historical failed run #52070801353 on SHA `caa95d7307f79693d6e3b266f593b6f940514a02` is retained; it is superseded only as the current candidate validation by the successful exact-head run, not deleted.
