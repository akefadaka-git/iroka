# G0 — PostgreSQL implementation and acceptance record

**Scope:** `feat/iroka-cognitive-runtime`, PR #150  
**Evidence baseline:** `15ab6219a83db6020e742b9b1aa728d10b321c39`  
**Status:** Core coordinator implemented; P0 source remediation added on the current branch but not yet CI-validated. Production readiness remains blocked.

## Exact-SHA CI evidence

- Run: [#50993586106](https://github.com/akefadaka-git/iroka/actions/runs/50993586106)
- State: completed / success
- Exact SHA: `15ab6219a83db6020e742b9b1aa728d10b321c39`
- Branch-head identity check: passed.
- PostgreSQL service: PostgreSQL 16.16 healthy.
- Formatting, all-target compile, production-feature check, unit/contract tests, OpenAPI conformance and Clippy: passed.
- Test harness totals: 139 passed, 0 failed, 0 ignored, 0 filtered. PostgreSQL coordinator suite: 45 passed.
- Artifacts: none published.

The immediately preceding run #50991241351 failed only at `cargo fmt --all -- --check` on SHA `db160fa0f4099c9465b62a0728dd7dac55fcddf5`; its failure was a module-order formatting difference in `crates/iroka-cognitive/src/lib.rs`. Subsequent formatting commits corrected the issue, and the exact branch-head run above passed.

## Implemented and exercised

- PostgreSQL is the mandatory production emergency-stop authority through `PostgresGovernance` and `ProductionRuntimeComposition`.
- The public HTTP `serve` entry point now accepts only a sealed production backend emitted by `ProductionRuntimeComposition`; the generic router and constructor test harnesses are feature-gated behind `iroka-cognitive/test-support`.
- Versioned idempotent migration initializes the stop state active and does not reset existing state.
- Dispatch admission uses PostgreSQL row locking and durable permit records.
- Activation persists active state before waiting for admitted permits to drain.
- Stop activation now requires a `VerifiedPrincipal`; actor attribution is derived from its verified subject rather than caller-supplied actor text.
- A PostgreSQL append-only G0 lifecycle table records activation commit/already-active, drain completion/timeout, and orphan detection. Activation state and its initial audit event commit in the same transaction; missing audit storage rolls the state transition back.
- The lifecycle table blocks UPDATE/DELETE with a trigger and revokes UPDATE/DELETE/TRUNCATE from PUBLIC. Runtime-role grants include INSERT/SELECT only.
- Cross-instance drain, restart persistence, malformed/missing state, unavailable database, backend termination/orphan retention, restricted-role behavior, and TLS downgrade rejection have CI coverage.
- Runtime audit failure paths are covered by separate tests and fail closed.

## Open audit and operational acceptance gates

1. **G0-to-G11 lifecycle audit:** the new G0 PostgreSQL lifecycle ledger records activation, drain outcomes, and orphan detection, and fails closed if the activation event cannot be committed. The coordinator now also requires a thread-safe G11 `AuditSink` for production construction and appends activation-requested/committed, drain, orphan-detected, and coordinator-unavailable events to its hash-chained ledger. A failed G11 request append prevents activation; the immutable G0 PostgreSQL record is committed atomically with the state transition. External anchoring/checkpoint operations and reconciliation/recovery events remain pending until the corresponding privileged workflow exists.
2. **Safe orphan reconciliation:** production code intentionally leaves orphan permit records fail-closed. There is no audited operator reconciliation API/runbook. Existing tests remove orphan rows directly using an administrative test connection; that is test cleanup, not an acceptable production procedure.
3. **TLS verification evidence:** the current production-constructor test proves failure rather than plaintext downgrade when the CI PostgreSQL service lacks TLS. Add positive trusted-CA/hostname success and untrusted-CA/hostname-mismatch rejection tests using a controlled TLS PostgreSQL fixture.
4. **Timeout and pool-exhaustion evidence:** add bounded connect/query/drain timeout tests and prove exhausted connection capacity rejects admission without fallback.
5. **Production privilege and migration boundary:** CI verifies a restricted role against an ephemeral schema. Document and verify production schema ownership, migration-only DDL privileges, runtime DML grants, and visibility requirements for backend liveness checks.
6. **Operational controls:** document stop activation and owner-authorized re-enable, migration/rollback constraints, credential rotation, backup/restore, orphan incident handling, alerting/metrics, retention and recovery drills.
7. **End-to-end uncertain outcome:** demonstrate that provider-side work is not represented as canceled when the database session is lost; preserve the stop, surface an explicit uncertain result, and require operator reconciliation.

## Current source remediation review

- The production listener path is sealed to the PostgreSQL-backed composition. Generic router/runtime test access requires the explicit `test-support` feature; the workflow checks production library builds with `--no-default-features`. `PostgresEmergencyStop::from_database_url` requires an explicit G11 `AuditSink`.
- New lifecycle-audit and activation-attribution code has not yet been validated by CI. Do not treat the prior successful run as evidence for these new commits.
- Source-level review must be completed before requesting a new CI run. No new workflow run has been requested for this remediation.

## Readiness decision

- **Merge readiness:** not ready. Core code passes CI, but the open audit and operational acceptance gates are material.
- **Deployment readiness:** blocked. No production migration or deployment has been performed or authorized.
- **PR #150:** remains draft and unmerged.

## Next execution sequence

1. Implement independently authorized orphan reconciliation and any future stop re-enable workflow, with G0 and G11 audit events; complete G11 checkpoint anchoring and recovery verification.
2. Add a guarded, actor/reason-attributed orphan reconciliation procedure with independent evidence that the recorded backend is gone.
3. Add TLS positive/negative and timeout/pool-exhaustion integration fixtures.
4. Publish the production operator/migration/restore runbook.
5. Run one exact-SHA validation after these changes; inspect logs, structured test results, skipped tests and artifacts before proceeding.
