# G0 — PostgreSQL implementation and acceptance record

**Scope:** `feat/iroka-cognitive-runtime`, PR #150  
**Evidence baseline:** `15ab6219a83db6020e742b9b1aa728d10b321c39`  
**Status:** Core coordinator implemented; audit and operational gates remain open.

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
- Versioned idempotent migration initializes the stop state active and does not reset existing state.
- Dispatch admission uses PostgreSQL row locking and durable permit records.
- Activation persists active state before waiting for admitted permits to drain.
- Cross-instance drain, restart persistence, malformed/missing state, unavailable database, backend termination/orphan retention, restricted-role behavior, and TLS downgrade rejection have CI coverage.
- Runtime audit failure paths are covered by separate tests and fail closed.

## Open audit and operational acceptance gates

1. **G0-to-G11 lifecycle audit:** `activate(actor, reason)` persists actor/reason in the coordinator state row, but does not append a dedicated immutable G11 event. The current runtime audit phase enum has no explicit stop-activated, drain-completed, drain-timeout, coordinator-unavailable, orphan-detected, or reconciliation event. Rejected dispatch is currently represented as a generic request rejection.
2. **Safe orphan reconciliation:** production code intentionally leaves orphan permit records fail-closed. There is no audited operator reconciliation API/runbook. Existing tests remove orphan rows directly using an administrative test connection; that is test cleanup, not an acceptable production procedure.
3. **TLS verification evidence:** the current production-constructor test proves failure rather than plaintext downgrade when the CI PostgreSQL service lacks TLS. Add positive trusted-CA/hostname success and untrusted-CA/hostname-mismatch rejection tests using a controlled TLS PostgreSQL fixture.
4. **Timeout and pool-exhaustion evidence:** add bounded connect/query/drain timeout tests and prove exhausted connection capacity rejects admission without fallback.
5. **Production privilege and migration boundary:** CI verifies a restricted role against an ephemeral schema. Document and verify production schema ownership, migration-only DDL privileges, runtime DML grants, and visibility requirements for backend liveness checks.
6. **Operational controls:** document stop activation and owner-authorized re-enable, migration/rollback constraints, credential rotation, backup/restore, orphan incident handling, alerting/metrics, retention and recovery drills.
7. **End-to-end uncertain outcome:** demonstrate that provider-side work is not represented as canceled when the database session is lost; preserve the stop, surface an explicit uncertain result, and require operator reconciliation.

## Readiness decision

- **Merge readiness:** not ready. Core code passes CI, but the open audit and operational acceptance gates are material.
- **Deployment readiness:** blocked. No production migration or deployment has been performed or authorized.
- **PR #150:** remains draft and unmerged.

## Next execution sequence

1. Add a dedicated G0 audit event contract and durable G11 adapter integration.
2. Add a guarded, actor/reason-attributed orphan reconciliation procedure with independent evidence that the recorded backend is gone.
3. Add TLS positive/negative and timeout/pool-exhaustion integration fixtures.
4. Publish the production operator/migration/restore runbook.
5. Run one exact-SHA validation after these changes; inspect logs, structured test results, skipped tests and artifacts before proceeding.
