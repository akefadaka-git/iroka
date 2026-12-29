# G0 — Emergency-Stop Execution Barrier

Status: PostgreSQL adapter, sealed production HTTP composition, append-only G0 lifecycle ledger and G11 hash-chain bridge implemented in source; reconciliation and operational acceptance remain blocked
Scope: `feat/iroka-cognitive-runtime`, PR #150 only
Baseline reviewed: `e270e122f9636ccf90cbd62223df77066c74043d`
Datastore decision: [G0 Production Datastore Decision](G0-PRODUCTION-DATASTORE-DECISION.md)

## Objective

Make emergency stop a mandatory, fail-closed execution barrier. A stop activation must have a clear linearization point relative to provider dispatch: after activation returns successfully, no new provider invocation may begin. Calls admitted before activation are in-flight work and must be drained before successful activation is reported.

## Existing defects

- `AtomicEmergencyStop` is process-local and cannot coordinate multiple runtime instances.
- The PostgreSQL coordinator is implemented. An append-only G0 lifecycle ledger now records activation, drain outcomes and orphan detection; direct G11 hash-chain integration and operator reconciliation controls remain incomplete.
- Runtime checks the stop flag before dispatch, but a stop can be activated between the final check and `provider.complete()`; permit acquisition must close this race.
- The adapter fails closed on database outage and preserves orphaned permits after backend loss; explicit operator reconciliation and uncertain-outcome audit evidence remain incomplete.

## Required contract

1. **Mandatory dependency.** Production runtime composition must supply a PostgreSQL emergency-stop coordinator. The public listener entry point accepts only the sealed backend produced by `ProductionRuntimeComposition`; generic router/backend construction is available only with the explicit `test-support` feature.
2. **Fail closed.** Unavailable, stale, malformed, or indeterminate stop state denies new dispatch. A storage/coordinator error is not interpreted as an inactive stop.
3. **Linearizable admission.** Provider admission and stop activation must share one authoritative synchronization domain. The coordinator grants a dispatch permit only while the authoritative state is active=false. Successful activation is linearized against permit acquisition; once activation returns, no later permit can be granted.
4. **Permit lifetime.** The permit remains held for the complete provider invocation. Activation waits for already-admitted invocations to drain; it must never report successful stop while new work can still enter.
5. **Multi-instance authority.** Production uses PostgreSQL transactional row locking shared by every runtime instance. Process-local atomics or mutexes are acceptable only for tests.
6. **Restart semantics.** Stop state is authoritative and durable across process restart. Startup must not reset an active stop.
7. **Auditability.** Stop activation, rejected dispatch, coordinator failure, orphan detection, and drain outcome must be auditable. The G0 PostgreSQL ledger records activation/already-active, drain-completed/drain-timeout, and orphan-detected events. The production coordinator requires a G11 `AuditSink` and records activation-requested/committed, drain outcomes, orphan detection and coordinator-unavailable events in the G11 hash chain. A failed G11 request append prevents activation; the G0 activation event commits atomically with the state transition. External G11 checkpoint anchoring and durable recovery/reconciliation events remain open.
8. **No bypass.** All provider invocations, including future adapters and background jobs, must pass through the same admission contract.

## In-flight policy

Use **drain-before-success**. A successful activation is not acknowledged until all permits granted before activation have been released. Provider calls must have bounded deadlines. Loss of a database connection during an invocation does not prove the provider-side operation stopped; the outcome is uncertain and must not trigger an inactive fallback. Cancellation is out of scope until a provider-specific cancellation contract exists.

## Implementation boundary

- Production authority: PostgreSQL only. SQLite and process-local memory are not production fallbacks.
- The PostgreSQL coordinator must implement the existing `EmergencyStopCoordinator` interface or undergo a separately reviewed interface migration before runtime wiring.
- Dispatch permits must hold the shared database admission lock/transaction through the complete synchronous provider call.
- Activation must take a conflicting lock, persist active=true and advance a fencing generation, then wait for all pre-existing permits to drain before returning success.
- Initial state is active=true; a missing row, schema mismatch, database outage, timeout, or malformed state denies dispatch.
- Require verified TLS, bounded connection/query timeouts, least-privilege credentials, and versioned/idempotent migrations.
- Keep HTTP v1 local-only. Do not activate external inference, alter production settings, or deploy.

## Acceptance tests

- Two independent coordinator instances sharing PostgreSQL observe the same stop state.
- Concurrent dispatch/activation races have only two valid outcomes: permit first and activation waits for release, or activation first and dispatch is rejected.
- Multiple dispatch permits can coexist; activation waits for every earlier permit to drain.
- Active state survives coordinator reconstruction/process restart.
- Database outage, timeout, missing schema/row, malformed state, and connection-pool exhaustion fail closed.
- Database connection loss during a provider call is surfaced as uncertain; no inactive fallback is allowed.
- Provider success and provider error both release permits.
- TLS verification, bounded timeouts, migration idempotence, and least-privilege assumptions are verified.
- Formatting, locked dependency resolution, production compile, complete tests, OpenAPI validation, and Clippy pass on one exact branch-head SHA.

## Readiness

The PostgreSQL adapter, migration, sealed production composition, append-only G0 lifecycle ledger and PostgreSQL 16 CI integration suite are implemented in source. Exact-SHA validation passed on `15ab6219a83db6020e742b9b1aa728d10b321c39` (run [#50993586106](https://github.com/akefadaka-git/iroka/actions/runs/50993586106)): 139 tests passed, including 45 PostgreSQL coordinator tests; zero ignored. G0 remains blocked on privileged and audited orphan reconciliation/recovery, G11 checkpoint anchoring, production database-role/TLS acceptance, migration/credential/restore runbooks, operational monitoring, and full end-to-end uncertain-outcome acceptance. The new source remediation has not yet received CI validation. PR #150 remains draft.
