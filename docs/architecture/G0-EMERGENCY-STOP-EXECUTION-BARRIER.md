# G0 — Emergency-Stop Execution Barrier

Status: PostgreSQL adapter, migration, production composition and CI integration tests implemented; G0 audit and operational acceptance remain blocked
Scope: `feat/iroka-cognitive-runtime`, PR #150 only
Baseline reviewed: `e270e122f9636ccf90cbd62223df77066c74043d`
Datastore decision: [G0 Production Datastore Decision](G0-PRODUCTION-DATASTORE-DECISION.md)

## Objective

Make emergency stop a mandatory, fail-closed execution barrier. A stop activation must have a clear linearization point relative to provider dispatch: after activation returns successfully, no new provider invocation may begin. Calls admitted before activation are in-flight work and must be drained before successful activation is reported.

## Existing defects

- `AtomicEmergencyStop` is process-local and cannot coordinate multiple runtime instances.
- The PostgreSQL coordinator is implemented; its direct G11 audit integration and operator reconciliation controls remain incomplete.
- Runtime checks the stop flag before dispatch, but a stop can be activated between the final check and `provider.complete()`; permit acquisition must close this race.
- The adapter fails closed on database outage and preserves orphaned permits after backend loss; explicit operator reconciliation and uncertain-outcome audit evidence remain incomplete.

## Required contract

1. **Mandatory dependency.** Production runtime composition must supply an emergency-stop coordinator. There is no default inactive implementation and no optional stop dependency.
2. **Fail closed.** Unavailable, stale, malformed, or indeterminate stop state denies new dispatch. A storage/coordinator error is not interpreted as an inactive stop.
3. **Linearizable admission.** Provider admission and stop activation must share one authoritative synchronization domain. The coordinator grants a dispatch permit only while the authoritative state is active=false. Successful activation is linearized against permit acquisition; once activation returns, no later permit can be granted.
4. **Permit lifetime.** The permit remains held for the complete provider invocation. Activation waits for already-admitted invocations to drain; it must never report successful stop while new work can still enter.
5. **Multi-instance authority.** Production uses PostgreSQL transactional row locking shared by every runtime instance. Process-local atomics or mutexes are acceptable only for tests.
6. **Restart semantics.** Stop state is authoritative and durable across process restart. Startup must not reset an active stop.
7. **Auditability.** Stop activation, rejected dispatch, coordinator failure, and drain outcome must be auditable. Audit failure follows the existing fail-closed runtime policy.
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

The PostgreSQL adapter, migration, mandatory production composition and PostgreSQL 16 CI integration suite are implemented. Exact-SHA validation passed on `15ab6219a83db6020e742b9b1aa728d10b321c39` (run [#50993586106](https://github.com/akefadaka-git/iroka/actions/runs/50993586106)): 139 tests passed, including 45 PostgreSQL coordinator tests; zero ignored. G0 remains blocked on direct G11 audit integration for stop lifecycle events, safe audited orphan reconciliation, positive/negative TLS verification tests, production migration/credential/restore runbooks, operational monitoring, and full end-to-end uncertain-outcome acceptance. PR #150 remains draft.
