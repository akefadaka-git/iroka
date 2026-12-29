# G0 Production Datastore Decision — PostgreSQL

Status: selected for production implementation
Decision date: 2026-12-22
Scope: IROKA G0 emergency-stop coordinator on `feat/iroka-cognitive-runtime`, PR #150

## Decision

PostgreSQL is the sole authoritative production datastore for G0 emergency-stop state and dispatch admission. A production runtime must not fall back to process-local memory, SQLite, or an unavailable/indeterminate coordinator.

SQLite remains permitted for embedded/local application data and isolated tests. It is not an authority for production stop state. The test-only `AtomicEmergencyStop` is not a production implementation.

## Rationale

G0 requires one durable coordination domain shared by every runtime instance. PostgreSQL provides durable state, transactional row locking, serializable ordering of stop activation and dispatch admission, and recoverable state after process restart. The current runtime exposes a synchronous `EmergencyStopCoordinator` contract, so the production adapter must preserve that interface or make a separately reviewed interface migration before wiring it into runtime composition.

## Required data model

The migration must create a singleton coordinator-state row and append-only lifecycle audit table. The production coordinator must also receive an explicit thread-safe G11 `AuditSink`; activation, drain outcomes, orphan detection and coordinator-unavailable conditions are appended to its hash chain. A G11 audit failure before activation prevents the state transition. The G0 PostgreSQL activation event is committed atomically with `active = true`.

The migration must create a singleton coordinator-state row with:

- stable singleton key and schema version;
- `active` boolean, initially **true** on first installation (fail closed);
- monotonically increasing fencing generation;
- activation/deactivation actor and reason references;
- activation and update timestamps.

Dispatch admission uses a shared lock on the singleton state row plus a separately committed durable permit record. The adapter retains a shared row lock for the complete provider invocation and deletes the permit record in the same transaction that releases that lock. Stop activation takes a conflicting lock/update on the singleton row, commits `active = true`, then waits for all durable permit records to drain before reporting success. If a coordinator session is lost mid-call, its permit record survives transaction rollback; reads and new admissions detect the missing PostgreSQL backend and fail closed, while activation remains active and fails closed on drain timeout until an operator independently reconciles the orphaned record.

The implementation must use a bounded connection acquisition/query timeout, TLS with certificate verification, least-privilege database credentials, and explicit schema migrations. It must not log connection strings or credentials.

## Concurrency and linearization

- Dispatch admission and stop activation serialize on the singleton state row.
- A permit is granted only after reading `active = false` while holding the admission lock.
- Activation obtains the conflicting lock, sets `active = true`, increments the fencing generation, commits, and only then reports success.
- A permit remains held until the provider call has returned; the durable permit record and shared row lock are released together. A lost session leaves the committed permit record behind.
- A permit acquisition that observes active state is rejected. Database errors, timeouts, malformed state, and schema mismatch are rejected as unavailable; they are never interpreted as inactive.
- Deactivation is a separate privileged governance operation, audited and authorized independently. It must not be exposed as a public runtime endpoint.

## In-flight calls and drain semantics

The selected policy is **drain-before-success**, not best-effort cancellation. Stop activation waits for every permit admitted before its linearization point to drain. It must not report successful containment while a provider invocation remains active. Provider calls must still have bounded deadlines. A database connection loss during an invocation does not prove that the external operation stopped; the runtime must fail closed for subsequent dispatch and record the uncertain in-flight outcome for operator reconciliation.

No claim is made that PostgreSQL can cancel a provider-side operation. Cancellation requires a future provider-specific cancellation contract and separate tests.

## Restart and outage behavior

- An active stop survives process restart and database failover because the state is durable in PostgreSQL.
- Startup reads the authoritative row and refuses provider dispatch if the database is unavailable, the row is missing, the schema is incompatible, or the state cannot be parsed.
- A new installation starts active. A migration must never silently reset an existing active state.
- Database outage or connection-pool exhaustion denies new dispatch. There is no local fallback.
- If the database connection is lost while a permit is held, the runtime must treat the provider outcome as uncertain, stop admitting new work, and require operator reconciliation before clearing the stop.

## Security and operations

- Use verified TLS; reject invalid certificates and hostname mismatch.
- Keep credentials in the deployment secret manager; never commit them.
- Grant the runtime role only the coordinator state/permit privileges and `SELECT, INSERT` on `iroka_g0_lifecycle_audit`; do not grant UPDATE, DELETE, TRUNCATE, ownership, or migration DDL privileges. The G0 audit trigger rejects UPDATE/DELETE, and PUBLIC is revoked from UPDATE/DELETE/TRUNCATE.
- Use a dedicated database role with only the required table/sequence privileges.
- Keep schema changes migration-controlled and reviewed.
- Monitor coordinator latency, connection failures, active stop state, outstanding dispatch permits, drain duration, and uncertain outcomes.
- Backups and point-in-time recovery must preserve the stop row. Restore procedures must default to active until authoritative state is reconciled.
- Activation requests/commits, drain completion/timeouts, orphan detection and coordinator-unavailable conditions must be auditable in G11; committed activation/drain/orphan facts are also recorded in the append-only G0 PostgreSQL ledger. Any future deactivation/reconciliation must be separately authorized and emit G0 and G11 events.

## Acceptance evidence required before G0 production readiness

1. Two independent coordinator instances connected to the same PostgreSQL database observe the same state.
2. Dispatch/activation race tests prove exactly one ordering: permit first and activation waits for release, or activation first and dispatch is rejected.
3. Multiple simultaneous permits are admitted concurrently; activation waits for all of them to drain.
4. Restart test proves active state remains active after coordinator reconstruction and process restart.
5. Outage, timeout, schema-missing, and malformed-state tests all fail closed.
6. Drain test proves activation cannot return success while any earlier permit remains held.
7. Database connection loss during a provider call is surfaced as an uncertain in-flight outcome and never causes an inactive fallback.
8. TLS verification, bounded timeouts, migration idempotence, and least-privilege assumptions are verified.
9. Formatting, locked dependency resolution, production compile, complete tests, OpenAPI validation, and Clippy pass on one exact branch-head SHA.

## Explicit non-goals

This decision does not provision production infrastructure, configure secrets, deploy, enable external inference, or authorize merge. PR #150 remains draft. Production remains blocked until the concrete PostgreSQL adapter, migrations, runtime wiring, operational controls, and all acceptance evidence above are complete.
