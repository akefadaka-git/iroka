# G0 standalone PostgreSQL safety boundary — v1

## Baseline and isolation

This boundary is implemented as the independent `iroka-g0-postgres` workspace crate. It is based on current `main` commit `f065a9dc68ceee193e541e8f3f411293ecd07a79` and does not depend on draft PR #165 or PR #150.

The crate depends on the trusted `iroka-kernel` only for an opaque `VerifiedPrincipal`. It does not add an authentication path or manufacture principals.

## Safety contract

- A new schema row is initialized with the emergency stop engaged (`active = TRUE`). Reapplying the schema does not reset an existing state or delete permits.
- Dispatch admission takes a transaction-scoped shared advisory lock before reading the stop row, checks the schema version and stop flag, captures the PostgreSQL backend PID/start identity, and commits a durable permit plus lifecycle audit event in one transaction. It does not require UPDATE privilege on stop state.
- Dispatch and control use separately configured database URLs and distinct database identities. The dispatch identity cannot UPDATE stop state; the control identity alone can engage the stop and increment the fencing generation. Admission takes the shared advisory lock and activation takes its exclusive counterpart, serializing the admission/stop race. Outstanding permits remain visible; activation does not pretend that work has drained.
- Dispatch completion is explicit. Dropping the in-memory permit value does not delete its durable record.
- Lifecycle audit rejects UPDATE, DELETE, and TRUNCATE through row- and statement-level triggers; runtime and control identities receive append-only INSERT/SELECT grants only. The table owner remains a trusted infrastructure principal and must not be the runtime identity.
- The default orphan-reconciliation authorizer denies. A custom trusted adapter must authorize the exact verified actor and permit before reconciliation.
- Reconciliation takes a transaction-scoped advisory lock keyed by permit ID, then reads and checks backend liveness and repeats the exact PID/backend-start check in the guarded delete. Concurrent reconcilers serialize; only one can remove a permit. A live backend cannot be reconciled.
- Dispatch and control operations use distinct connections. A busy dispatch connection cannot consume the stop/control connection.
- TLS is mandatory (`SslMode::Require`); OpenSSL verifies the peer certificate against configured system trust paths and explicitly verifies the requested hostname for each connection. Connection, lock, schema, and query failures fail closed.

## Migration boundary

The SQL files are reviewable artifacts exposed through `POSTGRES_G0_MIGRATIONS`; the crate does not execute them and contains no automatic migration runner.

Migration 0002 defines a narrow `SECURITY DEFINER` liveness function with a fixed `pg_catalog` search path. Before runtime use, infrastructure owners must provision a dedicated non-login function owner, transfer function ownership to that role, grant it only the required catalog visibility, and grant the runtime role EXECUTE on the function. The runtime role must not receive `pg_read_all_stats`, schema ownership, DDL, or broad table privileges.

The schema is not a complete production role-grant script. Production must provision distinct dispatch and control identities, apply the reviewed column/table grants, assign a dedicated audit-table owner, and separately review function ownership. Role provisioning, grants, migration execution, backup/residency controls, monitoring, recovery, and operational pool sizing require separate review and authorization.

## Explicit exclusions

- No production migration execution or database mutation.
- No production credentials, key material, Vault, MinIO, or external secret integration.
- No provider invocation, tool execution, memory access, HTTP server, model integration, or autonomous side effect.
- No production activation, release, deployment, or PR merge.
- G11 hash-chain integration is a separate assurance integration; this slice provides append-only G0 lifecycle evidence only.

## Validation boundary

The crate's unit tests validate migration invariants and input bounds. PostgreSQL integration, least-privilege negative privilege tests (including stop UPDATE and audit TRUNCATE), TLS trust/hostname tests, concurrent admission/activation and duplicate-reconciliation races, connection-loss recovery, and full orphan-authorization conformance remain required before operational acceptance.

CI validation is not production acceptance. Independent evidence is still required for Ethiopia data/backup residency, non-exportable key custody, workload identity and least privilege, key recovery/rotation, legal retention/disposition, and full infrastructure acceptance.
