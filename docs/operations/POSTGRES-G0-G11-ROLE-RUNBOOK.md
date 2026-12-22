# PostgreSQL G0/G11 production role and migration runbook

**Scope:** IROKA cognitive-runtime PostgreSQL coordinator (G0 emergency stop, dispatch permits, G0 lifecycle audit, G11 hash-chain audit, orphan liveness check).

This runbook defines privileges only. It does not authorize production migration execution, role changes, or deployment.

## Role separation

Use three distinct principals:

1. **Migration owner** — controlled deployment identity that applies versioned SQL migrations and owns coordinator tables/functions. Not used by the running service.
2. **Liveness function owner** — dedicated `NOLOGIN` role granted PostgreSQL's built-in `pg_read_all_stats`. It owns only the narrowly scoped `SECURITY DEFINER` function `iroka_g0_backend_identity_alive(integer,text)`.
3. **Runtime role** — login used by the cognitive runtime. It receives only the table DML required by the coordinator, sequence use, and EXECUTE on the liveness function. It must not be a member of `pg_read_all_stats`, `pg_monitor`, or a superuser/owner role.

Do not use the migration owner or liveness function owner as the runtime login.

## One-time DBA provisioning

Substitute the deployment's actual role and schema names. Run through an authorized DBA channel, not from application startup:

```sql
CREATE ROLE iroka_g0_liveness_owner NOLOGIN;
GRANT pg_read_all_stats TO iroka_g0_liveness_owner;
GRANT iroka_g0_liveness_owner TO iroka_migration_owner;
```

Apply migrations `0001` through `0005` using the migration owner. Then transfer ownership of the liveness function to the dedicated role and grant only its execution to the runtime role:

```sql
ALTER FUNCTION app_schema.iroka_g0_backend_identity_alive(integer, text)
  OWNER TO iroka_g0_liveness_owner;
REVOKE ALL ON FUNCTION app_schema.iroka_g0_backend_identity_alive(integer, text)
  FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app_schema.iroka_g0_backend_identity_alive(integer, text)
  TO iroka_g0_runtime;
```

The function uses a fixed `pg_catalog` search path and compares both backend PID and `backend_start`. This avoids treating another session's redacted `pg_stat_activity.backend_start` as a dead session while avoiding broad statistics privileges for the application role.

## Runtime object grants

Grant only the following on the coordinator schema. Existing schema/database CONNECT grants are managed by the deployment's database access policy.

```sql
GRANT USAGE ON SCHEMA app_schema TO iroka_g0_runtime;

GRANT SELECT, UPDATE
  ON app_schema.iroka_g0_emergency_stop TO iroka_g0_runtime;

GRANT SELECT, INSERT, DELETE
  ON app_schema.iroka_g0_dispatch_permits TO iroka_g0_runtime;

GRANT SELECT, INSERT
  ON app_schema.iroka_g0_lifecycle_audit TO iroka_g0_runtime;

GRANT SELECT, INSERT
  ON app_schema.iroka_g11_audit_events TO iroka_g0_runtime;

GRANT USAGE, SELECT
  ON SEQUENCE app_schema.iroka_g11_audit_events_sequence_seq TO iroka_g0_runtime;
```

The runtime role must not receive UPDATE, DELETE, or TRUNCATE on either audit table; ownership of those tables must remain with the migration owner. The append-only triggers are defense in depth, not a substitute for least-privilege ownership.

## Required verification before enabling the runtime role

Run these checks as an authorized DBA and retain the output in the deployment evidence:

- `pg_roles.rolsuper = false` for the runtime role.
- Runtime role is not a member of `pg_read_all_stats`, `pg_monitor`, the migration owner, or the liveness function owner.
- Runtime role has no CREATE privilege on the coordinator schema and owns no coordinator object.
- Runtime role has SELECT/UPDATE only on the G0 singleton state row/table, SELECT/INSERT/DELETE on dispatch permits, SELECT/INSERT on both audit tables, and USAGE/SELECT on the G11 sequence.
- Runtime role has EXECUTE on the liveness function, but cannot read unrestricted `pg_stat_activity` details.
- UPDATE, DELETE, and TRUNCATE against both audit tables fail under the runtime role.
- The liveness function returns true for a known live backend identity and false for a terminated backend identity, including after PID reuse with a different `backend_start`.
- A full coordinator acceptance run passes with the actual runtime role, not only a superuser test connection.

## Orphan-reconciliation authorization boundary

The ordinary `from_database_url` constructor installs a deny-all reconciliation authorizer. A verified identity alone is not sufficient to delete a permit. A deployment may opt into reconciliation only through `from_database_url_with_reconciliation_authorizer` and a trusted adapter that:

- Evaluates the dedicated `g0.orphan.reconcile` capability through the IROKA Kernel.
- Requires the applicable signed Owner approval and binds it to the exact actor, permit ID, resource, policy version, and expiry.
- Fails closed when identity, policy, approval, revocation, audit, or authorization dependencies are unavailable.
- Does not trust caller-supplied role names or booleans.
- Emits actor-attributed G0/G11 audit evidence for both allowed reconciliation and denied attempts.

The coordinator itself rechecks backend PID plus backend-start identity under the permit-row lock and again in the guarded DELETE. The default constructor leaves reconciliation disabled. The trusted composition root must create `KernelOrphanReconciliationAuthorizer` with the approved genesis, Owner verifier, audit sink and a policy that both allows and requires approval for `g0.orphan.reconcile`, then inject it using `from_database_url_with_reconciliation_authorizer`. The signed approval must bind the exact actor and `g0:dispatch-permit:{permit_id}` resource. Approval is consumed before the database mutation; if the later database transaction fails, the approval remains consumed and a new approval is required. Test-only low-level helpers and the test principal factory are feature-gated and are not production entry points.

## Operational controls

- Apply migrations as a separately controlled change with a backup and rollback/recovery plan.
- Keep database TLS certificate-chain and hostname verification enabled. Provision the trusted CA bundle outside the repository; never use test keys or disable verification in production.
- Keep connection pool size, checkout timeout, statement timeout, and database connection limits coordinated with the deployment's global connection budget.
- Alert on G0/G11 persistence failures, hash-chain verification failures, pool exhaustion, orphaned permits, and repeated stop-state unavailability.
- Do not delete orphan permits manually. Use the authorized reconciliation path and retain its actor-attributed G0/G11 event.
- Never use a table owner, superuser, or broad monitoring role for application runtime traffic.

## Status

This is a reviewed privilege contract and deployment checklist. Production role provisioning and migration execution remain outside this repository change and require separate deployment authorization.
