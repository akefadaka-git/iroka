# IROKA production composition and PostgreSQL role verification package

**Status:** Review package only — no production access, role creation, grant changes, migration execution, secret provisioning, or deployment performed.  
**Applies to:** `iroka-cognitive` PostgreSQL G0 emergency-stop coordinator, G0 dispatch permits/lifecycle audit, G11 PostgreSQL hash-chain audit, and Kernel-authorized orphan reconciliation.  
**Code baseline:** validated implementation `2c3c4b3ef26a95268a250e4e12e7a5e593c6e35b`; documentation-only PR head at package preparation: `7af3a19266e4fbff663a28e3bd64f5011aa22716`.

This package supplements [POSTGRES-G0-G11-ROLE-RUNBOOK.md](POSTGRES-G0-G11-ROLE-RUNBOOK.md) and [G01-G02-OWNER-TRUST-PROVISIONING.md](G01-G02-OWNER-TRUST-PROVISIONING.md). It is an implementation and verification handoff, not an executable production change request.

## 1. Deployment boundary and acceptance rule

The deployment operator must keep the following as separate, explicitly approved change units:

1. Provision database principals and memberships.
2. Apply migrations `0001` through `0005` using the migration identity.
3. Transfer ownership of the liveness function and grant the runtime's narrowly scoped object privileges.
4. Configure application secrets, trusted CA material, Kernel trust material, policy and audit sinks.
5. Run read-only DBA verification and non-production negative privilege probes.
6. Run an integration acceptance suite using the actual restricted runtime role.
7. Enable service traffic only after the evidence in §8 has been reviewed and signed off.

**No step above is authorized by this document.** Do not run provisioning or migration SQL as part of review. A successful CI run does not establish that production roles, grants, trust roots, certificates, or application composition are correct.

## 2. Production identity and role model

Use distinct principals; substitute deployment-specific names consistently.

| Principal | Login | Responsibility | Must not be used for |
|---|---:|---|---|
| `iroka_migration_owner` | Controlled, preferably non-login outside deployment window | Owns coordinator tables, sequences, triggers and migration objects; applies versioned migrations | Runtime traffic |
| `iroka_g0_liveness_owner` | NOLOGIN | Owns only `iroka_g0_backend_identity_alive(integer,text)`; receives `pg_read_all_stats` for that narrow SECURITY DEFINER function | Application login or general DBA work |
| `iroka_g0_runtime` | Yes | Application coordinator DML and EXECUTE on the liveness function only | DDL, audit mutation/deletion, broad monitoring, migration |

The existing runbook grants membership in the liveness-owner role to the migration owner so the migration identity can transfer function ownership. This membership has a privilege-inheritance consequence: if the migration owner inherits the liveness-owner role, it can also inherit `pg_read_all_stats`. For PostgreSQL 16, make the migration owner `NOINHERIT` (or grant the membership with `INHERIT FALSE` and `SET TRUE`) and explicitly `SET ROLE iroka_g0_liveness_owner` only for the ownership-transfer operation. Verify that the migration owner does not have effective `pg_read_all_stats` usage outside that controlled role switch. The membership must never be granted to the runtime principal. The migration principal is privileged and must be used only through the controlled migration channel.

### Required ownership invariants

- All coordinator tables, indexes, triggers and sequences remain owned by the migration owner (or an explicitly approved non-login schema owner).
- The liveness function is owned by `iroka_g0_liveness_owner`, not by the runtime or migration owner.
- `iroka_g0_liveness_owner` is NOLOGIN and is not the application connection identity.
- The runtime role is not superuser, does not own any coordinator object, and is not a member of `pg_read_all_stats`, `pg_monitor`, the migration owner, or liveness owner.
- The runtime role has no CREATE privilege on the coordinator schema.

## 3. Migration inventory and expected initial state

Apply only through a separately approved migration operation. The repository currently composes the following files, in order, into `POSTGRES_EMERGENCY_STOP_MIGRATION`:

| Order | Migration | Result |
|---:|---|---|
| 1 | `0001_g0_emergency_stop.sql` | G0 singleton stop state, dispatch permits, lifecycle audit and append-only trigger |
| 2 | `0002_g11_postgres_audit.sql` | PostgreSQL G11 event table, sequence, hash columns and append-only trigger |
| 3 | `0003_g0_orphan_reconciliation.sql` | Adds `orphan_reconciled` lifecycle event |
| 4 | `0004_g0_backend_liveness_function.sql` | Fixed-search-path SECURITY DEFINER backend PID/start identity check |
| 5 | `0005_g0_reconciliation_denials.sql` | Adds `orphan_reconciliation_denied` lifecycle event |

Important migration-safety property: migration 0001 inserts the G0 singleton with `active = TRUE` and fencing generation zero, using `ON CONFLICT DO NOTHING`; it does not reset an existing state or delete outstanding permits. However, migration 0002 creates the G11 table without `IF NOT EXISTS`, so the five-file SQL bundle is **not safe to replay blindly**. Use a deployment migration ledger and inspect the target schema before execution; never rerun the combined bundle simply because a deployment step was interrupted. First installation starts stopped. Do not treat migration completion as authorization to resume dispatch.

Before any future execution, the DBA must verify the target database, schema, backup/restore point, migration history, existing object ownership and application compatibility. The migrations use unqualified object names; execute them with an explicitly selected and verified target schema/search path, or resolve schema qualification as a separately reviewed migration concern. Do not rely on a DBA's ambient default search path.

## 4. Runtime object privilege contract

The runtime needs only these privileges on the coordinator objects:

| Object | Runtime privileges |
|---|---|
| Coordinator schema | USAGE only; no CREATE |
| `iroka_g0_emergency_stop` | SELECT, UPDATE |
| `iroka_g0_dispatch_permits` | SELECT, INSERT, DELETE |
| `iroka_g0_lifecycle_audit` | SELECT, INSERT |
| `iroka_g11_audit_events` | SELECT, INSERT |
| `iroka_g11_audit_events_sequence_seq` | USAGE, SELECT |
| `iroka_g0_backend_identity_alive(integer,text)` | EXECUTE only |

The runtime must not have UPDATE, DELETE or TRUNCATE on either audit table. It must not own the audit tables or their triggers. The append-only triggers are defense in depth; they do not replace least-privilege ownership and grants. Do not grant table-wide privileges beyond this contract without a reviewed code-path requirement.

The liveness function uses `SECURITY DEFINER` and `SET search_path = pg_catalog`. Its owner needs `pg_read_all_stats`; the runtime receives EXECUTE on the function, not membership in the broad monitoring role. Verify the function's owner and attributes in the actual target database.

## 5. Read-only DBA verification SQL

Run the following only after the deployment owner has separately provisioned the roles and objects. These statements are metadata/privilege reads; they do not create, alter, grant, revoke, insert, update, or delete anything. Replace the three role names and schema placeholder with the exact deployment values. Capture output with timestamp, database identity and operator identity.

### 5.1 Confirm database and schema target

```sql
SELECT current_database() AS database_name,
       current_user AS verifier,
       current_schema() AS current_schema,
       current_setting('search_path') AS search_path,
       version() AS postgres_version;

SELECT n.nspname AS schema_name,
       pg_get_userbyid(n.nspowner) AS schema_owner,
       has_schema_privilege('iroka_g0_runtime', n.oid, 'USAGE') AS runtime_usage,
       has_schema_privilege('iroka_g0_runtime', n.oid, 'CREATE') AS runtime_create
FROM pg_catalog.pg_namespace AS n
WHERE n.nspname = 'app_schema';
```

Expected: the intended database/schema is unambiguous; runtime USAGE is true; runtime CREATE is false. The schema owner is the approved owner, not the runtime.

### 5.2 Confirm role attributes and prohibited memberships

```sql
SELECT rolname, rolcanlogin, rolsuper, rolinherit,
       rolcreatedb, rolcreaterole, rolreplication, rolbypassrls
FROM pg_catalog.pg_roles
WHERE rolname IN (
  'iroka_migration_owner',
  'iroka_g0_liveness_owner',
  'iroka_g0_runtime',
  'pg_read_all_stats',
  'pg_monitor'
)
ORDER BY rolname;

SELECT member_role.rolname AS member,
       granted_role.rolname AS granted_role,
       m.admin_option
FROM pg_catalog.pg_auth_members AS m
JOIN pg_catalog.pg_roles AS granted_role ON granted_role.oid = m.roleid
JOIN pg_catalog.pg_roles AS member_role ON member_role.oid = m.member
WHERE member_role.rolname IN (
  'iroka_migration_owner',
  'iroka_g0_liveness_owner',
  'iroka_g0_runtime'
)
ORDER BY member, granted_role;

SELECT
  pg_has_role('iroka_migration_owner', 'pg_read_all_stats', 'USAGE') AS migration_owner_effectively_has_read_all_stats,
  pg_has_role('iroka_g0_runtime', 'pg_read_all_stats', 'MEMBER') AS runtime_is_pg_read_all_stats_member,
  pg_has_role('iroka_g0_runtime', 'pg_monitor', 'MEMBER') AS runtime_is_pg_monitor_member,
  pg_has_role('iroka_g0_runtime', 'iroka_migration_owner', 'MEMBER') AS runtime_is_migration_member,
  pg_has_role('iroka_g0_runtime', 'iroka_g0_liveness_owner', 'MEMBER') AS runtime_is_liveness_owner_member;
```

Expected: runtime `rolsuper = false`; all four runtime membership results are false. Liveness owner `rolcanlogin = false`. Migration owner is a tightly controlled deployment principal. Review all transitive memberships, not just direct grants.

### 5.3 Confirm coordinator object ownership and runtime table privileges

```sql
SELECT n.nspname AS schema_name, c.relname AS object_name,
       c.relkind, pg_get_userbyid(c.relowner) AS object_owner
FROM pg_catalog.pg_class AS c
JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
WHERE n.nspname = 'app_schema'
  AND c.relname IN (
    'iroka_g0_emergency_stop',
    'iroka_g0_dispatch_permits',
    'iroka_g0_lifecycle_audit',
    'iroka_g11_audit_events',
    'iroka_g11_audit_events_sequence_seq'
  )
ORDER BY c.relname;

SELECT
  has_table_privilege('iroka_g0_runtime', 'app_schema.iroka_g0_emergency_stop', 'SELECT') AS stop_select,
  has_table_privilege('iroka_g0_runtime', 'app_schema.iroka_g0_emergency_stop', 'UPDATE') AS stop_update,
  has_table_privilege('iroka_g0_runtime', 'app_schema.iroka_g0_emergency_stop', 'DELETE') AS stop_delete,
  has_table_privilege('iroka_g0_runtime', 'app_schema.iroka_g0_dispatch_permits', 'SELECT') AS permits_select,
  has_table_privilege('iroka_g0_runtime', 'app_schema.iroka_g0_dispatch_permits', 'INSERT') AS permits_insert,
  has_table_privilege('iroka_g0_runtime', 'app_schema.iroka_g0_dispatch_permits', 'DELETE') AS permits_delete,
  has_table_privilege('iroka_g0_runtime', 'app_schema.iroka_g0_lifecycle_audit', 'SELECT') AS lifecycle_select,
  has_table_privilege('iroka_g0_runtime', 'app_schema.iroka_g0_lifecycle_audit', 'INSERT') AS lifecycle_insert,
  has_table_privilege('iroka_g0_runtime', 'app_schema.iroka_g0_lifecycle_audit', 'UPDATE') AS lifecycle_update,
  has_table_privilege('iroka_g0_runtime', 'app_schema.iroka_g0_lifecycle_audit', 'DELETE') AS lifecycle_delete,
  has_table_privilege('iroka_g0_runtime', 'app_schema.iroka_g0_lifecycle_audit', 'TRUNCATE') AS lifecycle_truncate,
  has_table_privilege('iroka_g0_runtime', 'app_schema.iroka_g11_audit_events', 'SELECT') AS g11_select,
  has_table_privilege('iroka_g0_runtime', 'app_schema.iroka_g11_audit_events', 'INSERT') AS g11_insert,
  has_table_privilege('iroka_g0_runtime', 'app_schema.iroka_g11_audit_events', 'UPDATE') AS g11_update,
  has_table_privilege('iroka_g0_runtime', 'app_schema.iroka_g11_audit_events', 'DELETE') AS g11_delete,
  has_table_privilege('iroka_g0_runtime', 'app_schema.iroka_g11_audit_events', 'TRUNCATE') AS g11_truncate;

SELECT
  has_sequence_privilege('iroka_g0_runtime',
    'app_schema.iroka_g11_audit_events_sequence_seq', 'USAGE') AS g11_sequence_usage,
  has_sequence_privilege('iroka_g0_runtime',
    'app_schema.iroka_g11_audit_events_sequence_seq', 'SELECT') AS g11_sequence_select,
  has_sequence_privilege('iroka_g0_runtime',
    'app_schema.iroka_g11_audit_events_sequence_seq', 'UPDATE') AS g11_sequence_update;
```

Expected: each required privilege is true; every unlisted privilege is false. The runtime owns none of these objects. Verify effective privileges (including inherited and PUBLIC grants), not only direct ACL entries.

### 5.4 Confirm liveness function security properties

```sql
SELECT p.oid::regprocedure AS function_signature,
       pg_get_userbyid(p.proowner) AS function_owner,
       p.prosecdef AS security_definer,
       p.provolatile AS volatility,
       p.proconfig AS function_settings,
       has_function_privilege('iroka_g0_runtime', p.oid, 'EXECUTE') AS runtime_execute,
       EXISTS (
         SELECT 1
         FROM pg_catalog.aclexplode(COALESCE(p.proacl, pg_catalog.acldefault('f', p.proowner))) AS acl
         WHERE acl.grantee = 0 AND acl.privilege_type = 'EXECUTE'
       ) AS public_execute
FROM pg_catalog.pg_proc AS p
JOIN pg_catalog.pg_namespace AS n ON n.oid = p.pronamespace
WHERE n.nspname = 'app_schema'
  AND p.proname = 'iroka_g0_backend_identity_alive'
  AND p.pronargs = 2
  AND p.proargtypes[0] = 'integer'::regtype
  AND p.proargtypes[1] = 'text'::regtype;
```

Expected: exactly one intended function; owner is `iroka_g0_liveness_owner`; `security_definer = true`; function settings include `search_path=pg_catalog`; runtime EXECUTE is true; PUBLIC EXECUTE is false. Confirm the liveness owner is the only principal with the intended broad statistics visibility.

### 5.5 Confirm append-only triggers and initial G0 state

```sql
SELECT c.relname AS table_name, t.tgname AS trigger_name,
       t.tgenabled, pg_get_triggerdef(t.oid) AS trigger_definition
FROM pg_catalog.pg_trigger AS t
JOIN pg_catalog.pg_class AS c ON c.oid = t.tgrelid
JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
WHERE n.nspname = 'app_schema'
  AND c.relname IN ('iroka_g0_lifecycle_audit', 'iroka_g11_audit_events')
  AND NOT t.tgisinternal
ORDER BY c.relname, t.tgname;

SELECT singleton_key, schema_version, active, fencing_generation, updated_at
FROM app_schema.iroka_g0_emergency_stop;
```

Expected: enabled BEFORE UPDATE OR DELETE append-only triggers exist on both audit tables. On a first installation, the G0 singleton is active with generation zero. On an existing installation, record and reconcile the current state with the approved change record; do not force it to a presumed default.

## 6. Application composition contract

The trusted application composition root must construct dependencies from deployment-controlled configuration and inject them explicitly. No private key, seed phrase, signing secret, database password or bearer credential belongs in source control, CI logs, PR comments or this package.

### 6.1 Required dependency graph

1. **Database connection:** use the restricted runtime login, target-specific hostname, database and schema. TLS remains enabled with certificate-chain and hostname validation. The code uses `SslMode::Require` and a default `native_tls::TlsConnector::builder().build()`; the default TLS connector must not be replaced with an insecure verifier. Supply a trusted CA through the deployment's supported OS/native TLS trust mechanism and verify the real server certificate and hostname in the target environment.
2. **Coordinator audit sink:** inject the production `Arc<dyn AuditSink + Send + Sync>` used by the coordinator. Its append path must be durable, integrity-protected, monitored and fail closed. Confirm how this sink is persisted and recovered; do not assume it is the PostgreSQL G11 table merely because the coordinator also writes G11 events to PostgreSQL.
3. **Default safe composition:** call `PostgresEmergencyStop::from_database_url` when orphan reconciliation is not approved. This constructor installs the deny-all reconciliation authorizer. This is the preferred initial production composition.
4. **Opt-in reconciliation composition:** only after the separate Owner/trust/policy gate is approved, construct `KernelOrphanReconciliationAuthorizer::new(verified_genesis, owner_approval_verifier, durable_kernel_audit_sink, policy)`, wrap it as the authorizer trait object, and pass it to `from_database_url_with_reconciliation_authorizer`.
5. **Kernel trust material:** obtain verified genesis, pinned trust-root configuration, Owner public-key verifier, revocation state and policy from protected deployment configuration. Confirm validity windows and synchronized clocks. The policy for `g0.orphan.reconcile` must both allow the capability for the authorized Owner workflow and require signed Owner approval. No caller-provided role string or boolean may substitute for Kernel authorization.
6. **Owner approval:** each approval must be signed, unexpired, single-use, and bound to the exact actor, capability, permit resource `g0:dispatch-permit:{permit_id}`, policy version and validity interval. Approval is consumed before the database mutation; if the later transaction fails, the approval remains consumed and a new approval is required.
7. **Audit correlation:** retain correlated evidence from the Kernel authorization audit sink and PostgreSQL G0/G11 persistence. Verify that authorization/audit failure prevents reconciliation and that denied attempts are actor-attributed and durably recorded.

Do not silently fall back from the explicit Kernel-authorized constructor to the ordinary constructor, from a durable audit sink to memory, from verified trust to test fixtures, or from TLS verification to an insecure mode. Any missing dependency must prevent the relevant production capability from becoming available.

### 6.2 Current runtime capacity constraints

The implementation currently creates a pool with a hard-coded maximum of **8 connections per coordinator instance**. One slot is reserved from dispatch checkout for stop/control operations; dispatch checkouts are therefore limited to at most 7 concurrently in use per instance. The current implementation passes the configured `connect_timeout` as both the connection timeout and pool checkout timeout. It sets PostgreSQL `statement_timeout` to **5000 ms** on each new connection. These values are not independently configurable through the public constructors at this baseline.

Before production sizing, calculate the worst-case database connection budget as:

`8 × maximum concurrently live coordinator instances + other service/DB connections`

Compare it with the database's connection limit and reserved administrative capacity. If target requirements need a different pool size or independent checkout timeout, that is a code/configuration change requiring its own review and exact-SHA validation; do not try to compensate with ad hoc database grants or undocumented environment variables.

### 6.3 Fail-closed operational expectations

- G0/G11 persistence errors, Kernel audit errors, trust verification errors and authorization dependency outages must not be converted to success.
- Do not delete permits manually or by DBA cleanup scripts.
- Do not enable reconciliation until the Kernel authorizer, Owner trust material, policy, one-time approval and durable audit path are proven end to end.
- Alert on G0/G11 append failures, hash-chain verification failures, pool exhaustion, coordinator unavailability, TLS verification errors, orphaned permits, approval replay and trust-bundle/key expiry.
- Back up PostgreSQL and audit material; test restoration and hash-chain continuity before service activation.

## 7. Acceptance tests before production enablement

Perform destructive/negative probes only in an isolated production-equivalent staging database, not against production data.

| Test | Expected result | Evidence |
|---|---|---|
| Runtime role connects over TLS with correct CA and hostname | Connection succeeds | Sanitized connection/test output and certificate identity |
| Wrong hostname or untrusted CA | Connection fails | Negative TLS test output |
| Runtime role table operations | Only contract operations succeed | Test matrix under actual runtime identity |
| Runtime UPDATE/DELETE/TRUNCATE on both audit tables | Denied | Staging probe output and SQLSTATE |
| Runtime role reads broad `pg_stat_activity` details | Not permitted | Staging permission test |
| Runtime executes liveness function | Only boolean PID/start result is exposed | Live/dead/PID-reuse test evidence |
| Liveness function owner | Dedicated NOLOGIN role with required stats capability | DBA catalog output |
| G0 stop state | Initial install remains active/stopped; existing state preserved | State snapshot and migration record |
| G0 state transition + G11 append | Atomic commit; injected G11 failure rolls back state transition | Integration test evidence |
| G11 chain | Sequence, previous-hash linkage and recomputed event hashes verify | Independent chain verification output |
| Pool exhaustion | Bounded wait; stop/control slot remains available | Load test with instance and DB connection budget |
| Default constructor reconciliation | Denied | Runtime integration test |
| Explicit reconciliation without approval | Denied and audited | Kernel/G0/G11 evidence |
| Wrong actor/resource/policy version or expired approval | Denied | Authorization test output |
| Approval replay | Denied | Single-use replay test |
| Authorization/audit/DB failure during reconciliation | Fail closed; no unauthorized permit deletion | Failure-injection evidence |
| Full acceptance suite as restricted runtime role | Passes without superuser/test-support credentials | Exact command, commit SHA, test log |

## 8. Deployment evidence and sign-off record

The deployment owner should assemble one immutable evidence bundle containing:

- Change ticket, approver, target environment, database name, schema and maintenance window.
- Backup identifier, restore point and tested recovery procedure.
- Migration file checksums, migration order, execution identity, timestamps and post-migration schema inventory.
- Read-only outputs from §5, with secrets and sensitive host details redacted.
- Effective role membership and object-ownership review, including PUBLIC and inherited privileges.
- Staging negative-probe evidence for denied audit mutations and denied broad monitoring access.
- Application composition configuration inventory (names/versions only; no secret values), TLS certificate chain/hostname verification result, and trusted CA fingerprint.
- Owner/trust-root public key IDs and fingerprints, Owner subject, trust-bundle version/expiry, policy version and revocation-store health; never include private key material.
- Audit sink durability/recovery test and G0/G11 chain verification.
- Pool sizing calculation, coordinator replica maximum, database connection budget, statement timeout and monitoring/alert checks.
- Exact application commit SHA, exact test run URL/SHA and complete integration test result using the restricted runtime role.
- Named DBA, application operator, security/Owner reviewer and final enablement approver.

Sign-off must be explicit for each independent gate: **DB roles/grants**, **migrations/schema**, **TLS**, **Kernel trust and Owner approval**, **audit durability**, **pool capacity**, and **application enablement**. Any failed or unverified gate blocks production enablement.

## 9. Current evidence versus outstanding deployment evidence

### Already supported by repository/CI evidence

- PostgreSQL 16 integration tests ran in the validated CI run and were not skipped.
- Restricted runtime role and liveness-function behavior were exercised by the test suite.
- G11 persisted-row hash recomputation, append/failure paths, G0/G11 atomic rollback, orphan reconciliation guard and denial audit were tested.
- Signed Owner approval, replay rejection, wrong-resource rejection and missing-approval rejection were tested through the Kernel authorizer.
- Positive trusted-CA/matching-hostname TLS and negative TLS tests passed.
- Pool exhaustion and bounded checkout behavior were tested.

Validation reference: [run #51080196915](https://github.com/akefadaka-git/iroka/actions/runs/51080196915), exact code SHA `2c3c4b3ef26a95268a250e4e12e7a5e593c6e35b`.

### Not established by CI and still required in the target environment

- Actual production database role creation, memberships, object owners, effective grants and schema search path.
- Actual production migration state, backup/restore readiness and migration execution.
- Actual production TLS endpoint certificate, CA trust chain and hostname.
- Actual production Owner public keys, verified genesis, policy, revocation state, approval verifier and durable Kernel audit sink.
- Actual production connection budget, replica count, database capacity, alerts and restore operations.
- A full acceptance run using the actual restricted production runtime role.

**Disposition:** review-ready operational package; production deployment remains blocked pending independently approved change execution and target-environment evidence. No production changes were made in preparing this document.
