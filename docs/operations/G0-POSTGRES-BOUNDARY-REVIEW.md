# G0 PostgreSQL boundary — review checklist

This document is a code-review and infrastructure handoff checklist. It does not authorize any production action.

- [ ] Review migration 0001 on a disposable PostgreSQL instance.
- [ ] Verify first-install state is emergency-stop engaged and repeated migration leaves state and permits unchanged.
- [ ] Create a dedicated non-login owner for `iroka_g0_backend_identity_alive`; transfer function ownership after migration.
- [ ] Grant the function owner only the catalog visibility required for PID/backend-start liveness checks.
- [ ] Provision distinct dispatch and control database identities and validate their independent connection URLs.
- [ ] Grant dispatch SELECT on stop state without UPDATE; grant control the narrowly scoped stop-state UPDATE privilege.
- [ ] Grant each identity only its required permit/audit operations and EXECUTE on the liveness function.
- [ ] Confirm dispatch and control identities have no DDL, table ownership, TRUNCATE, or `pg_read_all_stats` membership; confirm neither owns the audit table.
- [ ] Verify dispatch UPDATE on stop state and TRUNCATE on audit are rejected; verify audit UPDATE/DELETE/TRUNCATE triggers reject mutation.
- [ ] Verify mandatory TLS with trusted CA and matching hostname; reject untrusted CA and hostname mismatch.
- [ ] Test admission versus activation races using independent identities and shared/exclusive transaction advisory locks.
- [ ] Test simultaneous orphan reconciliation of the same permit; exactly one caller may remove it.
- [ ] Test permit durability after client/session loss and explicit completion semantics.
- [x] Disposable CI: verify denied reconciliation audit (actor, permit, generation), wrong actor and permit scope, live-backend refusal with permit persistence, and guarded DELETE liveness predicate.\n- [ ] Independently race backend termination against the guarded DELETE liveness recheck.
- [ ] Validate backup residency, recovery, key custody, rotation, retention, and operational monitoring independently.

Do not apply migrations, provision roles, import production keys, connect Vault/MinIO, or deploy from this PR.
