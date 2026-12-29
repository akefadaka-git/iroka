# G0 PostgreSQL boundary — review checklist

This document is a code-review and infrastructure handoff checklist. It does not authorize any production action.

- [ ] Review migration 0001 on a disposable PostgreSQL instance.
- [ ] Verify first-install state is emergency-stop engaged and repeated migration leaves state and permits unchanged.
- [ ] Create a dedicated non-login owner for `iroka_g0_backend_identity_alive`; transfer function ownership after migration.
- [ ] Grant the function owner only the catalog visibility required for PID/backend-start liveness checks.
- [ ] Grant runtime role EXECUTE on the liveness function and only the required G0 table operations.
- [ ] Confirm runtime has no DDL, table ownership, TRUNCATE, or `pg_read_all_stats` membership.
- [ ] Verify VerifyFull TLS with trusted CA and matching hostname; reject untrusted CA and hostname mismatch.
- [ ] Test admission versus activation races using independent connections.
- [ ] Test permit durability after client/session loss and explicit completion semantics.
- [ ] Test denied reconciliation audit, wrong actor/permit scope, live-backend refusal, and repeated liveness check in DELETE.
- [ ] Validate backup residency, recovery, key custody, rotation, retention, and operational monitoring independently.

Do not apply migrations, provision roles, import production keys, connect Vault/MinIO, or deploy from this PR.
