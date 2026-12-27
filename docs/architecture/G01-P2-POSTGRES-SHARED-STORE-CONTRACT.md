# G01 P2 — Shared PostgreSQL SecurityStore Contract and Reconciliation

**Status:** implementation contract / draft; not production approval  
**Parent:** accepted P1 PR #161, head `4363eb1ed7521ef33bda32ddb577d7712d592c51`  
**P2 branch:** `feat/g01-postgres-shared-store-p2`  
**Target architecture:** one canonical shared transactional authority store for multi-node IROKA services

## 1. Objective and boundary

P2 replaces the single-process SQLite-only persistence dependency with a complete persistence port that can be implemented by both the existing SQLite adapter (single-node/test profile) and a shared PostgreSQL adapter (multi-node profile). The port must preserve every security operation currently implemented by `security_store.rs`, the P1 authority checkpoint contract, and the current Owner approval and tenant-resolution behavior.

This work does not provision a production database, generate or activate production trust roots or Owner keys, migrate production data, choose a hosting provider, deploy a service, or enable external model execution. No production credentials or private key material may enter source, CI variables, test logs, or artifacts.

P1 remains a required parent. P2 must retain its public interfaces and must not replace current-main security semantics with an older candidate implementation.

## 2. Source reconciliation and disposition

| Source | Observed state | P2 disposition |
|---|---|---|
| Current `main` `security_store.rs` | Canonical SQLite implementation; trust bundle monotonicity, revocations, one-time approval consumption, signed command replay protection, reviewer-proof consumption, tenant membership | Preserve behavior and make every operation part of the adapter contract |
| Current `main` `owner_approval.rs` | Verifier currently coupled to `Arc<SqliteSecurityStore>`; performs signature/scope/time/revocation checks and atomic consume; signed Owner command includes tenant membership mutation | Adapt the store dependency only; preserve validation order, error mapping, and signed-command semantics |
| Accepted P1 `security_store.rs` | Adds `AuthorityCheckpointStore` and SQLite checkpoint implementation | Preserve and implement the same checkpoint contract in PostgreSQL |
| PR #154 / `feat/control-plane-postgres-adapter` | Small `SecurityStore` trait: trust bundle install/version, approval revoked/consume, signed revocation, and `RevocationChecker` | Incomplete. Do not adopt as-is |
| PR #156 / `feat/security-store-verifier-lifecycle` | Generalizes Owner approval and trust lifecycle over the narrow trait | Reuse only after extending the trait to all canonical operations and reconciling against P1 |
| PR #157 / `feat/security-store-postgres-hardening` | 547-line PostgreSQL adapter with verified TLS, runtime privilege checks, transaction-scoped advisory lock, replay-safe commands, approval receipt validation, and integration tests | Reuse as a foundation, not a wholesale merge; it lacks reviewer-proof, tenant-membership and authority-checkpoint methods/tables |
| PR #157 base `feat/security-store-postgres-adapter` | Earlier PostgreSQL adapter | Historical dependency only; not a P2 base |

Historical branches are evidence and source material, not authoritative bases. P2 is based on the exact accepted P1 SHA above.

## 3. Required persistence port

The contract must expose all of the following operations. The concrete names may be adjusted for idiomatic Rust, but no behavior may be omitted.

### 3.1 Trust lifecycle
- Install a signed/verified trust-bundle version with digest, issued/expiry/installation times.
- Read the highest installed trust-bundle version.
- Reject version rollback; allow same-version retry only for the identical digest.
- Keep version history and current-state update in one transaction.

### 3.2 Revocation and signed security commands
- Query credential revocation by `(issuer, credential_id)`.
- Query signing-key revocation by `(issuer, key_id)`.
- Query approval revocation by `approval_id`.
- Apply an authenticated Owner-signed security command atomically with its replay marker, audit/command record, and effect.
- Distinguish exact replay (idempotent non-application) from same command ID with a different digest (conflict).
- Recheck the Owner signing-key revocation inside the same serialized transaction that applies the command.
- Preserve all target variants: credential, signing key, approval, and tenant membership.
- Tenant membership writes must be monotonic by version; equal or lower versions cannot overwrite state.

### 3.3 Approval consumption
- Consume a one-time approval receipt with all fields bound: approval ID, payload digest, Owner subject, signer issuer/key, request subject, capability, resource, policy version, issue/expiry/consumption times.
- Validate non-empty identifiers, 32-byte digest, valid time ordering, checked arithmetic, and maximum 900-second lifetime at the storage boundary.
- In one transaction, serialize with revocation writes, recheck signer-key and approval revocation, insert unique consumption and receipt, and commit.
- Return `false` for already-consumed approval; fail closed on storage/transaction errors.

### 3.4 Reviewer-proof consumption
- Persist unique consumption keyed by `(issuer, credential_id, proof_id)`, with 32-byte proof digest and consumption time.
- Reject duplicate key use and digest conflicts; never silently treat a second proof consumption as success.
- This operation must be represented in the trait and implemented in both adapters.

### 3.5 Tenant membership
- Read membership by the exact pair `(subject, tenant_id)`, returning active state, version, and update time.
- Write membership only through the authenticated signed-command path, preserving command provenance and monotonic version checks.
- Enforce composite-key isolation. A membership for one subject or tenant must never satisfy another pair.
- No caller-supplied tenant identifier is trusted as authorization; callers must derive/validate it through the existing identity and tenant-resolution flow.

### 3.6 P1 authority checkpoints
Implement `AuthorityCheckpointStore` in PostgreSQL:
- `advance_checkpoint(registry, revision, digest)`
- `verify_checkpoint(registry, revision, digest)`
- Permit only the P1 registry identifiers (`identity_roots`, `identity_succession`, `compatibility`), positive revisions and 32-byte digests.
- Enforce monotonic revisions; same revision is idempotent only for the same digest; lower revisions fail as rollback; same-revision different digest fails as conflict.
- Serialize updates transactionally across independent service instances.
- Keep the SQLite checkpoint adapter for the explicitly single-node/test profile. A same-host second SQLite file is not production anti-rollback protection.

## 4. Transaction, isolation and failure invariants

1. PostgreSQL is the single canonical writer for shared multi-node authority state. SQLite is not a concurrent writer or failover authority in that profile.
2. Every mutating security operation uses database transactions and a consistent serialization mechanism. A process-local mutex is not sufficient across nodes.
3. The lock ordering must be consistent across approval consumption, Owner command application, trust updates, tenant membership updates and authority checkpoints.
4. Unique constraints are the final replay/consumption defense; application pre-checks alone are insufficient.
5. Any partial failure rolls back the entire operation, including replay marker, receipt, audit/command record, revocation or membership effect.
6. Storage unavailability, unknown schema, missing table, privilege mismatch, TLS failure, malformed persisted state, or transaction ambiguity fails closed.
7. No automatic fallback from PostgreSQL to SQLite is permitted.
8. Tenant-scoped reads and writes must use parameterized queries and exact composite keys; no cross-tenant fallback.
9. Do not expose database errors, SQL, connection strings, schema topology, or secrets to callers/logs.
10. All timestamps and unsigned integer conversions use checked bounds; no truncating casts.

## 5. PostgreSQL adapter and schema requirements

Retain the candidate's good foundations:
- TLS with configured CA, peer verification, hostname/SAN validation, SNI and TLS 1.2+ minimum; no plaintext fallback.
- Separate migration-only schema initialization from runtime connection.
- Runtime role has schema USAGE but no schema CREATE, database CREATE, or TEMP privileges.
- Validate schema identifier before quoting; set a restricted search path and verify all required relations.
- Shared transaction-scoped advisory lock for serialized security writes, plus database uniqueness constraints.
- Integration tests use independent database connections, not only a single client or Rust mutex.

Extend the schema with:
- `reviewer_proof_consumptions` with primary key `(issuer, credential_id, proof_id)`.
- `tenant_memberships` with primary key `(subject, tenant_id)`, active check, positive version, updated time and command ID.
- `authority_registry_checkpoints` with primary key `registry`, positive revision and 32-byte digest.
- Separate `security_command_replays` and `security_command_log`; do not reuse the approval-consumption namespace for commands.
- Preserve trust history/state, revocation tables, approval receipts and approval-consumption uniqueness.

Migrations must be versioned, deterministic, idempotent where safe, and run only through a separately authorized migration role. Runtime startup must never perform DDL.

## 6. Integration boundaries

- `OwnerApprovalVerifier` must depend on `Arc<dyn SecurityStore>` (or equivalent object-safe port), not a concrete SQLite type.
- Trust-bundle installation and `TrustSnapshotManager` must consume the same port.
- G01 authority-registry evaluation must receive a shared implementation of `AuthorityCheckpointStore` and `RevocationChecker`.
- Preserve existing Kernel public APIs where possible; any intentional API change must be documented and tested.
- `TenantMembershipResolver` must use the persisted membership operation without widening trust in request-supplied tenant context.
- Audit remains an explicit assurance boundary; the PostgreSQL store's command log is not a substitute for the append-only audit sink or independent audit checkpoint anchoring.

## 7. Required verification matrix

| Area | Required evidence |
|---|---|
| Port completeness | Compile-time adapter conformance for every method in SQLite and PostgreSQL |
| Trust | Monotonic version, identical retry, conflicting same version, rollback, history atomicity |
| Revocation | Credential/key/approval lookup; concurrent revocation vs approval consume; Owner signer self-revocation |
| Approval | Exact scope receipt, malformed receipt, expired/overlong receipt, duplicate consume, concurrent independent clients |
| Commands | Exact replay, changed digest conflict, rollback on effect failure, replay marker/log/effect atomicity |
| Reviewer proofs | Unique consume, duplicate reject, persistence across restart |
| Tenant membership | Composite-key isolation, monotonic version, inactive membership, no cross-tenant read/write |
| P1 checkpoints | Revision monotonicity, digest conflict, rollback rejection, independent-client race, restart/restore behavior |
| PostgreSQL hardening | Verified TLS positive/negative tests, runtime privileges, no DDL, no TEMP, schema/search_path isolation |
| Reliability | Transaction rollback, connection loss/ambiguous outcome, bounded timeout, fail-closed behavior |
| Regression | Existing Kernel authorization, Owner approval, trust lifecycle, G01 tests unchanged in meaning |
| Quality | fmt, workspace/all-target locked check, production feature check, full tests, G01 audit, Clippy with warnings denied |

## 8. Acceptance and release gates

- P2 stays on a separate draft branch and draft PR.
- Exact PR-head SHA must pass all required CI jobs; inspect job logs and artifacts against that exact SHA.
- Do not merge P2 until the user separately accepts the completed implementation and evidence.
- Do not run production migrations, provision production roles/secrets, generate/activate production trust material, or deploy under this P2 authorization.
- Report any unimplemented operation or unavailable integration test as a blocker; do not relabel it complete.

## 9. Current known gaps at reconciliation start

- The narrow historical `SecurityStore` trait omits reviewer-proof consumption, tenant-membership lookup, and P1 authority checkpoints.
- The PostgreSQL candidate adapter and its schema omit those same three capabilities.
- The current canonical Owner verifier is coupled to `Arc<SqliteSecurityStore>`.
- The current P1 branch adds the checkpoint trait to SQLite, but the historical PostgreSQL candidate does not implement it.
- The current main SQLite adapter already contains reviewer-proof consumption and tenant-membership read/write behavior; those are mandatory compatibility requirements, not optional future work.


## 10. Implementation status (draft)

The P2 branch currently contains the shared `SecurityStore` port, the SQLite
conformance implementation, Owner approval and trust-lifecycle dependency
inversion, and a PostgreSQL adapter ported from the historical hardening
candidate. The PostgreSQL schema and adapter have been extended for reviewer
proof consumption, tenant membership and P1 authority checkpoints. Targeted
integration tests cover uniqueness, tenant-pair isolation/version rollback,
and checkpoint monotonicity across independent connections.

This is a draft implementation statement, not an acceptance assertion. The
first exact-SHA validation attempts stopped at `cargo fmt --check`; formatting
corrections have been applied. The next exact-SHA workflow must pass formatting,
compilation, production-feature checks, the complete unit/contract suite, the
G01 audit, PostgreSQL integration tests and Clippy before this work can be
presented for acceptance. Any later compile, test or runtime failure reopens
the relevant contract item as a blocker.

## 11. P1 merge reconciliation (2026-12-27)

P1 PR #161 was merged into `main` with merge commit
`8b4dece2e167f7859664f7c8258067f1ebcad55c`. The P2 branch was reconciled
without rewriting its implementation commits: reconciliation commit
`8e2c10fbf440b0eb5e8a5ea7a0ddc6524e0a9283` has the accepted P1 merge as
its first parent and the previously validated P2 head
`08b006991e01cc872fd2b178289fa8a4ace44fa4` as its second parent. Its tree
is unchanged from that P2 head (`a77488096f62e6b1bb16a2a38420a85e56f9fdd8`).

A GitHub comparison of `main` against the reconciled P2 head reports
`ahead` with zero commits behind. The resulting change set contains the
12 P2 implementation, workflow, test and documentation files; P1 is no
longer part of the proposed diff. This preserves the accepted P1 ancestry
and avoids a wholesale rebase or conflict-prone rewrite.

The final acceptance workflow must run against the exact resulting branch
head after this reconciliation record is committed. Its result, not the
earlier P2 run, is the validation evidence for the reconciled candidate.
