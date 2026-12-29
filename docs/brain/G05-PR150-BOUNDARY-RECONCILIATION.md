# G05 PR #150 Boundary Reconciliation

- Contract: `IROKA-G05-MEM-001` v1.0.0 (Owner-approved; see PR #33)
- Integration target: `feat/iroka-cognitive-runtime` / PR #150
- Status: **PARTIAL — unsafe prototype is contained; G05 authority/encryption ports and the separate G11 memory audit stream are defined, but no production memory service or encrypted repository is wired.**
- This record is an implementation gate, not an approval to activate memory or ingest real-user content.

## 1. Immediate containment

The previous `crates/iroka-cognitive/src/memory.rs` SQLite prototype accepts a caller-constructed `MemoryScope` and stores content and provenance as plaintext SQLite text. Its local audit table is not the G11 lifecycle audit authority.

The module is now compiled only under `cfg(test)`. It is no longer exported or compiled into production library builds. Its synthetic tests remain as historical prototype tests; passing them would not establish G05 acceptance.

No real-user content may be written by this prototype. Do not re-export it or restore a production constructor.

## 2. Reconciled authority chain

The production boundary must implement the Owner-approved sequence:

1. **G01:** receive a `VerifiedPrincipal` produced by the canonical credential verifier. G05 must not authenticate or construct principals.
2. **Tenant authority:** resolve immutable tenant membership and application context server-side. A client tenant value is a selector only.
3. **G02:** authorize the exact operation, tenant, subject, purpose, classification, lifecycle state and sharing scope before metadata or content access. An ALLOW decision is not a G09 execution grant.
4. **G05 consent and approval:** independently verify purpose-specific episodic opt-in and revocation. Durable activation requires a record-bound, single-use human approval; organizational records additionally require a currently designated reviewer.
5. **G11:** emit versioned, content-free lifecycle events and require the agreed durable audit guarantee before reporting a mutation complete.

Memory consent is not provider consent. The provider-consent ledger MUST NOT issue or verify G05 memory consent.

## 3. Current PR #150 interface gaps

Read-only inspection of the current target branch found:

- G01 `VerifiedPrincipal` and credential-verification primitives exist.
- The current Kernel `AuthorizationRequest` contains subject, capability, resource and risk, but not the full tenant/purpose/classification/memory lifecycle envelope required by G05.
- The current branch does not expose the server-resolved tenant context/resolver used by the separate B03/B04 G05 implementation branch.
- No authoritative episodic memory opt-in/revocation service is wired into this branch.
- No canonical organization-scoped reviewer-delegation provider is wired. Global G02 capability or Owner approval alone must not establish organizational reviewer designation.
- The current G11 `AuditSink` remains decision-only. A separate `MemoryLifecycleAuditSink` has now been added to the Kernel; the concrete G05 repository outbox is still missing.

PR #34's G05 domain core and authority ports are useful reference material, but its own implementation record identifies these production dependencies as unresolved. Its branch is based on a different stacked Kernel baseline and must not be copied into PR #150 as if its adapters already match this branch.

## 4. Boundary ports and G11 lifecycle stream added

The production-facing contracts are now defined in `crates/iroka-cognitive/src/memory_boundary.rs` and exported by the cognitive crate:

- `TenantAuthority` resolves context from a G01 `VerifiedPrincipal`; the client tenant is a selector only.
- `G02MemoryAuthorization` receives the complete G05 operation envelope. Organization-scoped reviewer administration has an explicit default-deny method; a global capability does not imply organizational delegation.
- `G05EpisodicConsentAuthority` rechecks current purpose-bound opt-in and withdrawal state.
- `G05DesignatedReviewerAuthority` receives a record-bound approval receipt including designation/version, tenant, organization, memory ID, record version, digest, purpose, classification, reviewer and policy version. Proof cryptography/key binding must remain G01-owned.
- `MemoryContentCipher`, `MemoryKeyLifecycleAuthority`, and `EncryptedMemoryRepository` define ciphertext-only persistence, envelope-key lifecycle, deletion outbox, tombstone finalization and restore reconciliation.
- `MemoryDerivativeDeletionAuthority` defines idempotent derivative deletion.

The old plaintext SQLite prototype is compiled only under `cfg(test)`; it is no longer part of production library builds.

### G11 implementation now present on this branch

The separate Kernel stream is implemented in `crates/iroka-kernel/src/memory_audit.rs`:

- schema ID `iroka.g11.memory-lifecycle-event`, version 1;
- content-free event payloads, deliberately excluding content hashes and excerpts;
- append-only SQLite event storage with a SHA-256 hash chain and integrity verification;
- stable event-ID idempotency; identical retries succeed and conflicting reuse is rejected;
- strict event namespace and field validation.

The cognitive boundary's `deliver_audit_event` maps G11 failures to `AuditUnavailable`. The G05 repository contract requires durable outbox acknowledgement only after G11 accepts the event.

### Isolated preflight evidence

At exact SHA `6d8568cf18e57391d15b58a7bfb8447d81c6c18b`:

- `cargo fmt --all -- --check`: PASS.
- `cargo check --workspace --all-targets --locked --features iroka-cognitive/test-support`: PASS.
- `cargo test -p iroka-kernel memory_audit::tests --locked`: **5 passed, 0 failed** (71 other Kernel unit tests and 2 integration tests filtered out).

Run #52075289305, job #161019196447. This was a compile-only workspace check plus the isolated G11 audit test module; it was **not** the full G05 lifecycle suite. The initial dead-code warning from the test-only prototype was removed and the subsequent compile check completed without warnings.

At exact SHA `ae45870d0fdf55af1d1bc684d6091cb8566b3cf5`, the latest preflight passed:

- `cargo fmt --all -- --check`: PASS.
- `cargo check --workspace --all-targets --locked --features iroka-cognitive/test-support`: PASS.
- Kernel G11 audit tests: **5 passed, 0 failed**.
- Cognitive G05 boundary tests: **2 passed, 0 failed**.

Run #52075791663, job #161020766031. The boundary tests cover default-deny organization reviewer administration and fail-closed behavior when G11 is unavailable. The full lifecycle suite remains deferred. Formatter artifact #17962701091 was retrieved and inspected; the Git blob hashes for all three Rust files match the committed files exactly.

**Limits:** this G11 store is currently a single-node SQLite implementation. There is no external checkpoint anchoring, no cross-database atomicity, and no concrete G05 repository/outbox adapter yet. The ports are not a runnable production memory service.

## 4. Encrypted persistence requirements

The replacement repository must not persist plaintext content or provenance. Before production construction is possible, the storage design must specify and implement:

- authenticated encryption for every persisted content/provenance payload;
- server-side envelope-key management, key identifiers, key rotation and revocation;
- authenticated associated data binding at least the record ID, tenant, subject, purpose, classification, schema version and record version;
- nonce uniqueness/misuse-resistance rules and cryptographic format versioning;
- integrity failure handling that fails closed without returning partial plaintext;
- encrypted database/WAL/temp/backup handling and prevention of plaintext spill to logs, crash dumps or temporary files;
- a migration/recovery plan for ciphertext and key-version changes.

No AEAD algorithm or production key-management provider is silently selected by this record. Algorithm, key custody and rotation policy require a separately reviewed implementation decision.

## 5. Audit, deletion and recovery requirements

- G05 mutations must create content-free, versioned G11 audit events through a transactional outbox or an equivalently justified atomic protocol.
- Outbox delivery must be retryable, idempotent and deduplicated by stable event ID. An unavailable audit authority must fail closed.
- User deletion and retention expiry must atomically remove or tombstone primary records and enqueue every derivative/cache/index/replica deletion before reporting completion.
- Derivative deletion workers must be idempotent, retryable and independently acknowledge confirmed deletion.
- Deletion must prevent resurrection from backups, stale replicas, caches or restored indexes. Any legally required retention hold must be explicit and auditable.
- Recovery tests must cover interrupted writes, interrupted deletion, WAL recovery, outbox replay, key loss/revocation, backup restore, version conflicts and concurrent consent revocation.

## 6. Implementation sequence and validation gate

1. Reconcile the G01 and server-side tenant context APIs onto this branch.
2. Add the canonical G02 memory-operation adapter, including organization-scoped reviewer delegation; do not create a parallel policy engine.
3. Wire the authoritative G05 episodic consent/revocation and record-specific reviewer-approval authorities.
4. Implement the concrete G05 transactional repository/outbox adapter against the Kernel G11 event stream; preserve idempotent delivery and fail-closed audit behavior.
5. Select and review the AEAD/key-custody design, then implement encrypted persistence, per-record key lifecycle and rotation.
6. Implement deletion workers, tombstones, retention, backup-resurrection prevention and crash recovery.
7. Add boundary tests for authorization-before-content-access, consent revocation races, approval replay, tenant isolation, audit outage, encryption integrity, deletion completeness and recovery.
8. Only after steps 1–7 are reviewed and complete, run the full lifecycle suite against one exact SHA.

Intermediate commits use the temporary `[defer-g05-lifecycle]` CI marker so the full lifecycle workflow remains skipped while prerequisites are incomplete. Remove this gate before final exact-SHA validation and before any merge. Semantic/vector retrieval remains deferred. External-provider execution remains disabled. No migration, real-user memory ingestion, merge, release or deployment is authorized.


## 7. Cryptography and key-custody target selected

Decision record: `docs/brain/G05-CRYPTO-KEY-CUSTODY-DECISION.md` (commit `b77eab3158218385e31ccab9ca17bf93bc8801cd`).

The implementation target is now AES-256-GCM-SIV (RFC 8452), envelope encryption with one random DEK per record, and a dedicated IROKA G05 Key Authority whose production KEK is injected by the host secret-management facility (Linux reference: systemd encrypted credentials). The KEK is not stored in SQLite or the repository. The SQLite record repository, G11 audit outbox and derivative/key-deletion outbox must share one transaction boundary in the single-node adapter.

This decision supersedes the earlier statement that no AEAD/key-custody target had been selected. It does **not** mean the cipher, key provider, repository or workers have been implemented or validated. The workspace currently declares Rust 1.75; select and pin an AES-GCM-SIV release compatible with that MSRV, or separately approve an MSRV change. The latest 0.12.x line requires Rust 1.85 and must not be adopted under the current workspace floor.

Remaining implementation gates: pinned dependency and lockfile review; concrete AEAD and key authority; encrypted SQLite repository; transactional G11 and deletion outboxes; idempotent derivative/key workers; backup/WAL/tombstone recovery; revocation-race tests; exact-SHA focused validation. Full lifecycle validation remains deferred.
