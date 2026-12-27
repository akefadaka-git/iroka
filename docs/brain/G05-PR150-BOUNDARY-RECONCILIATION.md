# G05 PR #150 Boundary Reconciliation

- Contract: `IROKA-G05-MEM-001` v1.0.0 (Owner-approved; see PR #33)
- Integration target: `feat/iroka-cognitive-runtime` / PR #150
- Status: **BLOCKED — prototype containment is implemented; production authority and encrypted persistence are not.**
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
- The current G11 `AuditSink` records authorization decisions; it is not the versioned G05 memory lifecycle event contract or transactional lifecycle outbox.

PR #34's G05 domain core and authority ports are useful reference material, but its own implementation record identifies these production dependencies as unresolved. Its branch is based on a different stacked Kernel baseline and must not be copied into PR #150 as if its adapters already match this branch.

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
4. Agree and implement the G11 versioned lifecycle event contract and durable outbox.
5. Implement encrypted repository/key management, then deletion, retention, crash recovery and backup-resurrection controls.
6. Add boundary tests for authorization-before-content-access, consent revocation races, approval replay, tenant isolation, audit outage, encryption integrity, deletion completeness and recovery.
7. Only after steps 1–6 are reviewed and complete, run the full lifecycle suite against one exact SHA.

Semantic/vector retrieval remains deferred. External-provider execution remains disabled. No migration, real-user memory ingestion, merge, release or deployment is authorized.
