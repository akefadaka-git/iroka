# G05 Cryptography and Key-Custody Decision

- Contract: `IROKA-G05-MEM-001` v1.0.0
- Scope: PR #150, `feat/iroka-cognitive-runtime`
- Status: **IMPLEMENTATION DECISION — approved target for the next implementation slice; not production security approval.**
- This decision does not authorize real-user ingestion, production activation, release, or deployment.

## 1. Authenticated encryption

Select **AES-256-GCM-SIV (RFC 8452)** for the G05 record-payload AEAD.

- Use the RustCrypto `aes-gcm-siv` implementation, pin an MSRV-compatible release compatible with this workspace's Rust 1.75 floor, and lock the complete dependency graph.
- The current latest 0.12.x release is not eligible for this workspace without an explicit MSRV uplift; do not silently raise the workspace MSRV. Evaluate the 0.11.x line and verify the selected release's published metadata and source before pinning.
- Every record payload is encrypted with an independently generated 256-bit DEK. The DEK encrypts the canonical serialized content plus provenance envelope.
- Associated data is a versioned, canonical, unambiguous encoding of record ID, tenant, subject, application, purpose, classification, schema version and record version. Domain-separate the encoding and reject missing/invalid fields.
- The AEAD nonce is 96 bits, generated from the OS CSPRNG for every encryption. Persist the nonce with the ciphertext. GCM-SIV's nonce-misuse resistance is defense in depth, not permission to reuse nonces or ignore the algorithm's usage bounds.
- Persist the authentication tag as part of the AEAD ciphertext output. Authentication failure returns no plaintext and is mapped to an integrity failure.
- Zeroize transient DEKs, unwrapped keys and plaintext buffers where supported. Never log payloads, keys, nonces with secrets, or decrypted provenance.

This is a selected implementation target, not a claim that the crate has undergone an independent security audit. Dependency review, RFC test vectors, known-answer tests and target-device performance tests remain required.

## 2. Key custody

Select a **dedicated IROKA G05 Key Authority service boundary**, separate from the SQLite metadata repository and from G11.

- The service owns the KEK hierarchy and all wrap, unwrap, rotate and destroy operations.
- The production KEK is supplied by the host's secret-management facility at process start (Linux reference deployment: systemd encrypted credentials delivered to a restricted service identity). It must not be stored in SQLite, Cargo configuration, repository files, environment diagnostics, logs, backups or CI artifacts.
- The service exposes opaque key handles and authenticated operations; G05 repository code never receives or persists the KEK.
- Use envelope encryption: one random DEK per record, wrapped by the active KEK version. Persist only the wrapped DEK, KEK key ID/version, nonce, algorithm/version and ciphertext.
- Rotation rewraps DEKs under a new KEK version without decrypting record content. Keep old KEK versions available only for the bounded migration window, then revoke them after inventory and verification.
- Destruction is idempotent and record-scoped. A destroyed/revoked key handle cannot be unwrapped; deletion completion requires confirmed key invalidation plus all derivative acknowledgements.
- Production construction must fail closed when the host credential is absent, malformed, weak, revoked, or unavailable. No generated-on-first-run production master key and no plaintext fallback.
- Tests use an in-memory deterministic test provider compiled only under test support. It must not be constructible in production builds.

The Linux systemd credential path is the reference host integration, not a claim that a particular production host has been provisioned. Before deployment, verify credential encryption, service identity, filesystem permissions, backup exclusion, restore behavior and recovery access. A TPM/HSM/KMS adapter can replace the host credential provider without changing G05's key API.

## 3. Repository and transactional guarantees

- Implement the encrypted record store and both outboxes in one SQLite database/transaction boundary for the single-node adapter.
- A mutation commits the encrypted row or tombstone, content-free G11 audit outbox event, and all required derivative/key deletion jobs in the same transaction.
- Audit delivery is at-least-once with stable event IDs; acknowledge only after G11 accepts the event. G11 idempotency makes retries safe.
- Derivative workers use stable idempotency keys and acknowledge only after the target confirms deletion. The record DEK destruction job is mandatory.
- Primary ciphertext purge is gated on all derivative and key-destruction jobs. Tombstones are retained independently of content backups so restore reconciliation cannot resurrect deleted records.
- SQLite WAL, database, WAL, SHM, temporary files and backups must be covered by the storage threat model. The adapter must not spill plaintext to SQLite or temporary files.

This adapter is explicitly single-node. Multi-node operation requires a shared transactional repository and a reviewed atomicity protocol; SQLite WAL is not a distributed transaction system.

## 4. Required validation before full lifecycle suite

1. Compile and run RFC 8452 known-answer vectors against the pinned implementation.
2. Test round-trip, AAD mismatch across every scope field, tampered ciphertext/tag/nonce, truncation, malformed key envelopes and no-partial-plaintext behavior.
3. Test fresh DEKs, key-version selection, rewrap rotation, revoked/unknown key denial, idempotent destruction and missing host credential fail-closed behavior.
4. Test transaction rollback across record + audit outbox + deletion outbox.
5. Test G11 outage/replay, duplicate event IDs, worker retry/idempotency, partial derivative failure and key-destruction failure.
6. Test WAL crash recovery, interrupted writes/deletes, restore with tombstones, stale backup replay, version conflicts and concurrent consent withdrawal versus read/write.
7. Inspect the exact-SHA test logs, dependency tree, lockfile and artifacts. Keep the full lifecycle workflow gated until all preceding tests pass.

## 5. Non-goals and restrictions

- No semantic/vector retrieval, external provider execution, or real-user memory ingestion.
- No merge, release, production activation or deployment.
- No claim of multi-node atomicity or independent cryptographic certification.
- Argon2id is not part of this record-encryption design; no password-derived master key is used.
