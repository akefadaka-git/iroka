# G11 checkpoint and recovery contract — bounded G0 slice

**Status:** implementation contract and test adapter only; not production-ready.
**Base:** G0 cognitive integration branch `fdf11dfc5a5cdcc35c169d41da5f7c1bf2ffe1b7`.

## Scope

The `iroka-g11` crate defines a versioned, deterministic checkpoint payload, SHA-256 content digest, provider-neutral anchor interface, idempotent append semantics, and a read-only recovery verifier. It is deliberately independent of the cognitive task state machine and does not grant G02 authorization, satisfy G09 execution-boundary checks, or change G0 stop-state behavior.

## Contract invariants

- The V1 checkpoint encoding is fixed-order and length-prefixed with a domain separator. It does not depend on JSON object ordering or platform endianness.
- Each checkpoint binds stream identity, protocol and chain formats, checkpoint number, first/last event sequence, event count, event-head hash, previous checkpoint digest, hash algorithm, and creation time.
- Event sequence gaps are valid because PostgreSQL sequence allocation can leave gaps after rollback. Event counts must fit the sequence range and increase monotonically between checkpoints.
- The first checkpoint has a zero predecessor digest; later checkpoints require a non-zero predecessor.
- An anchor adapter must serialize appends per stream. Repeating the same checkpoint number and digest is idempotent; equivocation, gaps, non-monotonic heads, and predecessor mismatch are rejected.
- Recovery reads the complete retained checkpoint history and the independent high-water value, validates checkpoint digests and predecessor continuity, and asks the local chain reader to verify the full event chain from genesis plus the exact anchored prefix.
- Local state behind the independent high-water mark, a forked prefix, truncated anchor history, or unavailable evidence fails closed. A local tail ahead of the anchor is reported as unanchored; the verifier does not mutate it.

## Explicit non-goals

This slice does not implement checkpoint signing, witness quorum, HTTPS/WORM clients, production anchor deployment, signer/HSM/KMS key custody, credential provisioning, recovery approvals, restore orchestration, or a PostgreSQL implementation of `AuditChainReader`. The test-only in-memory anchor is not an independent trust boundary. The interface's production adapter must authenticate the independent service and validate its attestation under separately reviewed trust policy.

No migrations are added or executed. No production data, keys, secrets, external endpoints, providers, or runtime dispatch paths are touched. No release, merge, or deployment is authorized.

## Required next gates

1. Independent review of canonical encoding and fixed test vectors.
2. Production-grade signature/attestation and witness-quorum contract, with trust-root and custody evidence kept outside the application host.
3. A read-only PostgreSQL chain reader that verifies the G0 G11 chain from genesis without changing G0 state or permissions.
4. Adversarial adapter tests for equivocation, history truncation, high-water rollback, unavailable witness, and malformed attestation.
5. Separate legal retention, residency, restore, incident, and operational acceptance before any production use.
