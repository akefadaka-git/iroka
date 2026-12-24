# G11 Proposed Profile Conformance Test Plan

**Status:** PROPOSED TEST SPECIFICATION — NOT RATIFIED; NOT EXECUTABLE PRODUCTION TESTS  
**Profiles:** A (artifact identity), B (Ed25519 attestation), C (external audit checkpoint)  
**Branch:** `feat/brain-d5-inga-integration`

This plan defines independent acceptance tests to implement after the Owner approves the corresponding normative profiles. It does not claim that production adapters exist or that the profiles are ratified. Existing D5.3 unit tests remain interface tests only.

## Test harness requirements

- Production adapters MUST be tested through public interfaces, not private helper functions.
- Expected hashes and signatures MUST be generated independently from the implementation under test.
- Tests MUST include fault injection, restart/recovery, concurrency and trust-source outage.
- Test fixtures MUST use isolated ephemeral registries, trust stores and checkpoint destinations; no production keys or data.
- A test-only permissive verifier MUST never be compiled into a production feature set.
- Every test report MUST record profile version, adapter build identity, test-vector version and exact source SHA.
- Negative tests MUST assert both the error classification and absence of a positive assurance receipt/authorization.

## A — Artifact identity and SHA-256

| ID | Scenario | Expected result |
|---|---|---|
| A-01 | Known exact byte vector | Computed domain-separated SHA-256 equals independent expected digest |
| A-02 | Mutate one byte | Digest mismatch; validation rejected |
| A-03 | Registry returns wrong byte length | Resolver rejects |
| A-04 | Mutable alias or branch ref | Resolver rejects |
| A-05 | Immutable artifact version resolves | Receipt binds registry, ID, version, length and digest |
| A-06 | Registry metadata digest differs from computed digest | Resolver rejects |
| A-07 | Contract or policy content changes after snapshot | In-flight request retains pinned snapshot or rejects; never silently changes |
| A-08 | Dependency unavailable/revoked | Validation rejected |
| A-09 | Missing/ambiguous artifact | Resolver rejects |
| A-10 | Forged caller receipt or digest | Trust boundary rejects |
| A-11 | Cross-domain digest reused | Domain separation prevents acceptance |
| A-12 | Resolver restart during request | Same immutable version and receipt identity or fail closed |

## B — Ed25519 attestation and nonce lifecycle

| ID | Scenario | Expected result |
|---|---|---|
| B-01 | Independent Ed25519 known-answer vector | Exact public key/signature verification result |
| B-02 | Valid canonical envelope and trusted key | Attestation accepted once |
| B-03 | Mutate each signed field | Signature verification fails |
| B-04 | Wrong domain or profile version | Rejected |
| B-05 | Non-canonical or duplicate-field encoding | Rejected before trust decision |
| B-06 | Wrong validation reference or digest | Rejected |
| B-07 | Wrong principal, key ref, key version or purpose | Rejected |
| B-08 | Unknown, expired or revoked key | Rejected |
| B-09 | Trust snapshot stale or unavailable | Fail closed |
| B-10 | Valid scoped unexpired nonce | Exactly one successful consumption |
| B-11 | Expired or wrong-scope nonce | Rejected |
| B-12 | Concurrent replay race | Exactly one caller succeeds; all others rejected |
| B-13 | Replay after process restart | Rejected by durable nonce state |
| B-14 | Caller-supplied timestamp/status spoofing | Ignored/rejected; trusted Kernel state governs |
| B-15 | Key rotation | New key version used; historical key identity unchanged |
| B-16 | Revocation during verification | Result follows ratified atomic snapshot semantics; no stale trust acceptance |

## C — External audit checkpoints and recovery

| ID | Scenario | Expected result |
|---|---|---|
| C-01 | Independent Ed25519 checkpoint vector | Valid signature accepted |
| C-02 | Stored checkpoint read-back | Exact signed bytes and chain head verified |
| C-03 | Mutate any signed checkpoint field | Verification fails |
| C-04 | Unknown/revoked checkpoint key | New checkpoint rejected |
| C-05 | Sequence rollback or duplicate altered sequence | Rejected |
| C-06 | Broken previous-checkpoint link | Fork/continuity failure |
| C-07 | Replace local DB and recompute local chain | Mismatch with independent anchor detected |
| C-08 | Truncate/delete/reorder local events | Integrity failure detected |
| C-09 | External destination unavailable | No false claim of anchored durability; policy fail-closed |
| C-10 | Crash before external write | Safe retry; no lost acknowledged checkpoint |
| C-11 | Crash after write before local acknowledgment | Idempotent read-back/reconciliation |
| C-12 | Forged durable-write receipt | Independent read-back rejects |
| C-13 | Trusted time unavailable/regresses | Policy-defined fail-closed behavior |
| C-14 | Recovery from last valid checkpoint | Verify forward without rewriting history |
| C-15 | Conflicting fork | Halt and require authorized audited resolution |
| C-16 | Checkpoint lag exceeds approved maximum | Positive authorization blocked/escalated per ratified policy |

## Independent review acceptance criteria

The reviewer MUST verify:
1. The implementation's profile version matches the ratified version exactly.
2. Cryptographic vectors are independently reproduced.
3. The resolver cannot substitute caller-controlled bytes or mutable references.
4. Signature verification binds every required field.
5. Nonce consumption is atomic and durable across restart.
6. Trust/revocation and trusted-time failures are fail closed.
7. External checkpoints are independently stored and independently verifiable.
8. Rollback, truncation, fork and recovery tests are exercised.
9. No test-only permissive adapter is reachable in production builds.
10. Existing D1–D4 and D5.1–D5.3 invariants remain unchanged.

## Execution status

No executable production conformance suite is added before ratification because the test oracles depend on the exact approved canonicalization, envelope, key lifecycle, nonce transaction and checkpoint policies. Implementing assertions against unapproved guesses would falsely freeze those guesses as protocol.

- Profile A: **Awaiting ratification**
- Profile B: **Awaiting ratification**
- Profile C: **Awaiting ratification**
- Executed tests for these proposed profiles: **None**
- Existing D5.3 exact-SHA run remains the only source-level CI evidence cited by the project status.
