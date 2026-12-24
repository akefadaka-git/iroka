# G11 Profile B — Ed25519 Attestation, Key Trust and Single-Use Nonces

**Profile ID:** IROKA-G11-ATTESTATION-ED25519  
**Ratified version:** 0.1.0  
**Status:** RATIFIED — Owner-approved as written  
**Applies to:** D5.3 G11 attestation producer/verifier and Kernel nonce service  
**Compatibility:** Additive proposal; does not amend D1–D4 or the accepted G11 gene schema.

> Ratification record: `G11-NORMATIVE-PROFILE-RATIFICATION-REGISTER.md`. Owner approval applies to this exact normative content; its pre-ratification source blob is recorded there. Subsequent normative changes require renewed approval.

## 1. Security objectives

The verifier MUST establish that an authorized attester key signed the exact attestation for the exact successful G11 validation, and that the challenge was issued for this purpose, remains within its validity window, and has never been consumed. A string marked "valid" or a non-empty signature is not cryptographic evidence.

## 2. Proposed envelope

The proposed envelope is versioned and contains:
- profile identifier and version;
- attestation ID;
- attester principal ID;
- key reference and immutable key version;
- validation reference;
- artifact subject digest (the exact Profile A digest);
- challenge nonce identifier and nonce value;
- trusted issue-time and expiry;
- algorithm identifier fixed to Ed25519;
- provenance and version-bound evidence references.

The signature MUST bind every security-relevant field above. Unknown critical fields, duplicate fields, unsupported profile versions, and non-canonical encodings MUST be rejected.

## 3. Proposed canonicalization and signature

The proposed serialization is JSON Canonicalization Scheme (JCS, RFC 8785) over the versioned envelope excluding the signature member. The signed message is:

`ASCII("IROKA-G11-ATTESTATION-v1") || 0x00 || JCS(envelope_without_signature)`

The signature algorithm is Ed25519. The signature is encoded as unpadded base64url. The public key is exactly 32 raw Ed25519 bytes. Signature verification MUST use a reviewed, maintained cryptographic implementation and constant-time library primitives where applicable.

The verifier MUST compare the canonical envelope fields with the trusted validation receipt and nonce record. It MUST NOT trust the caller's `verification_status`, supplied public key, provenance claims, or key metadata.

**Ratification decision:** approve JCS + the proposed domain-separated message + Ed25519/base64url, or specify a different interoperable encoding before implementation.

## 4. Key trust lifecycle

An attester key is trusted only when an immutable trust snapshot, obtained from the authoritative G01/G11 trust authority, binds:
- attester principal;
- key reference and immutable key version;
- Ed25519 public key;
- permitted purpose and scope;
- activation and expiry;
- status and revocation state;
- trust-bundle version and integrity evidence.

Key enrollment MUST require authorized human/governance approval. Rotation MUST create a new immutable key version; it MUST NOT rewrite historical key identity. Revocation and compromise status MUST be checked against a fresh trusted snapshot at verification time. Trust-source unavailability, stale snapshot beyond the ratified freshness limit, unknown key, expired key, revoked key, purpose mismatch, or principal mismatch MUST fail closed.

Historical verification policy after key expiry/revocation MUST distinguish verification of a previously valid timestamped attestation from authorization to create a new attestation. That policy requires explicit ratification.

## 5. Challenge nonce lifecycle

A trusted Kernel nonce service MUST generate at least 256 bits of cryptographically secure randomness. The nonce record MUST bind nonce ID/value, attester principal, key reference, validation reference, subject digest, intended purpose, issue time, expiry, and state.

Nonce issuance and consumption MUST use trusted Kernel time. Caller timestamps MUST NOT create, backdate, extend, or revive a nonce. A nonce MUST be consumed atomically at most once. Verification and nonce consumption MUST be one atomic operation or use a reservation/commit protocol that prevents concurrent replay. Failed verification MUST NOT leave a reusable nonce in an ambiguous state; the final failure/retry policy must be explicitly defined.

The proposed default nonce lifetime is 300 seconds. This is a ratification choice, not an existing requirement. Expired, unknown, wrong-scope, already-consumed, or unavailable nonce records MUST be rejected.

## 6. Required failure behavior

Invalid signature, non-canonical envelope, wrong validation reference, digest mismatch, wrong principal/key, untrusted or revoked key, stale trust snapshot, expired/replayed nonce, unavailable trust/nonce service, and trusted-time failure MUST never yield a positive attestation result.

## 7. Conformance tests

The suite MUST include:
1. Independent Ed25519 known-answer test vector.
2. Valid signature over exact canonical envelope.
3. One-bit signature mutation.
4. Mutation of every signed field independently.
5. Wrong domain and unsupported envelope version.
6. Non-canonical and duplicate-field envelope rejection.
7. Wrong validation reference and subject digest.
8. Wrong attester, key reference, key version and purpose.
9. Unknown, expired and revoked key rejection.
10. Trust snapshot stale/unavailable fail-closed behavior.
11. Valid nonce, expired nonce and wrong-scope nonce.
12. Concurrent replay race: exactly one consumer succeeds.
13. Already-consumed nonce rejection after restart.
14. Caller-supplied time and status spoofing rejection.
15. Key rotation preserving historical key identity.
16. Revocation during verification and recovery behavior.

Tests MUST include independent vectors and concurrency tests against the real atomic nonce store.

## 8. Open ratification decisions

- Approve JCS serialization and the exact signing domain.
- Approve Ed25519 signature encoding and key representation.
- Select authoritative key enrollment, rotation and revocation authority.
- Define trust-snapshot maximum age and historical verification policy.
- Approve 256-bit nonce generation and proposed 300-second lifetime.
- Define nonce reservation/consumption transaction semantics and retry policy.
- Define trusted-time source and outage behavior.

## 9. Approval record

- Ratifying authority: **PENDING**
- Approval reference: **PENDING**
- Approved version: **NONE**
- Approval date: **PENDING**

Until completed, this profile remains non-normative and MUST NOT be represented as ratified.
