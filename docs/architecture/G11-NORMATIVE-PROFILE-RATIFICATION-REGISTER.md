# G11 Normative Profile Ratification Register

**Package:** IROKA-D5.3-G11-PROFILES  
**Package version:** 0.1.0-draft  
**Status:** SUBMITTED FOR OWNER REVIEW — NONE OF THE PROFILES IS RATIFIED  
**Target branch:** `feat/brain-d5-inga-integration`

## Governing status

The Owner authorized preparation of proposals and tests. That authorization is not approval of the proposed normative rules. The accepted D1–D4 contracts and existing G11 gene schemas remain unchanged. No production adapter may treat these proposals as ratified until the approval record below is explicitly completed by the authorized authority.

## Proposed profiles

| ID | Proposal | Main choices submitted |
|---|---|---|
| A | [Artifact identity and SHA-256 digest binding](G11-PROFILE-A-ARTIFACT-IDENTITY-DRAFT.md) | Immutable registry identity; exact-byte domain-separated SHA-256; pinned dependency snapshot; resolver receipt |
| B | [Ed25519 attestation, trusted keys and single-use nonces](G11-PROFILE-B-ED25519-ATTESTATION-DRAFT.md) | JCS canonical envelope; Ed25519; domain-separated signature; immutable trust snapshots; 256-bit Kernel nonce; proposed 300-second lifetime; atomic one-time consumption |
| C | [External audit checkpoints, integrity proofs and recovery](G11-PROFILE-C-EXTERNAL-AUDIT-CHECKPOINT-DRAFT.md) | Independently controlled Ed25519 checkpoint signer; monotonic signed chain-head checkpoints; immutable external storage; lag policy; rollback/fork detection and recovery |

## Ratification decisions requested

### Profile A
- [ ] Approve exact-byte digest construction using SHA-256 and the proposed domain prefix/length prefix.
- [ ] Approve immutable registry/version identity requirements.
- [ ] Approve dependency snapshot and resolver receipt requirements.
- [ ] Specify registry authority, trust roots and withdrawal/retention rules.

### Profile B
- [ ] Approve JCS (RFC 8785) canonicalization and exact signing domain.
- [ ] Approve Ed25519 and unpadded base64url signature encoding.
- [ ] Approve authoritative attester-key enrollment, rotation, revocation and historical verification policy.
- [ ] Approve 256-bit Kernel-issued single-use nonces.
- [ ] Approve or change proposed 300-second nonce lifetime.
- [ ] Approve atomic nonce consumption, concurrency and retry semantics.
- [ ] Specify trusted-time and trust-snapshot freshness limits.

### Profile C
- [ ] Approve Ed25519-signed, domain-separated checkpoint envelope.
- [ ] Specify independent checkpoint authority and administrative separation.
- [ ] Specify immutable destination and retention requirements.
- [ ] Set checkpoint cadence, high-risk triggers and maximum checkpoint lag.
- [ ] Specify trusted timestamp and monotonic sequence rules.
- [ ] Approve outage, fail-closed and recovery/fork-resolution behavior.

## Explicit non-approval choices

The following are intentionally left unresolved rather than guessed:
- artifact registry operator and immutable identifier grammar;
- trust-root distribution and revocation authority for G11 attesters/checkpoint signers;
- trust-snapshot maximum age and trusted clock tolerance;
- external checkpoint provider, retention duration and administrative boundary;
- checkpoint cadence and maximum lag;
- exact recovery authorization and fork-resolution governance.

## Approval record

- Authorized ratifying authority: **PENDING**
- Approval reference/minutes/decision ID: **PENDING**
- Approved profile IDs and versions: **NONE**
- Conditions or amendments: **PENDING**
- Approval timestamp (trusted): **PENDING**
- Ratification status: **NOT RATIFIED**

A profile becomes ratified only after an explicit approval record identifies the exact profile version and any approved amendments. Silence, preparation authorization, implementation, tests, CI success, or branch commits do not constitute ratification.

## Implementation gate

After explicit approval:
1. Freeze the approved profile versions and record their content digests.
2. Implement adapters and durable stores against those exact versions.
3. Add executable conformance tests using independent vectors and fault injection.
4. Run one exact-SHA CI action at a time, inspecting results before any next action.
5. Obtain independent review of code, tests and operational trust boundaries.
6. Reassess D5.3 production acceptance. D5.4 remains blocked until all G11 gates and the separate G07 production verifier blocker are closed.

## Change and deployment restrictions

This package is documentation and test specification only. It does not change runtime source, activate keys/services, access production data, authorize protected effects, merge a pull request, or deploy anything. D1–D4 remain preserved.
