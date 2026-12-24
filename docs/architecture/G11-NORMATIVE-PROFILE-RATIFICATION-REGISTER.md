# G11 Normative Profile Ratification Register

**Package:** IROKA-D5.3-G11-PROFILES  
**Package version:** 0.1.0 (ratified profile package)  
**Status:** RATIFIED BY EXPLICIT OWNER APPROVAL — implementation authorized  
**Target branch:** `feat/brain-d5-inga-integration`

## Governing status

The Owner explicitly approved Profiles A, B and C as written in this package. This register records that approval against the exact proposal blob identities below. The approved normative content is frozen for implementation; the package metadata status is updated by this ratification record. The accepted D1–D4 contracts and existing G11 gene schemas remain unchanged. No profile amendment is implied.

## Proposed profiles

| ID | Proposal | Main choices submitted |
|---|---|---|
| A | [Artifact identity and SHA-256 digest binding](G11-PROFILE-A-ARTIFACT-IDENTITY-DRAFT.md) | Immutable registry identity; exact-byte domain-separated SHA-256; pinned dependency snapshot; resolver receipt |
| B | [Ed25519 attestation, trusted keys and single-use nonces](G11-PROFILE-B-ED25519-ATTESTATION-DRAFT.md) | JCS canonical envelope; Ed25519; domain-separated signature; immutable trust snapshots; 256-bit Kernel nonce; proposed 300-second lifetime; atomic one-time consumption |
| C | [External audit checkpoints, integrity proofs and recovery](G11-PROFILE-C-EXTERNAL-AUDIT-CHECKPOINT-DRAFT.md) | Independently controlled Ed25519 checkpoint signer; monotonic signed chain-head checkpoints; immutable external storage; lag policy; rollback/fork detection and recovery |

## Ratification decisions — APPROVED AS WRITTEN

### Profile A
- [x] Approve exact-byte digest construction using SHA-256 and the proposed domain prefix/length prefix.
- [x] Approve immutable registry/version identity requirements.
- [x] Approve dependency snapshot and resolver receipt requirements.
- [x] Approve Profile A as written; concrete registry authority/trust-root provisioning and withdrawal/retention parameters remain deployment configuration, not invented here.

### Profile B
- [x] Approve JCS (RFC 8785) canonicalization and exact signing domain.
- [x] Approve Ed25519 and unpadded base64url signature encoding.
- [x] Approve the proposed key lifecycle requirements; authority provisioning and historical-verification configuration remain deployment governance.
- [x] Approve 256-bit Kernel-issued single-use nonces.
- [x] Approve the proposed 300-second nonce lifetime.
- [x] Approve atomic nonce consumption, concurrency and retry semantics.
- [x] Approve Profile B as written; trusted-time and trust-snapshot freshness limits remain deployment trust configuration.

### Profile C
- [x] Approve Ed25519-signed, domain-separated checkpoint envelope.
- [x] Approve the independent checkpoint authority and administrative-separation requirement; concrete authority provisioning remains deployment configuration.
- [x] Approve immutable destination and retention requirements; concrete destination and retention duration remain deployment configuration.
- [x] Approve the requirement for explicit cadence, high-risk triggers and maximum lag; numeric operational values remain deployment configuration and are not invented.
- [x] Approve trusted timestamp and monotonic sequence rules; trusted-time tolerance remains deployment configuration.
- [x] Approve outage, fail-closed and recovery/fork-resolution requirements; authorized fork-resolution identity remains deployment governance.

## Deployment configuration still required (does not suspend normative approval)

The following parameters were deliberately left unspecified in the approved profiles. Their values must be provisioned and reviewed before production activation; they do not permit weakening the ratified security requirements:
- artifact registry operator and immutable identifier grammar;
- trust-root distribution and revocation authority for G11 attesters/checkpoint signers;
- trust-snapshot maximum age and trusted clock tolerance;
- external checkpoint provider, retention duration and administrative boundary;
- checkpoint cadence and maximum lag;
- exact recovery authorization and fork-resolution governance.

## Approval record

- Ratifying authority: **Owner — explicit approval received in this conversation**
- Approval reference: **Owner instruction: “I approve Profiles A, B and C as written.”**
- Approval recorded by commit: **05a50ec0bfc6eb145880c0a36be8f241da17d01f**
- Approved profile A source blob: `0a46b0dc0b116b753ba1bac877bc82935342fc00`
- Approved profile B source blob: `d1b8821c504b891455d805dac3387fc6bf684464`
- Approved profile C source blob: `2ce1890bd6f6f3955d4a80ea618f376efecd75c2`
- Ratified Profile A document blob (status metadata): `9fa748bc6e52a68432ab4ed7dd593ce6da76c859`
- Ratified Profile B document blob (status metadata): `c1d6063cc71d6c0bb0b77a04e671c603b101d8a2`
- Ratified Profile C document blob (status metadata): `c2731c2437bb0965fd43e92f89a06bc4600e91fb`
- Approved profile versions: **A 0.1.0; B 0.1.0; C 0.1.0** (the exact 0.1.0-draft proposal contents above, now ratified)
- Conditions or amendments: **None; approved as written**
- Approval timestamp: **Recorded by the Git commit timestamp; no separate trusted-time authority is asserted**
- Ratification status: **RATIFIED — implementation authorized**

This approval applies to the exact profile contents identified by the source blob digests above. Subsequent normative changes require a new explicit approval. Preparation authorization, implementation, tests, CI success, or branch commits alone do not constitute ratification.

## Implementation gate

Following this recorded approval:
1. The approved profile versions and original proposal content digests are frozen above; metadata-only status updates are recorded separately.
2. Implement adapters and durable stores against those exact versions.
3. Add executable conformance tests using independent vectors and fault injection.
4. Run one exact-SHA CI action at a time, inspecting results before any next action.
5. Obtain independent review of code, tests and operational trust boundaries.
6. Reassess D5.3 production acceptance. D5.4 remains blocked until all G11 gates and the separate G07 production verifier blocker are closed.

## Change and deployment restrictions

This ratification authorizes implementation and conformance testing on the existing draft branch only. It does not authorize production key/service activation, production data access, protected effects, merge, deployment, or production activation. D1–D4 remain preserved.
