# G11 Profile A — Artifact Identity and SHA-256 Digest Binding

**Profile ID:** IROKA-G11-ARTIFACT-IDENTITY  
**Ratified version:** 0.1.0  
**Status:** RATIFIED — Owner-approved as written  
**Applies to:** D5.3 G11 validator and artifact resolver  
**Compatibility:** Additive proposal; does not amend D1–D4 or the accepted G11 gene schema.

> Ratification record: `G11-NORMATIVE-PROFILE-RATIFICATION-REGISTER.md`. Owner approval applies to this exact normative content; its pre-ratification source blob is recorded there. Subsequent normative changes require renewed approval.

## 1. Security objectives

The resolver MUST establish that the bytes validated are the exact immutable artifact version named by the request. It MUST detect artifact substitution, mutation, ambiguous references, stale versions and contract/policy drift. A successful G11 validation receipt MUST be bound to the bytes independently hashed by the trusted resolver.

## 2. Proposed artifact identity

An artifact reference MUST resolve through an explicitly provisioned authoritative artifact registry. A mutable name, branch, tag, "latest" alias, filesystem path, or caller-provided URL MUST NOT be accepted as an immutable identity.

The registry record MUST provide:
- registry authority identifier;
- stable artifact identifier;
- immutable version identifier;
- media/content type;
- exact byte length;
- immutable content location or content-addressed object identifier;
- provenance and registry record version.

A resolver MUST reject missing, ambiguous, mutable, withdrawn, or unauthorized references. Registry authority and trust-root provisioning remain deployment configuration and are not created by this proposal.

## 3. Proposed byte and digest profile

The digest MUST cover the exact artifact byte sequence returned by the authoritative immutable object store. No text decoding, newline conversion, Unicode normalization, archive repacking, JSON reserialization, or other transformation may occur before hashing.

Proposed digest construction:

`SHA-256(ASCII("IROKA-G11-ARTIFACT-v1") || 0x00 || UINT64_BE(byte_length) || artifact_bytes)`

The encoded digest MUST be `sha256:` followed by exactly 64 lowercase hexadecimal characters. The domain prefix and length prefix prevent cross-protocol reuse and bind the measured object length.

The resolver MUST independently compute this digest from the retrieved bytes. A registry-supplied digest is metadata to compare, not a substitute for local computation. Length or digest mismatch MUST fail closed.

**Ratification decision:** approve this domain-separated construction, or specify an alternative before implementation. This is a proposed profile, not an already accepted G11 schema rule.

## 4. Version-pinned dependencies

Every requested contract, policy, validator implementation and relevant schema MUST resolve to immutable content. Each dependency receipt MUST bind its logical identifier, immutable version, content digest and authority.

The validation operation MUST capture one immutable resolution snapshot. A dependency changing during validation MUST NOT change the meaning of the in-flight request. A missing or mismatched dependency MUST reject validation.

## 5. Resolver receipt

A successful resolver receipt MUST contain:
- profile ID and profile version;
- registry authority and immutable artifact ID/version;
- content type and byte length;
- computed artifact digest;
- immutable dependency identifiers, versions and digests;
- provenance reference;
- resolver implementation identity;
- trusted resolution time and correlation ID.

The receipt MUST be integrity-protected by the trusted resolver boundary and MUST be retained as evidence. Caller-supplied receipt fields are never trust roots.

## 6. Required failure behavior

Missing registry, mutable reference, ambiguous version, unavailable object, digest mismatch, length mismatch, dependency drift, malformed receipt, or unavailable trusted time MUST produce a non-positive validation result. No fallback to a mutable alias or caller-supplied digest is permitted.

## 7. Conformance tests

The test suite MUST include:
1. Known byte vector with independently calculated digest.
2. Single-byte mutation rejection.
3. Same bytes under different artifact identity and version binding.
4. Mutable alias rejection.
5. Missing and ambiguous registry records.
6. Content length mismatch.
7. Registry digest mismatch.
8. Contract/policy version drift during resolution.
9. Dependency unavailable or revoked.
10. Resolver restart/retry preserving immutable snapshot identity.
11. Caller-supplied digest/receipt forgery rejection.
12. Cross-domain digest substitution rejection.

Tests MUST use independent expected vectors, not the production implementation to calculate both expected and actual values.

## 8. Open ratification decisions

- Registry authority and provisioning model.
- Whether the proposed domain-separated digest construction is approved.
- Immutable identifier grammar and URI profile.
- Trusted time source and permitted clock skew.
- Dependency receipt signing/integrity mechanism.
- Artifact withdrawal and retention semantics.

## 9. Approval record

- Ratifying authority: **PENDING**
- Approval reference: **PENDING**
- Approved version: **NONE**
- Approval date: **PENDING**

Until completed, this profile remains non-normative and MUST NOT be represented as ratified.
