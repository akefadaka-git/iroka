# G11 Profile C — External Audit Checkpoints, Integrity Proofs and Recovery

**Profile ID:** IROKA-G11-AUDIT-CHECKPOINT  
**Ratified version:** 0.1.0  
**Status:** RATIFIED — Owner-approved as written  
**Applies to:** Kernel audit sink, checkpoint publisher/verifier and recovery tooling  
**Compatibility:** Additive proposal; retains the local append-only SQLite audit chain and existing fail-closed authorization behavior.

> Ratification record: `G11-NORMATIVE-PROFILE-RATIFICATION-REGISTER.md`. Owner approval applies to this exact normative content; its pre-ratification source blob is recorded there. Subsequent normative changes require renewed approval. Production activation remains separately unauthorized.

## 1. Security objectives

The external checkpoint system MUST make silent rewriting, truncation, rollback, deletion, and fork creation of the local audit history detectable by an independently controlled verifier. A local hash chain alone is insufficient because an operator able to replace the database may recompute the chain.

## 2. Proposed checkpoint record

A checkpoint MUST bind:
- checkpoint profile ID and version;
- audit authority and sink identity;
- monotonically increasing checkpoint sequence;
- local chain algorithm and chain-head digest;
- last included event ID and sequence;
- previous checkpoint digest;
- trusted checkpoint issue time;
- checkpoint signer key reference and immutable key version;
- covered event range and local database/chain generation identifier.

The checkpoint envelope MUST have a canonical, versioned encoding. Its signature MUST cover all fields, including sequence, previous checkpoint digest, chain head, event range and trusted issue time.

## 3. Proposed signature and key lifecycle

The proposed checkpoint signature algorithm is Ed25519 with a domain-separated message:

`ASCII("IROKA-G11-AUDIT-CHECKPOINT-v1") || 0x00 || canonical_checkpoint_envelope_without_signature`

The signing key MUST be controlled independently from the application host and local audit database. Private key material MUST NOT be stored in the application database, repository, environment logs, or local checkpoint cache. The public key and key status MUST be resolved through an independently governed immutable trust snapshot.

Key enrollment, rotation, revocation, compromise response and historical verification MUST follow an approved key lifecycle. A revoked or unknown key MUST NOT authorize a new checkpoint. Historical checkpoint verification policy after key rotation/revocation requires explicit ratification.

## 4. External storage and anchoring

A successful checkpoint MUST be durably written to an independently administered destination with retention/object-lock or equivalent immutability controls. The destination MUST support independent retrieval and verification. Replication solely within the same administrative/security boundary as the application host does not qualify as independent anchoring.

The publisher MUST verify the stored checkpoint by reading it back or obtaining an independently verifiable durable-write receipt. A local "published" flag is not proof of external durability.

The authoritative destination, administrative separation, immutability mechanism, retention duration, geographic replication and access-review model are deployment/governance decisions and remain open.

## 5. Monotonicity, cadence and lag

The verifier MUST reject:
- duplicate sequence with different checkpoint content;
- sequence rollback;
- broken previous-checkpoint linkage;
- event-range gaps or overlaps not explicitly represented;
- chain-head mismatch;
- timestamp regression beyond the ratified trusted-time tolerance;
- forked histories.

A checkpoint MUST be published on a ratified cadence and after ratified high-risk events. The maximum permitted checkpoint lag MUST be explicit. This proposal intentionally does not select a production cadence or maximum lag: both affect availability and the period of audit evidence at risk and require Owner approval.

## 6. Fail-closed and recovery behavior

If required checkpoint publication or independent verification is unavailable, the system MUST NOT silently treat the local chain as externally anchored. The policy MUST specify whether new positive authorizations are blocked immediately or only after the approved maximum lag is exceeded. Once that threshold is exceeded, positive authorization MUST fail closed to ESCALATE/deny according to the existing authority contract.

Recovery MUST:
1. preserve the last independently verified checkpoint;
2. verify the local chain from that checkpoint forward;
3. detect rollback, truncation, deletion, duplicate events and forks;
4. reconcile pending outbox records idempotently;
5. never silently rewrite or discard conflicting history;
6. require an authorized, separately audited recovery decision for any fork resolution;
7. publish and verify a recovery checkpoint before normal operation resumes.

The existing G02/G11 audit-failure escalation boundary MUST be preserved. No checkpoint failure may be converted into a positive authorization.

## 7. Required conformance tests

The suite MUST include:
1. Independent Ed25519 checkpoint known-answer vector.
2. Valid checkpoint signature and external read-back verification.
3. Mutation of each signed field.
4. Unknown, expired, rotated and revoked checkpoint key.
5. Sequence rollback and duplicate sequence with changed content.
6. Previous-checkpoint link break and fork detection.
7. Local database replacement/recomputed-chain detection against external anchor.
8. Truncation, deletion, event reorder and chain-head mismatch.
9. External destination outage and recovery.
10. Publisher crash before write, after write and before local acknowledgment.
11. Idempotent outbox replay and duplicate publication.
12. Read-back mismatch and forged durable-write receipt.
13. Trusted-time failure and timestamp regression.
14. Retention/immutability policy verification.
15. Recovery from last valid checkpoint without rewriting historical records.
16. Authorization fail-closed behavior after maximum checkpoint lag.

Tests MUST run against an independently implemented checkpoint verifier and a fault-injectable external destination. A fake in-process sink is not sufficient evidence.

## 8. Open ratification decisions

- External checkpoint authority and administrative separation.
- Approve canonical envelope and Ed25519 signing domain.
- Checkpoint key enrollment, rotation, revocation and historical verification.
- External destination and immutability/retention policy.
- Checkpoint cadence, high-risk triggers and maximum lag.
- Trusted timestamp source and monotonicity tolerance.
- Exact authorization behavior during outage and after lag threshold.
- Outbox/recovery semantics and authorized fork-resolution procedure.

## 9. Approval record

- Ratifying authority: **PENDING**
- Approval reference: **PENDING**
- Approved version: **NONE**
- Approval date: **PENDING**

Until completed, this profile remains non-normative and MUST NOT be represented as ratified.
