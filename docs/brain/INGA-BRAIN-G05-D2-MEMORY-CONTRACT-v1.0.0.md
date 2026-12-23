# INGA → BRAIN Integration — D2 G05 Memory Contract

- Contract ID: `iroka.g05.memory`
- Design version: `1.0.0`
- Status: Reconciled design baseline; implementation not authorized by this artifact
- Parent design: `iroka.brain.neural-model-adapter` v1.0.0 (D1 accepted)
- Authority source: Owner-approved `IROKA-G05-MEM-001` v1.0.0
- Reconciliation source commit: `f032e6583faebb7ad8ef3aab40a5aaad8862fe1c`
- Implementation evidence examined: G05 A3 B04 implementation record at PR #34 head `1bd9cd9b24217552e6eabd75abd16e945450ad84`

## 1. Decision and scope

D2 adopts the original owner-approved G05 taxonomy: **three memory classes**, not five. The earlier reference to five memory classes is not supported by the recovered approved contract or the inspected G05 implementation enum. No additional classes are inferred or invented.

D2 defines the memory authority boundary for INGA-to-BRAIN integration. It is a design artifact only. It does not authorize source implementation, persistence changes, schema/migration work, real-user data ingestion, merge, release, deployment, or production activation.

## 2. Canonical taxonomy

### 2.1 Memory classes

| Canonical class | Purpose | Required controls |
|---|---|---|
| `WORKING` | Temporary task/session-scoped context | Explicit bounded expiry; no implicit promotion; Restricted information prohibited |
| `EPISODIC` | Traceable significant event, interaction, or decision | Explicit purpose-bound opt-in; revocable consent; policy-defined retention |
| `DURABLE` | Approved persistent preference, decision, or context | Explicit approval for every record; designated human reviewer for organizational records; policy-defined review and retention |

### 2.2 Independent information classifications

The four information classifications are not memory classes:

- `PUBLIC`
- `INTERNAL`
- `CONFIDENTIAL`
- `RESTRICTED`

A memory record has both a memory class and an independent information classification. Classification controls handling and disclosure. The G05 baseline prohibits Restricted-classification content from initial working memory, including caches, derived representations, and retrieval candidates.

## 3. Authority ownership

G05 is the sole **memory-domain authority**: it owns memory records, classification decisions within the approved taxonomy, memory retrieval semantics, memory approval workflows, persistence, correction, retention, expiry, revocation, and deletion.

This does not make G05 a parallel identity or organization-authorization system.

| Authority | Exclusive responsibility |
|---|---|
| G01 | Identity, credential verification, principal proof and applicable key/delegation proof |
| IROKA tenant authority | Server-resolved tenant and membership context |
| G02 | Operation authorization, policy, organizational reviewer designation, delegation and revocation |
| G05 | Memory-domain decisions and record lifecycle |
| G11 | Authoritative content-free lifecycle assurance events and durable audit coordination |
| BRAIN | Cognitive orchestration; submits requests and consumes authorized results |
| INGA | Bounded computation only; no direct memory authority or storage access |

G05 must reuse the canonical G01 → tenant → G02 composition. It must not duplicate authorization policy, create a local trust root, infer identity/tenant from caller-supplied strings, or create a parallel organizational reviewer designation system.

## 4. Memory operation contract

Every operation is independently authorized. A memory ID, consent reference, approval reference, or previously issued retrieval token is not, by itself, proof of current authorization.

The G05 provider boundary must support the following logical operations:

- classify a candidate against the approved three-class registry and independent information classification;
- authorize retrieval for a specific principal, purpose, scope, record set and version;
- retrieve only after authorization is revalidated;
- submit/verify record-specific durable approval;
- correct a record through a version-bound lifecycle transition;
- revoke or delete under the applicable policy;
- inspect eligible records and lifecycle metadata;
- report lifecycle outcomes and assurance references.

These are logical operations, not a claim that production providers currently exist.

## 5. Canonical record and integrity

A durable memory record must carry, as applicable:

- immutable memory identifier;
- record version for concurrency and replay protection;
- canonical memory class;
- independent information classification;
- server-resolved principal and tenant scope;
- source/provenance reference;
- content-integrity digest;
- applicable consent reference;
- record-bound approval reference;
- policy version;
- trusted creation/expiry observations;
- authoritative lifecycle state.

Sensitive content must not be copied into content-free audit events or exposed through metadata-only authorization lookups.

## 6. Consent and approval

### Episodic

- Capture is opt-in, explicit and purpose-bound.
- Consent is checked through its authoritative provider at operation time.
- Missing, expired, withdrawn, revoked, mismatched, unavailable or integrity-invalid consent denies capture.
- A consent reference alone is not proof of consent.
- Revocation prevents future use under the consent; existing records follow the approved deletion/retention policy.

### Durable

- Every durable record requires explicit record-specific approval.
- Approval binds the exact memory ID, tenant, subject/organization scope and content digest, with issue/expiry and replay/revocation checks.
- Organizational durable memory additionally requires a currently designated human reviewer.
- G02 owns reviewer designation/delegation; G01-backed proof validates the reviewer/key binding.
- An Owner approval alone does not establish organizational reviewer designation.

### Working

- Working memory is temporary and explicitly bounded.
- No hidden/default TTL may be invented; the governing policy supplies the bound.
- Restricted information is prohibited.
- Working memory cannot be silently promoted to episodic or durable memory.

## 7. Retrieval authorization

Retrieval uses two phases:

1. **Authorization preflight:** resolve identity and tenant through trusted authorities; G02 authorizes the exact memory operation, purpose and scope before content access.
2. **Content retrieval:** G05 revalidates authorization, record state/version, classification, consent and expiry before returning permitted content.

The authorization result is bound to principal, tenant, purpose, operation, records/versions, policy version and validity. It is non-transferable and cannot be reused for another purpose or principal.

Repository metadata lookup must not disclose content before authorization. INGA receives only bounded context BRAIN is authorized to pass. INGA never receives direct G05 repository access.

Cross-principal sharing is default-deny and requires explicit G02 authorization.

## 8. Trusted time

Authorization and lifecycle expiry must use trusted Kernel time, not caller-supplied timestamps.

- Callers cannot construct or deserialize a valid trusted-time credential.
- G05 authorization APIs must not accept raw caller time as authority.
- A consistent trusted-time observation governs the relevant authorization and transaction sequence.
- Expiry, revocation, reviewer designation, approval validity and replay checks use trusted time.
- Backdating, future-dating, clock rollback, expired-token replay and time substitution must fail closed.

## 9. Lifecycle and G11 assurance

No durable record becomes active until all required consent, record-specific approval, reviewer designation/proof, G02 authorization, trusted-time and G11 assurance conditions have succeeded.

G05 mutation methods require the corresponding content-free G11 lifecycle event through an atomic transaction/outbox boundary. If required assurance cannot be durably coordinated, the mutation must not be reported complete; protected activation remains non-active.

Lifecycle transitions are version-bound. Stale versions, replayed operations, revoked authority, changed designation, failed assurance, or partial cross-store coordination must not produce an active record.

G11 authorization-decision events must not be misrepresented as G05 memory-lifecycle events; the memory lifecycle event schema is a distinct versioned contract.

## 10. Correction, retention and deletion

G05 owns correction, expiry, retention, deletion and recovery semantics. A deletion outcome must account for primary storage, derived indexes, caches, replicas, backups/restoration, outstanding authorization and retention obligations. Deleted records must not be resurrected contrary to policy.

Retention periods, working-memory TTLs, backup windows and deployment defaults are policy decisions; this design invents no numeric values.

## 11. INGA boundary

INGA may consume authorized bounded context and produce computational output or candidate memory content for BRAIN/G05 review.

INGA may not:

- read or write G05 storage directly;
- grant or manufacture authorization;
- establish, extend or revoke consent;
- assign unapproved memory classes;
- activate, correct, retain or delete records;
- establish organizational reviewer authority;
- share records across principals;
- bypass BRAIN, G01, G02, G05 or G11 policy.

Neural output is a proposal or computation result, never a memory lifecycle command with inherent authority.

## 12. Required acceptance tests

- Unauthorized, wrong-principal, wrong-tenant and cross-purpose retrieval denied.
- Unknown class and invalid information classification denied.
- Restricted working-memory candidate denied, including derived/cache paths.
- Episodic capture without current purpose-bound opt-in denied.
- Revoked/expired consent denied at operation time.
- Durable record without record-bound approval cannot activate.
- Organizational durable record without current G02 reviewer designation and valid G01-backed proof cannot activate.
- Missing G11 durable acknowledgment leaves protected activation non-active.
- Authorization occurs before content access.
- Stale record version and replayed approval cannot cause duplicate effects.
- Caller-supplied/backdated/future/serialized time cannot extend authorization.
- G05/G02/G11 provider unavailability fails closed for dependent operations.
- Deletion and backup restoration cannot resurrect records contrary to policy.
- No direct INGA storage access or authority escalation.

## 13. Implementation evidence and known gaps

The inspected G05 B04 implementation record reports domain-core types, validators, authority ports, two-phase retrieval preflight, consent/reviewer registry work and synthetic tests. It also explicitly records that the branch is not a production memory service and identifies incomplete concrete Kernel authority composition, production persistence/encryption/key ownership, G11 lifecycle outbox, retention/deletion/recovery workflows and exact-head CI/security review.

This D2 document does not upgrade those implementation claims or close those gaps. The implementation remains subject to its own A4/A5 gates and authorization.

## 14. D2 decision

**Accepted design baseline:** original three memory classes + four independent information classifications; G05 sole memory-domain authority; G01/tenant/G02/G11 ownership preserved; explicit consent and record-specific approval; two-phase retrieval; trusted time; fail-closed lifecycle and INGA isolation.

**Not authorized:** implementation, migration/schema execution, persistence changes, real-user data ingestion, merge, release, deployment or production activation.

## 15. Source references

1. Owner-approved `IROKA-G05-MEM-001` v1.0.0 at commit `f032e6583faebb7ad8ef3aab40a5aaad8862fe1c`.
2. G05 B04 implementation record at commit `1bd9cd9b24217552e6eabd75abd16e945450ad84` on `feat/brain-a3-b04-g05-memory-core`.
3. G05 implementation enum at PR #34 baseline commit `3ba4dc91b0039b6daa793463884bf5bb0f3704c1`.
