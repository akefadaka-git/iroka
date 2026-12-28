# G01/G02 Authority Integration — Tranche T4

**Status:** scoped engineering tranche charter; implementation authorization is limited to contract reconciliation and non-production contract tests.  
**Repository baseline:** `main` at `f065a9dc68ceee193e541e8f3f411293ecd07a79` (PR #163 merge).  
**Branch:** `plan/g01-g02-authority-integration-t4`  
**Scope:** G01 verified identity evidence → G02 canonical organization/Owner authority → governed downstream consumption.  
**Production status:** NOT READY. This document does not authorize production trust provisioning, live identity onboarding, production migrations, key activation, protected effects, or deployment.

## 1. Tranche objective

Close the authority-boundary gap left after G01 P1/P2/P3 code integration: a verified G01 identity must be consumable by G02 without allowing G01 to become an organization-authority source, and G02 must remain the sole canonical authority for Owner, organization, reviewer designation, delegation and approval decisions.

The tranche must produce a versioned, testable contract for the complete evidence handoff and its fail-closed behavior. It must not invent a provider, organization registry, designation source, Owner key, or operational trust ceremony.

## 2. Accepted baseline

- G01 v1.1.0 identity-root, compatibility and lineage evaluators and schemas are on `main`.
- G01 reviewer-proof verification and tenant membership are integrated.
- G01 P1/P2/P3 shared-store work is integrated through PRs #161, #162 and #163.
- `ReviewerProofVerifier` and `TenantMembershipResolver` now accept `Arc<dyn SecurityStore>`; PostgreSQL is the shared multi-node adapter profile. SQLite remains single-node/test.
- P3 exact-head workflow run #3398 (ID `52170208983`) passed; 112 workspace tests and 24 PostgreSQL integration tests passed.
- The current main SHA is exactly `f065a9dc68ceee193e541e8f3f411293ecd07a79`.

## 3. Authority ownership — immutable boundary

| Concern | Owner | Must not be delegated to |
|---|---|---|
| Credential signature, issuer/key binding, verified subject, credential validity and revocation evidence | G01 | G02, G05, model/provider |
| Canonical Owner identity, organization authority, reviewer designation, delegation, policy, approval and risk decision | G02 | G01, G05, model/provider |
| Memory purpose, classification, activation, retention, correction and deletion policy enforcement | G05 under G02 authority | G01 or a model/provider |
| Content-free lifecycle evidence and assurance requirements | G11 | G05 alone or a model/provider |
| Protected side-effect authorization and execution | G02 decision consumed by G09 | G01 identity success, G05 activation, model/provider |

**Rule:** G01 proves who/what credential is presented. G02 decides whether that verified principal has the relevant authority in the exact organization, tenant, resource, purpose and policy context. Identity success is never an authorization grant.

## 4. Work packages and dependency order

### T4.0 — Contract reconciliation (first deliverable)

Reconcile the current G01 credential/reviewer-proof/tenant contracts with the retained G02 Owner-approval and historical organization-authority contract material. Produce a field-level mapping and decision register. This is documentation and non-production test-vector work only.

Required outputs:
1. Canonical G01→G02 evidence envelope schema and Rust type mapping.
2. Canonical G02 organization-authority/designation record schema and resolver contract.
3. Explicit authority-source decision record. The provider/source remains **UNSELECTED** until its authoritative owner, provenance, availability, freshness and revocation contract are established.
4. Versioning, validity, revocation, freshness, outage and rollback semantics.
5. Negative conformance vectors and cross-domain traceability.

T4.0 exit criteria:
- Every field has one owner, source, canonical representation and validation rule.
- G01 and G02 responsibilities do not overlap.
- The G02 provider contract is source-neutral but does not accept caller assertions as authority.
- Ambiguous, absent, stale, conflicting, revoked, unavailable or unverifiable authority resolves to DENY/REQUIRE_APPROVAL/ESCALATE as defined by the frozen G02 policy; never ALLOW by fallback.
- No downstream component can convert a G01 `VerifiedPrincipal` into a G02 authority decision.
- All unresolved decisions are explicit; no placeholder is represented as a real provider.

### T4.1 — G01 evidence handoff hardening

Only after T4.0 freezes the schema:
- Define an immutable, versioned G01 evidence object for verified subject, issuer, credential ID, key ID, audience, tenant binding (where established), trust snapshot version/digest, credential validity, revocation result and evidence digest.
- Bind reviewer proof to the exact issuer/subject/credential/key tuple and exact approval scope.
- Define cache/freshness ceilings and source-outage behavior for issuer/key/revocation resolution.
- Ensure test/mock resolvers cannot enter production constructors.
- Keep trust-root and issuer-key custody/provisioning outside this code tranche.

Acceptance: positive/negative cryptographic tests, issuer/key rotation, revocation race, stale-cache, source outage, wrong issuer/subject/tenant, replay, malformed evidence, schema-version mismatch, and production-constructor barrier tests.

### T4.2 — G02 canonical authority contract and evaluator boundary

Only after T4.0 freezes the authority record:
- Define a G02-owned resolver interface for canonical Owner and organization authority.
- Bind each designation/delegation to immutable organization ID, subject identity reference, authority type, scope, policy version, record version/digest, issuer/Owner authority proof, issue/expiry times, revocation state and provenance.
- Define whether designation version is monotonic per organization and how stale versions, conflicts, succession, revocation and clock uncertainty are handled.
- Require G01 verified identity evidence as an input, but never let G01 supply the authority decision.
- Keep provider implementation disabled until a canonical source and its owner are explicitly established.

Acceptance: valid authorized designation, wrong organization, wrong subject, wrong authority type, scope widening, stale version, rollback, duplicate/conflicting record, expiry, revocation, missing proof, invalid proof, provider outage and cache-staleness tests. All unknown states fail closed.

### T4.3 — G05/G11 downstream contract verification

- Define G02 decision consumption by G05 for durable-memory activation and other governed memory transitions.
- Keep G05 default-deny when G02 authority is missing or indeterminate.
- Define G11 content-free lifecycle event fields and event ordering/correlation requirements; do not put memory content or secrets into lifecycle events.
- Verify that an identity proof or reviewer proof alone cannot activate durable memory or authorize G09 effects.

Acceptance: end-to-end negative tests for missing G02 authority, stale/revoked designation, tenant mismatch, replay, G11 unavailable, transaction rollback and attempted identity-to-capability escalation.

## 5. Frozen cross-cutting semantics

- **Identity:** exact canonical subject and issuer; no display-name matching or caller-supplied fingerprint trust.
- **Organization:** immutable canonical organization identifier; no caller-selected tenant/organization override.
- **Version:** monotonic, digest-bound versions; same-version/different-digest is a conflict; lower versions are rollback.
- **Time:** explicit UTC timestamps, bounded clock skew and maximum validity; no indefinite grants.
- **Revocation:** authoritative check at the protected consumption boundary; a stale cache cannot silently override a revocation.
- **Replay:** one-time proof/approval consumption is atomic with its protected state transition.
- **Availability:** missing provider, timeout, database uncertainty or inconsistent replicas fail closed.
- **Audit:** decisions and lifecycle evidence are attributable and content-minimized; audit failure behavior is explicit.
- **Authorization:** `VerifiedPrincipal` is identity evidence, not a capability, role grant, organization designation or execution permit.

## 6. Explicitly excluded

- Selecting or implementing an unverified identity/organization/Owner authority provider.
- Generating, importing, activating, rotating or deploying production trust-root, issuer-signing or Owner keys.
- Private keys, secrets, recovery material or production credentials in Git, CI, ChatGPT, tests or logs.
- Production database/schema migrations, role provisioning, trust-bundle installation, live onboarding or deployment.
- G09 protected-effect execution or external provider execution.
- Relaxing default-deny behavior or adding a fallback authority.
- Reopening or wholesale merging stale candidate branches/PRs #126, #154, #156 or #157. Their material may be selectively reconciled only after exact current-main review; P2 shared-store work already integrated through PR #162 supersedes the old stacked adapter chain for this baseline.
- Repeating historical stale/orphaned workflow runs; they are excluded from routine status and readiness.

## 7. Candidate acceptance matrix

| ID | Scenario | Required result |
|---|---|---|
| T4-01 | Valid G01 credential, no G02 organization record | DENY / REQUIRE_APPROVAL; never ALLOW |
| T4-02 | Valid G01 identity, designation for another subject | DENY |
| T4-03 | Valid identity, designation for another organization | DENY |
| T4-04 | Valid identity, designation expired or revoked | DENY |
| T4-05 | G02 provider unavailable or freshness exceeded | DENY / ESCALATE; no stale allow |
| T4-06 | G02 record version rollback or same-version digest conflict | DENY |
| T4-07 | Reviewer proof valid cryptographically but outside exact G02 scope | DENY |
| T4-08 | G01 identity succeeds but G02 policy requires approval | REQUIRE_APPROVAL; no side effect |
| T4-09 | G02 allows a memory transition but G11 lifecycle evidence cannot be committed | Follow frozen transaction policy; never report committed success without durable evidence |
| T4-10 | G01 evidence schema unsupported or trust snapshot stale | DENY |
| T4-11 | Replayed reviewer proof or approval | Reject replay atomically |
| T4-12 | G01 verified principal passed directly to G05/G09 as authority | Compile-time/API barrier or explicit rejection |

## 8. Delivery and verification protocol

- Every implementation PR is based directly on the exact current `main` SHA and is narrowly scoped to one work package.
- Inventory queued/running workflows before any trigger; do not create duplicate runs. Use free GitHub-native CI only.
- Validate exact PR head SHA, inspect logs and all test results, and retain artifact IDs/digests where emitted.
- Internal review only; no external reviewer request.
- Keep PRs draft until internal acceptance and exact-head evidence are complete.
- Merge, production provisioning, migrations and deployment remain separate explicit decisions.

## 9. Current blocker and immediate next action

**Blocker:** the canonical G02 organization/Owner authority source and its record/version/freshness/revocation contract are not established. The G01 reviewer identity/key resolver also still requires an explicitly selected authoritative identity/issuer source. Coding a concrete provider now would invent authority and violate the trust boundary.

**Immediate next action:** complete T4.0 against current `main`: inspect and reconcile the existing G01 credential/reviewer-proof contracts and G02 Owner-approval/organization-authority materials; publish the field-level mapping, unresolved-decision register and machine-testable conformance vectors. No provider or production trust activation is part of that step.

**Tranche state:** ESTABLISHED — T4.0 contract reconciliation is the first bounded work package; T4.1–T4.3 are dependency-gated, not yet implementation-ready.
