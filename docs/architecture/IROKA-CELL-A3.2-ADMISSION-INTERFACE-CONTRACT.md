# IROKA RuntimeCell — A3.2 Admission Interface Contract

**Document ID:** IROKA-CELL-A3.2-001  
**Version:** 0.1.0  
**Status:** Implemented as an authority-injection contract; production G02/G12 adapters remain blocked pending their canonical authority interfaces  
**Repository:** `akefadaka-git/iroka`

## 1. Purpose

A3.2 defines a fail-closed admission boundary for A3.1 RuntimeCell manifests. It composes existing authority owners without creating a second identity, policy, artifact-admission or audit authority.

The contract does not claim that a RuntimeCell is admitted merely because its manifest is structurally valid, signed by an arbitrary key, present in an operational registry, or permitted by its own declared capabilities.

## 2. Required authority order

1. **G01 — workload identity:** caller supplies an opaque `VerifiedPrincipal` created by the concrete G01 credential verifier. A cell ID, workload reference or token claim is not a principal.
2. **G12 — canonical artifact admission:** a trusted G12 adapter verifies that the exact canonical manifest digest/version is admitted, compatible and not revoked. Genome genesis verification alone is not cell-manifest admission.
3. **G02 — contextual authorization:** a trusted G02 adapter evaluates the verified principal, manifest, digest, tenant/policy context, requested capability, risk and required approvals. Manifest declarations are input constraints, never grants.
4. **G11 — durable assurance:** every evaluated admission decision is appended through the G11 audit sink. If audit append fails, an otherwise positive decision becomes `ESCALATE`; callers must not treat it as admitted.

G12 rejection short-circuits G02. G02 deny, approval-required or escalation outcomes are preserved. No positive admission result is returned before successful G11 recording.

## 3. Implemented Kernel contracts

The A3.2 source adds:
- `runtime_cell_manifest_digest`: SHA-256 over RFC 8785 canonical JSON of the complete typed manifest;
- `G12CellArtifactAuthority`: trusted artifact-admission adapter contract;
- `G02CellPolicyAuthority`: contextual policy-decision adapter contract;
- `admit_runtime_cell`: ordered G12 → G02 → G11 admission orchestration requiring an opaque G01 `VerifiedPrincipal`;
- typed policy outcomes and G12 failure states.

The audit event binds the verified principal, `runtime_cell.admit` action, policy version, event/correlation IDs, timestamp, cell ID and canonical manifest digest. Audit unavailability downgrades positive admission to escalation.

## 4. Exact existing-interface reconciliation

### G01

The current Kernel exposes `Ed25519CredentialVerifier::authenticate`, which verifies compact JWS Ed25519 credentials against a root-signed, anti-rollback-checked trust bundle, exact audience, time claims and revocation state, returning opaque `VerifiedPrincipal`. A3.2 consumes that opaque type. It does not accept raw caller-supplied subject strings as identity.

### G02

The current `Policy` is explicitly an in-memory policy input; its source states that signing, approval and persistence are not implemented. The generic `evaluate` primitive is not a complete production policy lifecycle. A3.2 therefore defines an injection interface but does not wrap the current `Policy` as if it were a production authority. A production G02 adapter remains a blocker until a signed/versioned, tenant-bound, approval-aware policy contract is integrated.

### G11

The current `AuditSink` and `record_decision` contracts provide a fail-closed append seam. The existing SQLite implementation is a Kernel persistence adapter, not independent assurance by itself. Production G11 still requires its own access control, integrity/tamper evidence, custody and operational assurance.

### G12

IGACMS provides Genome validation, fingerprinting, trust-root attestation, verified genesis and mutation-evidence checks. These establish Genome-level integrity and evolution constraints; they do not by themselves prove that a particular RuntimeCell manifest is canonically admitted, compatible or unrevoked. A3.2 therefore requires an explicit G12 cell-artifact authority adapter. No arbitrary key, local registry row or Genome genesis is substituted for it.

## 5. Security invariants

- A3.1 structural validation is necessary but not sufficient for admission.
- The principal is an opaque G01 verified value.
- G12 artifact rejection prevents G02 admission evaluation.
- G02 decisions cannot be overridden by declared capabilities.
- Approval-required is not allow.
- G11 append failure prevents positive admission.
- The registry remains a derived index; it cannot issue identity, policy or artifact admission.
- No self-promotion, self-modification, worker launch, scheduler action, provider activation or protected effect is performed by this module.

## 6. A3.2 acceptance

Exact-SHA CI must pass formatting, locked all-target compilation, production-feature exclusion, full workspace tests and Clippy with warnings denied.

A3.2 interface implementation is not production admission readiness. Completion of the production adapters requires separate evidence that:
- G02's signed/versioned policy lifecycle and tenant context are authoritative and current;
- G12's canonical cell-manifest admission, compatibility and revocation lifecycle is implemented;
- G11's independent audit custody and tamper-evidence requirements are met;
- the production G01 verifier uses current revocation state and controlled trust-bundle rotation.

## 7. Explicit exclusions

No canonical RuntimeCell registry, lifecycle state machine, placement scheduler, worker, transport, distributed execution, dynamic growth, neural-network execution, model provider, persistent memory, learning executor, protected effect executor, migration, workflow or trust-root change is included.
