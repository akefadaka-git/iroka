# G02 Signed, Versioned Policy Lifecycle — A3.3

Status: implementation slice; exact-SHA CI pending. This document describes the code in
`crates/iroka-kernel/src/policy_lifecycle.rs`.

## Authority model

- G02 policy authority accepts a policy only after Ed25519 signature verification using
  an explicitly configured trusted policy-signing key.
- Signing bytes are domain-separated with `IROKA-G02-SIGNED-POLICY-V1\0` and use
  RFC 8785 canonical JSON.
- Payload identity is tenant-scoped: `tenant_id + policy_id`. The monotonically
  increasing positive `sequence` is the rollback-control value; `version` is the
  human-readable policy release identifier.
- The active pointer and immutable version record are updated in one SQLite
  `IMMEDIATE` transaction. Lower sequences are rejected; an identical active
  sequence/digest is idempotent; a different digest at the same active sequence is
  rejected as a conflict.
- Capability declarations are validated for uniqueness. Approval-required
  capabilities must be a subset of the allowed capability set.
- Policy validity and signing-key validity windows are checked at installation.
  Active-policy reads fail closed when the policy has expired.
- The RuntimeCell adapter resolves tenant and policy scope through
  `G02CellContextResolver`; it does not accept tenant scope from the manifest.
  Manifest-declared capabilities are checked against the signed allowlist and are
  never treated as grants. Risk and approval requirements are enforced.

## Data and API

- `SignedPolicyPayload`: schema version, tenant, policy ID, monotonic sequence,
  release version, issue/expiry times, capability allowlist, approval-required
  capabilities and maximum risk.
- `SignedPolicy`: payload, signer key ID and Ed25519 signature.
- `TrustedPolicyKey`: key ID, public key and validity window. Trust-root provisioning
  and rotation remain controlled by the upstream trust/Owner governance process.
- `SignedPolicyStore::install`: verify and atomically install/advance active policy.
- `SignedPolicyStore::active`: retrieve the active policy for an exact tenant/policy
  pair, checking expiry.
- `SignedPolicyCellAuthority`: G02 adapter used by RuntimeCell admission with a
  trusted tenant/policy context resolver.

## Security boundaries and limitations

- SQLite is a single-node persistence adapter. A multi-node production deployment
  must use a shared transactional store with equivalent uniqueness, durability and
  fail-closed semantics.
- The caller must provision trusted policy public keys through a separately
  governed trust-root process. This change does not create a root key, embed a
  private key, or introduce a self-service trust-root mutation API.
- Tenant membership and policy selection are delegated to the trusted
  `G02CellContextResolver`; a production resolver backed by authoritative tenant
  membership is required before production use.
- The existing generic `Policy` primitive remains available for legacy/test paths;
  it is not silently promoted into a signed policy.
- The cell adapter returns `REQUIRE_APPROVAL` when any declared capability needs
  approval. An approval-bearing RuntimeCell admission flow must separately validate
  G02 approval evidence before any positive admission decision.
- Policy signing-key revocation integration, independent G11 assurance and
  production operational custody remain separate gates.
- No scheduler, registry, worker launch, protected effect, distributed consensus,
  self-modification or autonomous policy mutation is introduced.

## Acceptance tests

The module includes tests for:
- valid signed install and tenant-isolated lookup;
- payload tampering and unknown signer rejection;
- expired policy and signing-key validity-window rejection;
- monotonic sequence, idempotent exact replay, conflicting same-version payload
  and rollback rejection;
- duplicate capabilities and approval entries outside the allowlist.

Exact-SHA CI evidence will be appended after the workflow reaches a terminal state.
