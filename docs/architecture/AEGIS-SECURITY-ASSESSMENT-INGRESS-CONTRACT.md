# IROKA — AEGIS Security Assessment Ingress Contract

**ID:** IROKA-G02-AEGIS-INGRESS-001  
**Version:** 1.0  
**Status:** Kernel ingress implemented; HTTP service deployment and issuer provisioning remain gated

## 1. Purpose and trust boundary

This contract allows AEGIS ONE's deterministic security bots to submit bounded security findings to IROKA. IROKA evaluates the request through its existing authenticated G01 → G02 → G11 pipeline and returns a short-lived signed governance receipt. This endpoint contract does not authorize device execution.

AEGIS bot identities are not IROKA identities. AEGIS submits under an authenticated service/device principal. The service must authenticate that principal before constructing `VerifiedPrincipal`.

## 2. Request schema

Schema version is exactly 1. Unknown JSON fields are rejected. Required fields:

| Field | Constraint |
|---|---|
| `request_id` | ASCII token, 1–128 characters, single-use |
| `nonce` | ASCII token, 16–256 characters, single-use |
| `device_ref` | 64 lowercase hexadecimal characters; pseudonymous reference |
| `policy_version` | ASCII token, 1–128 characters; must match active policy |
| `findings` | At most 256 typed findings |
| `schema_version` | Integer 1 |

Allowed bot IDs: `integrity`, `threat-intelligence`, `policy-drift`, `runtime-anomaly`.

Allowed finding codes are the AEGIS SecurityFindingCode enum: audit tamper/unavailability, signed artifact invalid, malware signature, phishing, permission drift, stale policy/capability evidence, missing consent, authentication burst, unexpected egress, and resource exhaustion. Unknown codes, duplicate (bot ID, finding code) pairs, oversized payloads, invalid identifiers and malformed fields are rejected.

Severity maps to the G02 risk ceiling: INFO/LOW → Low; MEDIUM → Moderate; HIGH → High; CRITICAL → Critical. A sender cannot reduce IROKA policy risk by setting a lower recommendation. Bot recommendations remain evidence only; they do not override G02 policy.

## 3. Authorization and audit

The ingress function:
1. Validates the schema and allowlisted bot/finding vocabulary.
2. Requires exact active policy-version match.
3. Atomically consumes request ID and nonce in `SqliteSecurityStore`; replay or storage failure rejects the request.
4. Constructs the `security.assess` authorization request for the pseudonymous device resource.
5. Invokes `authorize_authenticated_with_owner_approval` with G01 verified principal, verified genome baseline, G02 policy, required owner approval and G11 audit sink.
6. Signs the resulting ALLOW, DENY, REQUIRE_APPROVAL or ESCALATE decision.

Audit failure remains fail-closed through the existing authorization service. G09 protected execution remains a separate authorization boundary. A security assessment receipt is never an execution grant.

## 4. Signed receipt

The receipt is Ed25519-signed over RFC 8785/JCS canonical JSON. The signed payload contains exactly:

- `schema_version`
- `request_id`
- `nonce`
- `device_ref`
- `policy_version`
- `decision`
- `issued_at_epoch_seconds`
- `expires_at_epoch_seconds`
- `key_id`

Canonical object keys are lexicographically ordered by JCS. Receipt TTL must be 1–60 seconds. The public key is selected by `key_id` from the provisioned IROKA trust configuration; key revocation and trust-bundle freshness must be checked by the service before returning a receipt. AEGIS verifies request, nonce, device, policy, schema, time and Ed25519 signature before accepting it.

## 5. Operational deployment gates

The kernel ingress and durable single-use replay store are library-level components. The repository does not yet prove a deployed HTTPS endpoint, service identity, mTLS/client credential provisioning, pinned public-key distribution, key rotation/revocation freshness, or production database adapter. Do not claim live AEGIS↔IROKA communication or enable remote device actions until these adapters and end-to-end contract tests exist.

The current SQLite store is single-node. Multi-node deployments must replace it with a shared transactional database providing equivalent durable uniqueness and fail-closed semantics.

## 6. Security invariants

- No raw file contents, credentials, private keys, vault plaintext or user content are included in the assessment.
- Device reference is pseudonymous and non-reversible by contract.
- Findings are bounded, typed and allowlisted.
- Unknown policy, replay, storage failure, missing identity, audit failure, invalid signing key or expired trust state cannot produce ALLOW.
- Adaptive IROKA intelligence may propose prioritization or approved strategy selection, but cannot alter policy, mint identity, self-register bots, change trust roots or execute device actions.
- G12 governs evolution and promotion; G11 owns assurance; the active cell registry remains a derived index, not an authority source.
