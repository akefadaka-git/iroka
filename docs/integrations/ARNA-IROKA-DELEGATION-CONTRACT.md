# ARNA ↔ IROKA Agent Delegation and Token Contract

**Contract:** A3.8.1 / \`ARNA-AI-A3.8.1-SPEC-001\`  
**Canonical agent:** \`iroka.agent.arna-ai\`  
**Status:** IROKA consumer/token-issuer implementation committed; ARNA delegation producer is a required paired implementation and is not yet delivered.

## Authority split

- IROKA is authoritative for agent identity, lifecycle, signing keys, runtime, and issuance of short-lived agent access tokens.
- ARNA is authoritative for tenant and enterprise binding, human/service delegation, scope grants, approval evidence, business policy decisions, revocation, and business audit.
- IROKA's local delegation snapshot is a signed mirror used to gate token issuance. It is not a source of business permissions.
- A client-supplied tenant, enterprise, actor, role, or scope field is never trusted without the ARNA signature and versioned delegation record.

## Flow

1. An authenticated ARNA actor requests a delegation through ARNA's own authorization system.
2. ARNA validates that the actor can delegate each requested scope, binds one tenant and enterprise, records purpose, expiry and approval evidence, and persists the request in ARNA's database.
3. An authorized ARNA approver approves the delegation through ARNA's approval workflow. The delegation becomes active only after that durable decision.
4. ARNA emits a signed delegation snapshot to IROKA. The grant is a compact EdDSA JWT with a unique JTI and no more than 60 seconds of assertion lifetime.
5. IROKA verifies the ARNA signing key, JTI, audience, agent identity, tenant/enterprise binding, status, versions, purpose, approval, and validity window. It persists the snapshot transactionally with audit/outbox.
6. ARNA's gateway requests an access token from IROKA with the signed snapshot and the exact requested scopes. IROKA issues only if the agent and delegation are active and the requested scopes are a subset of the signed grant.
7. ARNA validates each token and independently re-checks the current ARNA delegation state before business data access or action execution.

## ARNA-signed delegation snapshot

JWT protected header:

\`\`\`json
{"alg":"EdDSA","typ":"JWT","kid":"<ARNA delegation signing key id>"}
\`\`\`

Required claims:

\`\`\`json
{
  "iss": "arna",
  "sub": "arna.ai.delegation",
  "aud": "iroka-agent-registry",
  "jti": "<unique event id>",
  "iat": 0,
  "nbf": 0,
  "exp": 0,
  "agent_id": "iroka.agent.arna-ai",
  "delegation_id": "<opaque immutable delegation id>",
  "delegation_version": 1,
  "tenant_id": "<one ARNA tenant id>",
  "enterprise_id": "<one ARNA enterprise id>",
  "mode": "USER_DELEGATED",
  "actor_id": "<ARNA human id or null for AGENT_SERVICE>",
  "service_owner_id": "<required ARNA service owner id or null for USER_DELEGATED>",
  "status": "ACTIVE",
  "scopes": ["finance.ai.view"],
  "scope_set_version": 1,
  "policy_version": 1,
  "purpose": "<bounded purpose>",
  "approval_reference": "<ARNA approval record>",
  "approved_by": "<ARNA approver id>",
  "valid_from": 0,
  "valid_until": 0
}
\`\`\`

Allowed statuses: \`PENDING_APPROVAL\`, \`ACTIVE\`, \`SUSPENDED\`, \`REVOKED\`, \`EXPIRED\`. Allowed modes: \`USER_DELEGATED\`, \`AGENT_SERVICE\`. User-delegated grants require \`actor_id\`; service grants must not impersonate a human. Active grants require approval reference and approver identity. Wildcards are prohibited. Scope names are bounded identifiers; no broad implicit scope expansion.

Every business-state change increments \`delegation_version\`. Scope changes also increment \`scope_set_version\`. Same-version refresh snapshots may be re-signed with a new JTI only if all authorization state remains semantically identical. Tenant, enterprise, mode and actor binding cannot be changed for an existing delegation ID.

## IROKA endpoints

All endpoints require an ARNA service assertion in \`Authorization: Bearer <assertion>\`, signed with the ARNA client-assertion key configured as \`ARNA_AGENT_REGISTRY_CLIENT_PUBLIC_KEY\`.

- \`POST /internal/v1/agent-registry/agents/{agent_id}/delegations/{delegation_id}/sync\`
  - Body: \`{"delegation_grant":"<ARNA-signed JWT>"}\`
  - Accepts a signed current-state snapshot and records its authority JTI.
- \`POST /internal/v1/agent-registry/agents/{agent_id}/delegations/{delegation_id}/token\`
  - Body: \`{"delegation_grant":"<ARNA-signed JWT>","requested_scopes":["finance.ai.view"]}\`
  - Syncs the current grant then returns an IROKA-signed token.
- \`GET /internal/v1/agent-registry/agents/{agent_id}/keys\`
  - Returns public key metadata only. ARNA validates the token signature using the matching active/overlap public key.

The delegation JWT uses a separate ARNA trust anchor: \`ARNA_DELEGATION_KID\` and \`ARNA_DELEGATION_PUBLIC_KEY\`. The IROKA active signing key is configured as \`IROKA_AGENT_SIGNING_KID\` and \`IROKA_AGENT_SIGNING_PRIVATE_KEY\`, and must match an ACTIVE public key row in IROKA's registry. No private key is returned or logged.

## IROKA-issued access token

JWT header: \`alg=EdDSA\`, \`typ=JWT\`, \`kid=<active IROKA key id>\`.

Required claims:

\`\`\`json
{
  "iss": "https://identity.iroka.example",
  "sub": "iroka.agent.arna-ai",
  "aud": "arna-enterprise-api",
  "agent_id": "iroka.agent.arna-ai",
  "tenant_id": "<one ARNA tenant id>",
  "enterprise_id": "<one ARNA enterprise id>",
  "delegation_id": "<ARNA delegation id>",
  "delegation_version": 1,
  "scope_version": 1,
  "policy_version": 1,
  "scopes": ["finance.ai.view"],
  "mode": "USER_DELEGATED",
  "actor_id": "<human actor id or null>",
  "service_owner_id": "<service owner id or null>",
  "jti": "<unique token id>",
  "iat": 0,
  "nbf": 0,
  "exp": 0
}
\`\`\`

Token lifetime is at most 300 seconds and never exceeds delegation expiry. There is no refresh token or refresh bypass. Tokens are minted only while the IROKA agent and mirrored ARNA delegation are active. Requested scopes must be non-empty, unique, syntactically bounded and an exact subset of the grant.

## Revocation and business authorization

ARNA is the source of truth. ARNA must commit a suspension/revocation/expiry and its business audit before emitting the new signed state. IROKA accepts only a newer delegation version, marks all corresponding issued-token records revoked, and writes an audit/outbox event. ARNA must reject revoked or stale delegation versions on every request or use a cache with a maximum five-second TTL and reliable invalidation. The five-second target is enforced at ARNA's business authorization boundary; token expiry alone is insufficient. If ARNA's current state cannot be checked, business access fails closed.

Human approval, posting, payment, role changes, account administration and other reserved authority actions remain outside agent scopes and require the normal ARNA human authorization/approval path. Service-mode delegations are non-human identities with explicit owner, purpose, expiry/review and monitoring; they never impersonate a human.

## ARNA API implementation gate

The paired ARNA API implementation must provide:
- Delegation create/list endpoints under \`/api/v1/ai/agents/{agent_id}/delegations\`.
- Approval, suspend and revoke transitions under \`/api/v1/ai/agents/{agent_id}/delegations/{delegation_id}/...\`.
- Server-side authorization against current ARNA user permissions and resource relationships; delegated scopes cannot exceed the delegator's effective authority.
- Durable delegation versions, scope-set versions, approval evidence, audit, tenant isolation and revocation.
- A signed snapshot producer using the dedicated ARNA delegation signing key, plus a secure outbox delivery/retry mechanism to IROKA.
- Token validation middleware on ARNA APIs: IROKA JWKS/public-key validation, exact claims binding, current delegation status/version checks and revocation within five seconds.

Until that paired ARNA implementation and its tests are complete, the IROKA token endpoint is an internal integration surface only. No production delegation or business permission is created by this repository change.
