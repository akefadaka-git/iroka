# IROKA Cognitive Runtime — implementation contract

**Status:** A3 implementation slice; not a deployed HTTP service or production release.
**Module:** `crates/iroka-cognitive`
**Purpose:** Provide the first executable provider-neutral orchestration boundary while keeping all authorization decisions in the existing trusted Kernel.

## Request lifecycle

1. Validate bounded request shape, audience, prompt size and identifiers.
2. Authenticate the bearer credential through the G01 verifier; caller-supplied subject strings are never trusted.
3. Build an `AuthorizationRequest` from the verified principal and requested capability/resource/risk.
4. Delegate the decision to `authorize_authenticated_with_owner_approval`, including the verified genesis, current policy, owner approval verifier, audit sink and emergency-stop state.
5. Reject DENY, REQUIRE_APPROVAL and ESCALATE. No provider is called for these outcomes.
6. Enforce provider locality and consent. External providers require explicit, unexpired consent scoped to the provider and capability. CONFIDENTIAL and RESTRICTED content is never sent to an external provider.
7. Call a replaceable `ModelProvider` adapter. Adapters must enforce bounded timeouts and must not execute tools or mutate records.
8. Bound and validate the response, hash the generated content, append runtime audit evidence, and return a draft marked `IROKA_MODEL_DRAFT` with mandatory human review.

## Security and product invariants

- Models do not authenticate users, grant authority, change policy, approve actions or execute tools.
- The Kernel ALLOW decision is necessary but not an execution grant.
- Model output and provider-supplied citations are unverified; citations remain explicitly marked `Unverified` until a trusted resolver checks them.
- No raw prompt or private content is written to the runtime audit event. The response hash, actor, trace, provider, model, classification and consent record are recorded.
- No external-provider request is made for confidential or restricted content.
- There is no automatic retry; timeout, rate-limit and provider errors are explicit.
- Generated output is always a draft and requires human review before adoption.
- Provider adapters, HTTP transport, deployment configuration, persistent runtime audit storage and operational key provisioning remain separate implementation/deployment increments.

## Kal Studio integration contract

The application must send a short-lived G01 credential, stable request and correlation IDs, capability/resource/risk, data classification, and a consent record for external inference. The gateway must not send private sermon drafts unless the user has explicitly consented to that provider and capability. If IROKA is unavailable or consent is absent, Kal Studio retains its deterministic offline study tools and reports that remote assistance is unavailable; it must not silently fall back to a cloud provider.
