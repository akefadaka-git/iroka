# IROKA Web Platform — Product Scope and Release Gates

**Target hostname:** `https://iroka.maalearna.com.et`  
**Repository:** `akefadaka-git/iroka`  
**Status:** implementation contract; not production authorization.

## Product boundary

IROKA is a governed personal AI runtime. The web platform is its human-facing interface; it must not create authority that the Kernel has not granted. Model output is untrusted draft content. It cannot authorize itself, execute tools, change policy, mutate user records, or publish content. Human review and explicit consent remain required where the governing contracts require them.

The web application must be independently deployable from ARNA. It must use its own application process, hostname, configuration, database identity, storage paths, logs, secrets, and backup/retention policy. It must not reuse ARNA credentials, database schemas, sessions, or file paths.

## Public website

- Welcome / home: product proposition, governed-AI explanation, clear sign-in entry.
- About: mission, principles, IROKA Genome overview.
- Capabilities: chat/assistance, reasoning, planning, knowledge, memory, perception, agents, orchestration, assurance; clearly label roadmap capabilities.
- Architecture: explain Kernel, governance, authorization, execution and assurance boundaries.
- Security & privacy: identity, consent, data classification, human accountability, audit and retention explanations.
- Status: service health only from authenticated/real health probes; never invent uptime.
- Contact / legal: support contact, privacy notice, terms and data-handling disclosures. Legal text requires owner/legal review before publication.

## Authenticated personal workspace

- Sign-in, invitation/registration, email verification, recovery, sign-out and session/device management.
- Home/workspace overview with real account-scoped data only.
- AI conversation: prompt composer, conversation history, response provenance, citations labelled unverified until independently checked, stop/cancel, report issue.
- Tasks and projects: organize user-owned work; no autonomous execution without separate authorization.
- Knowledge and files: upload, classify, inspect, provenance, access and deletion/retention controls.
- Memory: inspect, correct, export and delete according to approved memory policy; no silent durable memory.
- Preferences: language, Ethiopian/Gregorian calendar display, timezone, accessibility and notification controls.
- Consent and permissions: provider consent, data-classification boundaries, capability grants, revocation and approval requests.
- Activity: user-visible audit trail for authentication, requests, decisions and user-approved actions.

## Administrative console

- Overview: live service state, queue health and verified metrics; unavailable data must be shown as unavailable.
- Identity & access: users, invitations, roles, sessions, service identities and least-privilege grants.
- Governance: policy versions, approval queues, risk thresholds, emergency-stop state and owner-only changes.
- Model/provider registry: local provider configuration and health; external providers remain disabled until trusted consent and provider-selection controls pass review.
- Memory and knowledge governance: stores, classifications, retention, export and deletion requests.
- Audit & assurance: append-only audit inspection, chain verification, evidence status and unresolved assurance findings.
- Operations: service health, structured logs, background jobs, backups, restore evidence, resource limits and incident controls.
- Configuration: versioned non-secret settings. Secrets are provisioned by the operator, never stored in Git or browser code.

Admin routes must enforce server-side authorization on every request. Hiding a menu item is not access control. Sensitive operations require re-authentication and the applicable approval workflow.

## Developer portal

- Versioned API reference generated from the authoritative OpenAPI contract.
- Authentication and credential lifecycle guidance.
- Request limits, error codes, correlation IDs and examples.
- Integration keys are shown once, stored hashed where applicable, scoped, revocable and never retrievable in plaintext.
- Usage and audit views are tenant/user scoped.

## API modules required

1. Health/readiness and build metadata (no secrets).
2. Identity, session, invitation, verification and recovery.
3. User profile and preferences.
4. Conversations, messages, feedback and history.
5. Assistance requests and response provenance.
6. Projects and tasks.
7. Knowledge/files and classification.
8. Memory inspection and policy-bound lifecycle.
9. Consent, capabilities, approvals and revocation.
10. Admin identity/policy/provider/operations endpoints.
11. Audit and assurance read APIs.
12. Developer credentials, API usage and rate limits.

Every API must validate the verified principal server-side, derive tenant/resource scope from trusted membership, enforce policy immediately before protected effects, use request/correlation IDs, bound payloads and concurrency, and emit auditable outcomes. Never accept client-supplied role, tenant membership, approval, consent or authorization as proof.

## Release stages

### W0 — Public web foundation
- Responsive, accessible public site and route shell.
- Amharic-first and English-ready localization structure.
- Security, privacy and product copy clearly distinguished from implemented functionality.
- Static hosting compatibility for Plesk.
- No fake account, service, model, usage or audit data.

### W1 — Identity and workspace foundation
- Real authentication and account/session lifecycle.
- User workspace, conversations and assistance API.
- Server-side authorization, rate limits, CSRF/CORS controls and audit.
- Local-only provider execution until consent and provider controls are accepted.

### W2 — Admin and governance
- Least-privilege role model and server-enforced admin API.
- Approval, consent, policy, emergency-stop and audit interfaces.
- Admin-only actions require explicit approval and complete audit evidence.

### W3 — Knowledge, memory and developer platform
- Policy-bound file/knowledge/memory lifecycle.
- Developer API portal and scoped credential lifecycle.
- Retention, export, deletion and restore tests.

### W4 — Operational acceptance
- Exact-SHA CI and security review.
- Plesk service/process isolation, TLS, reverse proxy, health checks, backups and restore evidence.
- Ethiopia data/backup residency, key custody, rotation/recovery, legal retention and infrastructure acceptance.
- Operator-run deployment and production activation only after explicit release approval.

## Current known gaps

The current `main` branch contains the Rust Kernel foundation, not a web UI or executable web server. The separate cognitive-runtime work contains an Axum API contract and local-only assistance transport, but it is not yet a complete deployable application. G0/G11 integration and production operational gates remain separate. This web foundation must not claim those gates are closed.

## Acceptance rules

- Every route is responsive and keyboard accessible.
- No fake metrics, fake model responses, simulated audit events or pretend authentication.
- Protected API tests prove unauthorized users cannot access admin/user data.
- Cross-user and cross-tenant access tests fail closed.
- Model output is labelled as draft and unverified; human review is explicit.
- External providers, tools and autonomous effects remain disabled until their independent gates pass.
- Production database migrations, role provisioning, secrets, keys, deployment and activation remain operator-controlled.
