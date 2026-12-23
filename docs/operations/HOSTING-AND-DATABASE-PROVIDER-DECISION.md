# IROKA Hosting and Database Provider Decision Record

**Record ID:** IROKA-ADR-OPS-001  
**Status:** Proposed evidence-backed disposition; Owner ratification required  
**Date:** 2026-12-23  
**Scope:** Application hosting provider and transactional database provider  
**Repository baseline:** `main` at review time  
**Change class:** Documentation only

## 1. Decision summary

This record deliberately separates two decisions that must not be conflated:

| Concern | Current disposition | Confidence | Operational status |
|---|---|---:|---|
| Transactional database provider | **Neon PostgreSQL is the selected/intended provider in project records.** | High for recorded intent; not proof of a live production database | Existing Neon project was found, but its discovered branches were archived. No production connection was verified. |
| Application/runtime hosting | **No provider selected.** | High | No approved application host, production service, deployment target, or host-specific release configuration was established by this review. |

**Binding interpretation:** Neon is the database-provider decision recorded by the project. The application host remains an open Owner decision. A Neon database selection does not imply that the application runs on Neon, nor does it select Render, Fly.io, Railway, Vercel, a VPS, Plesk, or any other compute provider.

No infrastructure provisioning, branch restoration, database creation, migration, secret creation, deployment, DNS change, or production data operation is authorized by this record.

## 2. Evidence reviewed

### 2.1 Repository architecture and deployment strategy

1. `docs/IMPLEMENTATION_STRATEGY.md` (main; blob `85d3e69ef160f53acdc4aa2fcf2783581f639d24`)
   - Describes hybrid cloud/local operation as an architectural direction.
   - Lists containers as a technology candidate, not an approved application host.
   - States that concrete technology choices are provisional pending A2 review.
   - Requires staged deployment and explicit release authorization at A5.
   - Explicitly excludes production infrastructure deployment absent the required approvals.

2. `docs/architecture/REGIONAL-DEPLOYMENT-PROFILE-CONTRACT.md` (main; blob `46b6101535f103e76b183214dcbf0590a1bc4f06`)
   - Requires a deployment profile to define jurisdiction, language, time zone, data governance and provenance.
   - Leaves residency and cross-border policy references unresolved in its illustrative Ethiopia profile.
   - Does not select a hosting vendor or region.

3. `docs/architecture/A1-REQUIREMENTS-TRACEABILITY-AND-DECISIONS.md` (main; blob `040307d12dbb88608a18d7f760e03d4df1b1b1d9`)
   - Keeps country legal/data-residency research and implementation choices open pending qualified review and A2 evidence.
   - Does not ratify an application-hosting provider.

### 2.2 Database implementation and operations

4. `crates/iroka-kernel/Cargo.toml` (main; blob `6c507b54f48180f565d008bfb9c75cebdc3f178e`)
   - The current Kernel dependency set includes `rusqlite` with bundled SQLite.
   - This is evidence of the current Kernel persistence dependency, not evidence of a provisioned Neon integration or a complete production system-of-record architecture.

5. `docs/operations/G01-G02-OWNER-TRUST-PROVISIONING.md` (main; blob `a28876def89e0e2828c24ecf2c2d62425a204b74`)
   - States SQLite is suitable for a single-node service and that multi-node production requires a shared transactional backend.
   - Does not claim production trust keys or production infrastructure have been provisioned.

6. `.github/workflows/iroka-production-readonly-preflight.yml` (main; blob `f8d3acb6b8d668d6d8a02d312b99f0307c50b926`)
   - Defines a read-only production database preflight using `IROKA_PROD_READONLY_DATABASE_URL` and service-login variables.
   - Its checks and connection-host constraints are Neon-oriented and expect a direct PostgreSQL connection.
   - The workflow's existence proves an intended verification path, not that its secret/variables exist, that the endpoint is live, or that the workflow has successfully verified production.

7. Project/provider investigation recorded 2026-12-23:
   - Connected Neon project `Iroka`, ID `sparkling-unit-23100657`, was found.
   - The discovered `production` branch (`br-round-dream-bdjqjrgk`) and `iroka-schema-rebuild-test` branch (`br-green-mouse-bdwl2czn`) were both archived at the time checked.
   - No SQL was executed; no branch was restored or modified.
   - No IROKA Render service or PostgreSQL instance was identified in the connected Render workspace.
   - These findings do not establish a live production database or application host.

### 2.3 External provider connection guidance

Neon's current documentation distinguishes pooled application connections from direct connections used for migrations and session-dependent operations:
- [Neon connection-method guidance](https://neon.com/docs/connect/choose-connection)
- [Neon connection pooling](https://neon.com/docs/connect/connection-pooling)

The repository preflight currently expects a direct endpoint. That requirement must be reconciled with the eventual runtime architecture and driver behavior; it must not be generalized into a claim that every application query should bypass pooling.

## 3. Decision and rationale

### D1 — Database provider: Neon PostgreSQL

**Disposition:** Retain Neon PostgreSQL as the selected/intended managed PostgreSQL provider in project records, subject to A2 architecture and operational acceptance.

Rationale:
- The production read-only preflight is explicitly designed around Neon-specific PostgreSQL checks.
- A connected Neon project named Iroka exists in the account context.
- The project strategy identifies PostgreSQL as the transactional system-of-record technology.
- No competing database provider was established by the evidence reviewed.

Limits:
- The provider selection does not establish that the archived `production` branch is usable, that a current production database exists, or that the application can connect to it.
- It does not approve a region, compute size, branch topology, database name, schema, role, retention policy, backup plan, or data-residency posture.
- The current Kernel's bundled SQLite dependency remains a material architecture reconciliation item. A2 must specify which state remains local SQLite, which state belongs in shared PostgreSQL, and the consistency, synchronization, migration, backup and recovery contracts. Do not silently replace SQLite or assume every SQLite store migrates to PostgreSQL.

### D2 — Application hosting provider: unselected

**Disposition:** Leave application hosting explicitly OPEN. Do not infer a provider from the Neon database decision, generic container references, historical records for other products, or a preflight workflow.

Rationale:
- No reviewed repository deployment manifest or approved ADR selects a compute host.
- The implementation strategy requires environment-specific deployment profiles, staged release, observability, recovery and explicit authorization.
- Regional profile requirements still include unresolved data-governance and legal references.
- A hosting choice requires a concrete workload and threat/cost/availability assessment, including the actual Rust/Python/other service composition, networking, secrets, persistent storage, backup/restore, operational access and Ethiopia/African regional constraints.

Plesk/Ethiotelecom is explicitly outside this decision: IROKA is not prepared for Plesk, and records relating to other projects must not be used as IROKA hosting evidence.

## 4. Required A2 reconciliation before any infrastructure action

The following gates are mandatory:

1. **Persistence boundary:** inventory every current SQLite store and intended PostgreSQL-owned record; define local-vs-shared ownership, synchronization, transaction boundaries, tenant isolation and conflict semantics.
2. **PostgreSQL integration:** specify the Rust driver/pool, TLS validation, connection lifecycle, timeouts, retry/idempotency rules, migration tooling, schema ownership and rollback strategy.
3. **Neon environment topology:** decide development/test/staging/production branch strategy, compute lifecycle, region, backup/PITR requirements, branch protection and restore testing. Archived branches remain untouched until separately authorized.
4. **Database roles:** ratify distinct migration-owner, runtime, liveness/maintenance and read-only assurance identities; prove effective privileges and prohibit runtime superuser/elevated access.
5. **Application-host options analysis:** compare viable providers against deployment architecture, supported runtimes, network path to Neon, secrets, persistent storage, observability, backups, regional/data-transfer constraints, availability, support, cost and exit portability.
6. **Regional/legal review:** resolve jurisdiction, data residency, cross-border transfers, retention, backup location and applicable legal review for each deployment profile.
7. **Operational assurance:** define health/readiness checks, monitoring, incident response, restore drills, capacity limits, security scanning and exact-SHA release evidence.
8. **Owner decisions:** record the selected application host, deployment region, environment topology and any accepted risks in a separately ratified decision record.

## 5. Prohibited actions until reconciliation and separate authorization

Until the gates above are reconciled and the Owner separately authorizes the relevant action, do not:
- create, restore, wake, delete or resize Neon branches or computes;
- create databases, roles, credentials, secrets or connection strings;
- run migrations, seed data, write SQL or modify production data;
- create or configure application-host services, containers, domains, DNS, networking or storage;
- enable deployment workflows or dispatch production workflows;
- merge a release candidate or deploy any environment;
- treat the existence of a secret name in workflow source as proof that the secret is configured;
- use credentials with project-admin privileges as a substitute for a least-privilege read-only database identity.

Read-only inspection of existing repository and provider metadata may continue, provided it does not wake or modify archived infrastructure.

## 6. Acceptance criteria for closing this record

This record may be marked **RATIFIED / RECONCILED** only when:
- the Owner confirms Neon PostgreSQL as the database-provider choice or approves a documented replacement;
- SQLite/PostgreSQL ownership and migration architecture are resolved;
- the application-host provider and region are explicitly selected in a separate decision;
- the deployment profile's data-governance and legal prerequisites are reviewed;
- the environment topology, role model, backup/restore and release controls are documented;
- evidence is reviewed against exact repository SHAs and provider metadata.

Closing this record is not deployment authorization. Provisioning, migration and release each require their own explicit authorization and gates.

## 7. Current status

| Item | Status |
|---|---|
| Neon as intended database provider | RECORDED — Owner ratification and operational verification pending |
| Application hosting provider | OPEN — not selected |
| Current SQLite/PostgreSQL boundary | UNRESOLVED |
| Neon production branch/database readiness | UNVERIFIED; discovered branches archived |
| Application deployment target | NOT ESTABLISHED |
| Production provisioning/deployment authorization | NOT GRANTED |
| Production changes performed for this record | NONE |

**Next step:** complete the A2 persistence-boundary and host-options reconciliation, then obtain explicit Owner decisions. No infrastructure work is part of this record.
