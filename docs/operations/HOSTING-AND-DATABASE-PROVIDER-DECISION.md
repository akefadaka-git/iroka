# IROKA Hosting and Database Provider Decision Record

**Record ID:** IROKA-ADR-OPS-001  
**Status:** D1 DATABASE PROVIDER RATIFIED; A2 PERSISTENCE/HOSTING ANALYSIS COMPLETE AS A PROPOSED ARCHITECTURE; APPLICATION HOST OPEN  
**Date:** 2026-12-23 (A2 review update)  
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

**Disposition:** RATIFIED — retain Neon PostgreSQL as IROKA's intended managed PostgreSQL provider. This is a provider-selection decision only; it is not operational acceptance, environment activation, or permission to provision.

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

## 6. A2 persistence-boundary analysis and proposed disposition

### 6.1 Verified implementation facts

The current main tree contains a Cargo workspace with exactly one member, crates/iroka-kernel. The crate is a Rust library; the workspace contains no binary target, HTTP server, listener, web framework, client application, or runnable deployment service. The tracked tree contains no Dockerfile, Compose file, Kubernetes/Helm package, Terraform module, or host-specific manifest.

The Kernel's current storage implementation is local SQLite:

- crates/iroka-kernel/Cargo.toml pins rusqlite 0.32.1 with bundled SQLite (blob 6c507b54f48180f565d008bfb9c75cebdc3f178e).
- src/security_store.rs defines SqliteSecurityStore, stores trust-bundle version state, revocations, Owner approval consumption and security command records, and explicitly says the adapter is intended for a single-node authority service; multi-node deployments require a shared transactional adapter (blob bc989b99fc923aa0320ba5d072db6060fae72f40).
- src/audit_store.rs defines an append-only SQLite audit sink with a local SHA-256 event chain and explicitly says production must externally anchor signed checkpoints (blob 8d0a976c0a6bf1616e3a72c558965fdf153a868d).
- src/service.rs composes authorization through an abstract AuditSink; it does not itself implement a network service or a PostgreSQL adapter (blob 20a978bbd5b7bf6e0eaf38d92a4e10c5c7ee9682).
- The README describes hybrid cloud/local operation as an architectural goal, not a currently deployed product topology.

### 6.2 Proposed persistence ownership

Adopt the following as the A2 target contract for implementation planning, subject to Owner approval of the security-critical semantics:

| Data class | Proposed authoritative location | Local SQLite role | Required invariant |
|---|---|---|---|
| Device/local working state, offline drafts, local caches | Local device/service SQLite | Primary local store | Offline availability; encrypted device storage; explicit sync lifecycle |
| Shared tenant, account, organization and cross-device records | Neon PostgreSQL | Bounded cache/read replica only; never an independent writer | PostgreSQL is canonical; tenant scope enforced in every query and transaction |
| Shared identity/trust registry, revocations, monotonic trust-bundle version and approval-consumption receipts | Neon PostgreSQL for a multi-node/shared authority; SQLite only in a deliberately single-node deployment | Local replica/cache or single-node authority only | Atomic uniqueness/consumption, monotonic versioning, fail-closed on store unavailability |
| Shared audit/event ledger | Neon PostgreSQL as transactional event store, with independent signed checkpoint anchoring and immutable export/backup | Local append buffer only when offline, with sequence/provenance and replay controls | No silent loss, reordering, duplicate acceptance or unanchored claims of tamper-proof history |
| Large original files and derived artifacts | Separate object-storage contract/provider, not SQLite blobs or assumed PostgreSQL payload storage | Local encrypted staging/cache | Content hash, tenant/access classification, retention, immutable provenance and recoverable references |
| Search indexes, embeddings and derived caches | Rebuildable derived stores selected later by workload | Local cache where useful | Source-of-truth remains the canonical record; derived data is permission-filtered and reproducible |

Important boundary: Do not mechanically migrate every SQLite table to PostgreSQL or dual-write the same record to both systems. The adapter boundary must be explicit. Local-first state and globally authoritative security state have different consistency requirements.

### 6.3 Required transaction and synchronization semantics

1. Single writer per authoritative record: every record class has one canonical writer. SQLite and PostgreSQL must not accept concurrent independent writes to the same logical record.
2. Offline sync: local mutations are versioned and queued in a transactional outbox. The server deduplicates by stable operation/idempotency ID and records accepted/rejected/conflicted outcomes. Retries are safe and do not duplicate effects.
3. Conflict policy: merge only where the domain defines a deterministic, lossless merge. Identity, governance, trust, revocation, approval and audit conflicts must fail closed or require authorized resolution; last-write-wins is prohibited for these classes.
4. Security atomicity: verify-and-consume of an Owner approval, revocation checks, and monotonic trust-version updates must be transactionally atomic in the canonical shared store. A stale replica cannot authorize protected work.
5. Audit ordering: audit event IDs are unique; ordering/correlation is durable; signed checkpoints are exported to an independent trust boundary. A local hash chain alone is not external tamper resistance.
6. Tenant isolation: tenant identity comes from the verified principal and policy context, not caller-controlled query parameters. Database constraints/RLS or an equivalently proven isolation layer must be tested against cross-tenant access.
7. Migration discipline: schema changes are versioned, forward/backward compatibility is declared, migration identity is separate from runtime identity, and rollback is a tested compensating plan—not an assumption that destructive DDL can be reversed.
8. Failure behavior: unavailable PostgreSQL, stale security state, failed audit append, or uncertain commit outcome must not result in an implicit ALLOW. Mutations use idempotency/status lookup after ambiguous network failures.
9. Local protection: SQLite database, WAL/SHM files, backups and parent directories receive restrictive permissions and encryption at rest appropriate to the device threat model. File-level permissions alone are not encryption.
10. Recovery: backup and point-in-time recovery are tested for PostgreSQL; local SQLite recovery is tested separately. Restores must preserve monotonic security state and audit evidence.

### 6.4 PostgreSQL integration decision gates

The current repository has no PostgreSQL Rust driver or adapter. Before implementation, A2 must choose and test:

- A maintained Rust PostgreSQL driver compatible with the eventual service runtime (candidate evaluation may include sqlx or tokio-postgres; neither is adopted by this record).
- Connection pooling for application request traffic versus direct connections for migrations and session-dependent operations, consistent with Neon's documented connection guidance.
- TLS certificate validation, hostname verification, secret delivery, connection limits, timeouts, cancellation and bounded retry behavior.
- Schema ownership, migration runner, lock strategy, expand/contract migrations, rollback/forward-fix policy and compatibility with active application versions.
- Whether row-level security is used, how tenant context is set safely, and how privileged paths are separately constrained.
- Integration tests for concurrent approval consumption, duplicate/replayed events, revocation races, failover, stale reads, tenant isolation and restore.

Neon remains the selected database provider, but its branch topology, compute, region, database/schema names, roles, endpoint, backup/PITR policy and live readiness remain unverified. The previously observed Neon branches remain archived and untouched.

## 7. A2 application-hosting options analysis (no selection)

### 7.1 Workload readiness gate

A provider comparison cannot be converted into a host selection until IROKA has a deployable workload. The current repository is a Rust library and contracts, not an HTTP service or user-facing application. It has no stable process entrypoint, API listener, health/readiness endpoint, background-worker contract, container image, static frontend, object-storage integration or runtime configuration schema.

Therefore, the hosting options below are a shortlist for later qualification, not approved providers or deployment instructions.

### 7.2 Candidate comparison

| Candidate | Evidence-backed fit | Material constraints / risks | A2 disposition |
|---|---|---|---|
| Render | Managed web/private services, Rust Rocket quickstart, Docker deploy, private networking, persistent disks. | Published regions are Oregon, Ohio, Virginia, Frankfurt and Singapore; no Africa region in the current regions list. A persistent disk is single-instance and prevents multi-instance scaling/zero-downtime deploys. Existing connected Render workspace had no IROKA service. | Keep as a PaaS comparator; not selected. SQLite-backed single-node deployment would be a poor fit for horizontal scaling. |
| Fly.io | Rust/container-oriented Machines; regions include Johannesburg; managed Postgres is available only in a subset of regions. | Johannesburg is listed as an app region but not as a Managed Postgres region. Volumes are host-local, one volume attaches to one Machine, and are not replicated automatically. With Neon external DB, measure cross-region latency and private-network/security path. | Keep as a regional compute comparator; not selected. |
| Railway | Application deployment, private networking, volumes and deployment regions including Amsterdam and Singapore. | Current published region list does not show an Africa region. Volumes are region-bound and moving a volume requires migration/downtime. Neon remains external; network path and egress cost require measurement. | Keep as a PaaS comparator; not selected. |
| AWS (ECS/Fargate or EC2, with supporting managed services) | Broad control over runtime, networking, IAM, secrets, observability and regional architecture; Africa (Cape Town), af-south-1, is a generally available opt-in region. | Greater operational complexity and cost-model burden; Cape Town is not Ethiopia. Need service-by-service regional availability, Neon connectivity, backups, key custody, support and skills assessment. | Keep as the higher-control regional-cloud comparator; not selected. |
| Independently managed VPS / regional provider | Potential flexibility and direct control over OS, network and data placement; may permit a provider closer to Ethiopia if a qualifying facility exists. | Highest burden for patching, hardening, HA, backups, monitoring, incident response, secrets, DDoS protection, recovery and 24/7 operations. No specific vendor or qualifying region has been evidenced. | Keep as a research category only; no vendor identified or selected. |

Official capability references checked for this comparison:
- Render regions: https://render.com/docs/regions
- Render web services and Rust/Docker deployment: https://render.com/docs/web-services and https://render.com/docs/docker
- Render persistent-disk constraints: https://render.com/docs/disks
- Fly.io regions: https://docs.fly.io/reference/regions
- Fly volumes and replication constraints: https://fly.io/volumes/
- Railway regions: https://docs.railway.com/deployments/regions
- Railway private networking: https://docs.railway.com/networking/private-networking
- Railway volumes: https://docs.railway.com/volumes/reference
- AWS Africa region availability: https://docs.aws.amazon.com/accounts/latest/reference/manage-acct-regions.html

These are provider capability statements, not endorsements, price quotes, legal opinions, service-level guarantees for IROKA, or proof of account-specific availability.

### 7.3 Qualification scorecard required before selection

Score each candidate only after the deployable service and Neon region are known. Required dimensions:

1. Workload fit: Rust runtime, process model, API ingress, workers, scheduled jobs, WebSockets/streaming if needed, container/build support.
2. Data path: measured RTT and packet loss to the chosen Neon region; TLS; private connectivity where available; egress charges; failure behavior on DB disconnect.
3. Regional governance: actual physical processing and backup locations; jurisdiction; cross-border transfer; subprocessors; retention/deletion; legal review. A nearby region is not automatically a lawful region.
4. Security: workload identity, least-privilege secrets, network policy, encryption, audit export, vulnerability response and independent assurance.
5. Availability and recovery: multi-zone/instance design, health checks, graceful shutdown, deploy rollback, backup/restore ownership, tested RTO/RPO and incident escalation.
6. Stateful storage: no dependence on ephemeral root filesystems; explicit object storage and volume semantics; no shared SQLite file across replicas.
7. Operations: observability, logs/metrics/traces, access control, support coverage, runbooks and operator skills.
8. Cost and portability: realistic baseline and peak estimate including compute, egress, storage, logs, backups, support and tax; reproducible builds and provider-exit path.

No numeric score is assigned because workload scale, region, availability target, RTO/RPO, budget and legal/data-residency constraints are not yet established. Assigning weights now would create false precision.

### 7.4 Provisional architectural recommendation (not a provider choice)

For the first networked IROKA service, prefer a stateless or minimally stateful Rust application service connecting to Neon PostgreSQL as the shared system of record, with local SQLite reserved for explicitly local/offline state and caches. Keep original files in an object-storage abstraction. Avoid multi-replica deployment until the shared security/audit adapters, idempotency, session handling and recovery tests prove safe operation.

This architecture is a qualification target only. It does not authorize creating a service, container, volume, bucket, database branch, secret or DNS record.

### 7.5 Host-selection blockers

- No runnable service or client exists in the current main tree.
- No finalized API/process/worker boundary or runtime configuration contract.
- Neon region and production database readiness are unknown; discovered branches are archived.
- No measured network latency or egress model between candidate compute regions and Neon.
- Ethiopia data-governance and cross-border policy references remain unresolved in the regional profile.
- Availability target, RTO/RPO, budget, expected traffic, storage volume and operator support model are unspecified.
- No object-storage provider or file-retention contract has been selected.

## 8. Decision and action register

| ID | Decision / action | Status |
|---|---|---|
| D1 | Neon PostgreSQL as intended managed database provider | RATIFIED by Owner instruction on 2026-12-23 |
| D2 | Application host and region | OPEN — no provider selected |
| A2-P1 | SQLite/local vs shared PostgreSQL ownership model | PROPOSED above; requires Owner acceptance and contract/test closure |
| A2-P2 | PostgreSQL driver, pool, TLS and migration design | OPEN — no adapter implemented |
| A2-P3 | Neon environment topology, region, roles, backup and restore | OPEN — no provisioning authorized |
| A2-H1 | Deployable application/service contract | BLOCKED — no runnable service in current main tree |
| A2-H2 | Provider/region scorecard with measured Neon network path | BLOCKED — depends on H1 and Neon region decision |
| A2-R1 | Ethiopia/African legal, residency and cross-border review | OPEN — qualified review required |
| A2-O1 | Availability, RTO/RPO, budget and operations model | OPEN — Owner/product inputs required |

## 9. Prohibited actions and authorization boundary

Until A2 contracts are accepted and the relevant action is separately authorized, do not:
- create, restore, wake, delete or resize Neon branches or computes;
- create databases, roles, credentials, secrets or connection strings;
- run migrations, seed data, write SQL or modify production data;
- create or configure application-host services, containers, domains, DNS, networking, volumes or object storage;
- enable or dispatch production deployment workflows;
- merge a release candidate or deploy any environment;
- treat a secret name in workflow source as proof that the secret is configured;
- use project-admin credentials as a substitute for least-privilege runtime or read-only assurance identities.

Read-only repository and provider metadata inspection may continue if it does not wake or modify archived infrastructure. Plesk/Ethiotelecom remains excluded unless the Owner explicitly changes that separate IROKA boundary.

## 10. Closure criteria

D1 is ratified. The database-provider selection is closed as an architectural decision, but operational readiness remains unverified.

The hosting/persistence A2 work is analysis-complete, implementation-contract-pending. It may be closed only after:
- Owner accepts or amends the proposed persistence ownership and consistency model;
- the API/service runtime and PostgreSQL adapter contracts are defined and reviewed;
- Neon region/topology/roles/backup/restore are documented using read-only evidence and separately authorized changes;
- a runnable service and measurable workload profile exist;
- host candidates are scored against measured network, cost, regional/legal and operational evidence;
- a separate Owner decision explicitly selects application host and region;
- exact-SHA tests prove the critical transaction, isolation, failure and recovery invariants.

Ratifying D1 and completing this analysis do not authorize infrastructure provisioning, migration, merge or deployment.

## 11. Current status

| Item | Status |
|---|---|
| Neon as intended database provider | RATIFIED — operational readiness unverified |
| Application hosting provider | OPEN — not selected |
| Persistence ownership model | PROPOSED — Owner acceptance pending |
| PostgreSQL adapter and migration strategy | NOT IMPLEMENTED |
| Neon production branch/database readiness | UNVERIFIED; discovered branches archived |
| Deployable application service | NOT PRESENT IN CURRENT MAIN TREE |
| Regional/legal data-governance review | OPEN |
| Production provisioning/deployment authorization | NOT GRANTED |
| Production changes performed for this record | NONE |

Next step: obtain Owner acceptance of the persistence contract, then define the runnable service/API contract and Neon region/topology evidence. Only after those inputs exist should a host scorecard be populated and a separate host decision proposed.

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
