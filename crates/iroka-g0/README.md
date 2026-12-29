# G0 PostgreSQL safety-boundary slice 1

**Baseline:** `main` at `f065a9dc68ceee193e541e8f3f411293ecd07a79`  
**Port source:** PR #150 head `4f5bc31d29a995eb7012d2acd0e778df65c49703`  
**Status:** isolated implementation slice; not merged, deployed, or production-enabled.

## Boundary

This slice extracts the PostgreSQL emergency-stop coordinator into `iroka-g0`, separate from the cognitive runtime and trusted Kernel. It provides an interface that the runtime can depend on; it does not invoke providers, execute tools, expose an HTTP endpoint, or wire itself into a production composition root.

PostgreSQL is the only production authority. There is no SQLite or process-local fallback. The coordinator fails closed when the database, schema, TLS trust, liveness check, pool, or state row is unavailable or indeterminate.

## Safety properties carried forward

- First installation creates an active stop; reapplying migrations does not reset state or delete permits.
- Dispatch admission and activation serialize through the singleton state row and durable permit records.
- A permit is held across the full provider call. Activation commits the stop before waiting for all admitted permits to drain.
- Lost coordinator sessions leave durable permits behind. Orphan records block dispatch until independently reconciled.
- Orphan reconciliation requires a verified Kernel principal and a one-time signed Owner approval scoped to the actor, exact permit resource, policy version, and validity window.
- Reconciliation locks the permit row, checks backend PID plus backend-start identity, repeats the liveness check in the guarded DELETE, and atomically writes G0/G11 evidence with the deletion.
- Unauthorized, stale, unknown, or live-backend reconciliation attempts fail closed. Denial evidence is written to both ledgers when the database remains available.
- TLS certificate-chain and hostname verification are mandatory. Connection checkout, connection establishment, and SQL statements are bounded.
- Runtime database grants are separated from migration and liveness-function ownership.

## Deliberate exclusions

No G0 deactivation/re-enable endpoint, external provider execution, G05 memory access, provider invocation, production credentials, production keys, production migration execution, production role provisioning, deployment, or release is included. G11 external checkpoint anchoring and recovery verification remain separate acceptance gates.

## Acceptance target

The branch workflow must prove formatting, locked dependency resolution, all-target compilation, production-feature compilation without test-support, full Rust/contract tests against PostgreSQL 16, the G0 authorization/refusal and TLS tests, documentation tests, and Clippy on one exact resulting SHA. Skipped PostgreSQL tests or missing test service are not acceptable evidence.

## Deployment decision

This slice is not production-ready by virtue of CI alone. Production remains blocked pending independent evidence for Ethiopia data/backup residency, non-exportable key custody, workload identity and least privilege, key recovery/rotation, legal retention/disposition, full infrastructure acceptance, actual runtime-role verification, restore/recovery drills, monitoring, and G11 checkpoint anchoring.
