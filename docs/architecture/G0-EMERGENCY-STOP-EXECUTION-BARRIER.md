# G0 — Emergency-Stop Execution Barrier

Status: owner-authorized design and implementation increment  
Scope: `feat/iroka-cognitive-runtime`, PR #150 only  
Baseline reviewed: `e270e122f9636ccf90cbd62223df77066c74043d`

## Objective

Make emergency stop a mandatory, fail-closed execution barrier. A stop activation must have a clear linearization point relative to provider dispatch: after activation returns successfully, no new provider invocation may begin. Calls admitted before activation are in-flight work and must be handled according to the explicit drain/cancellation policy below.

## Existing defects

- `GovernancePort::emergency_stop_active` defaults to `false`, allowing an adapter to silently omit the control.
- `AtomicEmergencyStop` is process-local and cannot coordinate multiple runtime instances.
- Runtime checks the stop flag before dispatch, but a stop can be activated between the final check and `provider.complete()`.
- No contract defines what happens to a provider call already in progress.

## Required contract

1. **Mandatory dependency.** Production runtime composition must supply an emergency-stop coordinator. There is no default inactive implementation and no optional stop dependency.
2. **Fail closed.** Unavailable, stale, malformed, or indeterminate stop state denies new dispatch. A storage/coordinator error is not interpreted as an inactive stop.
3. **Linearizable admission.** Provider admission and stop activation must share one authoritative synchronization domain. The coordinator grants a dispatch permit only while the authoritative state is active=false. Successful activation is linearized against permit acquisition; once activation returns, no later permit can be granted.
4. **Permit lifetime.** The permit remains held for the complete provider invocation. Activation either waits for already-admitted invocations to drain or invokes a separately specified cancellation mechanism; it must never report successful stop while new work can still enter.
5. **Multi-instance authority.** Production implementations must use a shared transactional/coordination primitive across every runtime instance. Process-local atomics or mutexes are acceptable only for tests and explicitly single-process development.
6. **Restart semantics.** Stop state is authoritative and durable across process restart. Startup must not reset an active stop.
7. **Auditability.** Stop activation, rejected dispatch, coordinator failure, and drain outcome must be auditable. Audit failure follows the existing fail-closed runtime policy.
8. **No bypass.** All provider invocations, including future adapters and background jobs, must pass through the same admission contract.

## In-flight policy for this increment

Use **drain-before-success** as the baseline: a successful activation is not acknowledged until all permits granted before activation have been released. This makes the guarantee precise without pretending that synchronous provider calls can be safely interrupted. A later cancellation capability may be added only with provider-specific cancellation guarantees and tests.

## Implementation boundary

- Add an explicit coordinator/permit abstraction to the cognitive runtime.
- Remove the fail-open default from the governance contract.
- Acquire the permit immediately around provider invocation; hold it until the call returns, including provider error paths.
- Keep the process-local implementation clearly marked as development/test-only.
- Do not add a production multi-instance coordinator backed by an unselected database or external service. Production readiness remains blocked until a shared authoritative backend is selected, implemented, and tested.
- Keep HTTP v1 local-only. Do not activate external inference, alter production settings, or deploy.

## Acceptance tests

- A governance adapter that omits the emergency-stop contract cannot compile.
- A stop already active prevents provider invocation.
- A stop activated during authorization or audit persistence prevents provider invocation.
- A stop racing with dispatch is linearizable: either the permit is granted before activation and activation waits for it to drain, or activation wins and no provider call starts.
- Two runtime instances sharing one coordinator observe the same stop state.
- Coordinator read/acquisition/activation failures deny dispatch.
- A stop remains active after coordinator/process restart.
- Provider success and provider error both release permits.
- Permit acquisition is immediately before invocation, and no gap exists between final admission and call start.
- Existing governance, audit, HTTP, and provider tests continue to pass.

## Readiness

This design does not itself establish production readiness. Production remains blocked until a durable shared coordinator implementation and the acceptance tests above pass on one exact commit SHA. PR #150 remains draft.
