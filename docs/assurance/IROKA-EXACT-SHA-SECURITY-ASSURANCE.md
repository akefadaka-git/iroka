# IROKA Exact-SHA Security Assurance Plan

**Control ID:** IROKA-G11-SEC-001  
**Status:** Prepared; execution evidence pending  
**Scope baseline:** `a47072088e443f873a175492571cf3493c33654a`  
**Implementation branch:** `security/iroka-exact-sha-assurance`

## 1. Purpose and separation

This plan establishes a security-assurance gate independent from the Rust correctness workflow. It must never overwrite, replace, or reinterpret the successful CI evidence from Actions run #51113862940.

The security workflow checks out the requested source commit by its full SHA, verifies that the commit is an ancestor of the selected security branch, and emits a distinct artifact bundle for every run. Security findings, tool versions, scan status, and SBOM are retained under a separate artifact name.

A successful security workflow is evidence only for the exact SHA shown in its manifest. It does not authorize merge, release, deployment, or production changes.

## 2. Exact-SHA control

- Require a full 40-character lowercase commit SHA.
- Accept the target through the `validate-security-sha: <SHA>` commit-message marker on the dedicated security branch, or an explicit `workflow_dispatch` input.
- Fetch the selected branch and verify the target SHA is in its history.
- Checkout the target SHA detached and verify `git rev-parse HEAD` equals the requested SHA.
- Record target SHA, workflow SHA, branch, run ID, run URL, UTC timestamp, tool versions, and each scan outcome in the evidence manifest.
- Never infer that a scan applies to a later commit.

## 3. Security assurance scope

| Control | Tool / method | Evidence |
|---|---|---|
| Rust source SAST | GitHub CodeQL for Rust | SARIF uploaded to code scanning plus run artifact |
| Dependency vulnerabilities | `cargo-audit` against Cargo.lock | JSON report |
| Secret exposure | Gitleaks, including repository history | Redacted JSON report |
| Component inventory | CycloneDX SBOM from workspace manifests/lockfile | CycloneDX JSON files |
| Dependency metadata | Locked Cargo metadata | JSON metadata snapshot |
| Provenance | Git SHA and workflow/run identity | Evidence manifest |

The workflow does not claim penetration testing, runtime/container hardening, infrastructure assessment, cryptographic review, or independent human code review. These remain separate assurance activities where applicable.

## 4. Severity and disposition policy

- **Critical / High:** release-blocking. Fix and rerun against the corrected exact SHA. No risk acceptance through a routine CI pass.
- **Medium:** requires documented owner disposition, remediation plan, and due date before release approval.
- **Low / Informational:** record and assess applicability; retain rationale for accepted findings.
- **Secret finding:** treat as exposed until disproven. Do not print secret values in logs or artifacts. Rotate/revoke confirmed credentials and investigate history exposure.
- **Unresolved tool failure / unavailable vulnerability database:** mark assurance **incomplete**, never clean.

The workflow should fail its security gate when a scan fails or reports a blocking finding. Reports must still upload on failure so findings remain inspectable.

## 5. Artifact retention and handling

Each run publishes a separate artifact named `iroka-security-assurance-<run-id>-<target-sha>`. The bundle includes:
- exact-SHA provenance manifest;
- Cargo audit JSON;
- redacted Gitleaks JSON;
- CodeQL SARIF output, where available;
- CycloneDX SBOM output;
- Cargo metadata;
- concise scan outcome summary.

Artifacts are independent of Rust CI artifacts and must be reviewed before the security gate is closed. Reports may contain source paths and vulnerability details; access and retention must follow repository security policy. Secret scan reports must remain redacted.

## 6. Closure criteria

Security assurance can be marked closed only when:
1. all required scanners completed successfully on the same exact target SHA;
2. the artifact bundle and provenance manifest are present and readable;
3. Critical and High findings are zero, or confirmed false positives are documented with evidence;
4. Medium findings have an explicit accepted disposition or are fixed;
5. confirmed exposed secrets have been revoked and remediated;
6. SBOM and dependency review are complete;
7. a reviewer records the final disposition and any accepted residual risk.

A missing artifact, skipped scan, failed scanner, unavailable vulnerability feed, or SHA mismatch leaves the gate open.

## 7. Current baseline

The successful Rust correctness validation is preserved separately:

- Workflow: [Actions run #51113862940](https://github.com/akefadaka-git/iroka/actions/runs/51113862940)
- Target SHA: `a47072088e443f873a175492571cf3493c33654a`
- Result: completed / success
- Test evidence: 160 unit/integration tests and 3 documentation tests passed.

That run did not include dedicated security scanning. This plan does not retroactively add security coverage to it.

## 8. Explicit non-authorizations

This plan and workflow do not authorize merging to `main`, publishing a release, deploying, changing production systems, rotating credentials, or accepting material security risk. Those actions require their own authorization and controls.
