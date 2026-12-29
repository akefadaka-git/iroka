# GitHub Actions stale/orphaned run support escalation record

**Repository:** `akefadaka-git/iroka`  
**Pull request:** [#150](https://github.com/akefadaka-git/iroka/pull/150)  
**Branch:** `feat/iroka-cognitive-runtime`  
**Classification:** Stale/orphaned workflow evidence — do not rerun or duplicate  
**Prepared:** 2026-12-22

## Handling decision

The four runs below are preserved as historical evidence for a GitHub Actions support escalation. They are intentionally excluded from ordinary progress reports, current readiness calculations, and claims of current-head validation. Do not rerun them, retry their jobs, or create duplicate runs to reproduce their states. Preserve the run pages and exact commit associations as evidence.

## Run evidence register

| Run ID | Exact head SHA | Recorded outcome | Evidence / reason for escalation |
|---|---|---|---|
| [50998110820](https://github.com/akefadaka-git/iroka/actions/runs/50998110820) | `6d5c879b7bd38c8c1f6e40011bce1d3d983670fa` | Failed at exact-head guard | Checkout completed; exact selected-branch-head verification failed. Formatting, compilation, production-feature check, tests, OpenAPI validation, and Clippy were skipped. |
| [50998124021](https://github.com/akefadaka-git/iroka/actions/runs/50998124021) | `1a3fa0b5507a991ad946b1923e13d4fa10b10390` | Failed at exact-head guard | Checkout completed; exact selected-branch-head verification failed. Formatting, compilation, production-feature check, tests, OpenAPI validation, and Clippy were skipped. |
| [50990286264](https://github.com/akefadaka-git/iroka/actions/runs/50990286264) | `e6b8b6d9255d386c4cba318b7f3c6da5c1f5a0f8` | Completed successfully | Exact-SHA guard, formatting, compilation, production-feature check, complete unit/contract suite, OpenAPI validation, and Clippy passed. This is historical evidence for its own SHA only; it does not validate later branch heads. |
| [51023600239](https://github.com/akefadaka-git/iroka/actions/runs/51023600239) | `d6df334cd7fcd42126db10887fd618a66692c83f` | Failed at formatting | Exact-SHA guard and Rust toolchain installation passed; formatting failed. Compilation, production-feature check, tests, API construction barriers, OpenAPI validation, and Clippy were skipped. |

## Support escalation summary

The historical record shows two runs stopped by the exact-head guard before substantive validation, one successful run bound to an earlier SHA, and one run on the later implementation SHA that stopped at formatting. These are distinct outcomes and must not be conflated. The workflow-run pages above are the primary evidence; retain their logs and timestamps in the support case.

Requested support investigation:
1. Explain why the exact-head guard rejected the two recorded branch revisions after checkout.
2. Investigate the workflow-run lifecycle/queue behavior and stale/orphaned classification for these four runs.
3. Confirm whether any GitHub Actions service-side issue affected dispatch, scheduling, or execution consistency.
4. Provide a support case reference and recommended remediation for future exact-SHA validation runs.

## Reporting and validation policy

- Routine status reports must say only that historical stale/orphaned Actions evidence is intentionally omitted from the report and preserved in this escalation record. Do not reproduce the run IDs or SHAs in routine reports.
- Never rerun, retry, cancel, or duplicate these four runs.
- Do not infer current code validity from any of these runs.
- Any future validation must be a separately authorized, single run against the exact intended SHA, and its full evidence must be inspected before another run is considered.
- Keep PR #150 draft. This record does not authorize merge, release, deployment, production changes, or migration execution.
