# IROKA A2 Current-Main and G01 Reconciliation Addendum

**Record:** IROKA-A2-CURRENT-MAIN-RECON-003  
**Date:** 2026-11-29  
**Repository:** `akefadaka-git/iroka`  
**Mode:** Read-only reconciliation; no runtime changes  
**Current main commit:** `911e4e0dd75d0f51d5f4200666064217c54f1793`  
**Current main tree:** `8d1695475a9164543da5fb8340ab95706fef92b8`  
**Disposition:** G01 entry baseline established; A2 system-wide exit remains PARTIAL / NOT CLOSED.

## 1. Normative baseline and current-main authority

1. IROKA A1 Master Architecture v1.0.0 is Owner-ratified and VERIFIED-CLOSED for architecture/specification scope. Its recorded assessment baseline is `1aea1447eadf1d827d702fd6c4034fa058aac21e`; current main contains the ratified document (blob `ec4a790fa4f24a8bed180135eb02e789b92d0bdf`).
2. IGACMS v1.0.0 A2 D01–D14 is Owner-approved and VERIFIED-CLOSED. Its merged source head is recorded as `a709fc473b23494839417449e34bebf4cb8be77a`; current main contains the Owner-approved baseline (blob `cc5eed97c3091b7455ecdb9939108849db272aa1`).
3. Current main is the authoritative code starting point for new G01 work: `911e4e0dd75d0f51d5f4200666064217c54f1793`. The current tree is `8d1695475a9164543da5fb8340ab95706fef92b8`.
4. The current-main comparison from A2 report baseline `6b7004c897907f5ca40de58fee7222732fd7cde0` shows main is 2 commits ahead and 0 behind. Those commits add/update the read-only production preflight workflow; they do not authorize production mutation.
5. The existing A2 reconciliation PR #146 branch is `architecture/a2-implementation-contract-reconciliation`, head `348d95311f53c9e34581828c49b8daa8c88d04ce`. Against current main it is 1 commit ahead / 2 behind. Its tree adds the A2 reconciliation document but lacks `.github/workflows/iroka-production-readonly-preflight.yml`. The existing A2 report's canonical-main reference must therefore be refreshed before A2 can be declared current.

## 2. G01 ownership and current-main file baseline

The canonical Genome JSON identifies G01 as Identity, with the three core genes `identity-root`, `lineage`, and `compatibility`. It assigns the purpose: system identity, lineage, compatibility and credential binding. G01 identity does not imply G02 authority or G09 authorization.

Current-main normative and runtime files:

| File | Current-main blob SHA | Disposition |
|---|---|---|
| `crates/iroka-kernel/igacms/genome-v1.0.0.json` | `1a37cb6432528371b372afc80df623790f16bae5` | Canonical 12-chromosome / 36-gene Genome; G01 gene IDs retained |
| `crates/iroka-kernel/src/igacms.rs` | `1d78ab721cda512cd0bb68a3ec9f46fbf033828d` | Runtime Genome validation and constitutional invariants |
| `docs/architecture/G01-IDENTITY-CONTRACT.md` | `bb3786ba04b5163b39896d871a1447ec757759b7` | Normative G01 identity boundary |
| `docs/architecture/G01-CREDENTIAL-VERIFICATION.md` | `d64a33f360c23b737f1d3e775369d47219a26212` | Credential verification contract |
| `crates/iroka-kernel/src/identity.rs` | `36b4230be95e4f72f79e1d4b6b1b29e9062de051` | Existing identity primitives |
| `crates/iroka-kernel/src/identity_crypto.rs` | `1ae42e7439129af0d27148ccc9f8f0b11cd28575` | Current Ed25519 credential verification implementation |
| `crates/iroka-kernel/src/trust_lifecycle.rs` | `d6d1027e19442415e887b9e97dffaf8a59f60899` | Current trust lifecycle implementation |
| `crates/iroka-kernel/src/security_store.rs` | `bc989b99fc923aa0320ba5d072db6060fae72f40` | Current security persistence implementation |
| `crates/iroka-kernel/src/lib.rs` | `ea24c0c0cc03ee417d539ad96235ba9114dae61f` | Current module/export surface |

The following candidate runtime files are absent from current main: `g01_identity_root.rs`, `g01_lineage.rs`, `g01_compatibility.rs`, and `g01_authority_registry.rs`. The 36-gene A2 input/output schema set is also not present on current main at `crates/iroka-kernel/igacms/schemas/genes/`; it exists on the stacked A2/A3 candidate line described below. These are adoption gaps, not evidence that G01 has no existing identity or credential code.

## 3. A2 gene-contract dependency line

### PR #85 — 53 collection-item contract amendment

- Base: `main` at `1a6f30cc3e64b8551f8e725c4cad8fcc3fa2c472`.
- Head: `architecture/genesis-gene-contract-amendment-proposal` at `f1f5c505dbb9e896d150f5ecc141b5fdf9764d1e`.
- Exact tree: `a346da316c79c80ec7b7c227c9f783c58db56c77`.
- Current-main tree comparison: 84 added, 1 modified, 4 current-main files absent.
- Rust run #44102364112 PASS on exact head `f1f5c505dbb9e896d150f5ecc141b5fdf9764d1e`.
- GENESIS schema run #44102364097 PASS on merge commit `583b21cacd19cc51bb83d92abd7183edc4a9a9f7` (base/head combined tree), not on the branch head alone.
- Scope includes 36 gene input/output schemas (72 schemas), 53 collection-item contracts, 208 negative item vectors and semantic integration checks.
- PR remains draft/open/unmerged.

### PR #86 — Owner-approved character constitution and A2 gene overlays

- Base: PR #85 branch at `f1f5c505dbb9e896d150f5ecc141b5fdf9764d1e`.
- Head: `architecture/a2-character-gene-contracts-v2` at `d2d2a8d80a6a19dca3a910af71ad478c70cbf7b6`.
- Exact tree: `a2c2e8672c0a80cc03a0d66cb82c7083c3f6bf4c`.
- Current-main tree comparison: 9 added, 1 modified, 4 current-main files absent.
- Run #44103990790 PASS on merge commit `478193b13c1e16266e6cadc439160d273dfd9431`, which combines PR #85 base with PR #86 head. The log explicitly checked out that merge commit; it did not check out head `d2d2a8d...` alone.
- The merged-tree run resolved 72/72 schema references, validated the character A2 overlay, validated the 53 collection-item contracts, executed 208 negative item vectors and 67 semantic integration assertions. PR #86 also records 72 positive/72 negative schema fixtures, 565 generated invalid-input mutations rejected, and 36 semantic-review records VERIFIED_CLOSED.
- PR remains draft/open/unmerged. This is a stacked, dependent A2 contract line; PR #86 cannot be treated as an independent head-only schema baseline.

### PR #87 — A3 character-gene implementation baseline

- Base recorded by PR: A2 branch at `5916cab5d56162e7b666c5d67def6e2e2b5df806`.
- Current A2 branch head is now `d2d2a8d80a6a19dca3a910af71ad478c70cbf7b6`; PR #87 has not refreshed its recorded base to that newer head.
- Current implementation head: `1169be55c2025f47b960d0cb1bf018372e633c65`; tree `ea0c5f51d8c8aa975e33546f02c2364c3944d39e`.
- Current-main tree comparison: 91 added, 6 modified, 4 current-main files absent.
- The cited run #43902351760 tested older head `0d630178807ceabc3e189a5d935395020b2da349`, not current head `1169be55...`. Current PR head is therefore NOT VERIFIED at exact SHA.
- This branch includes the 72 gene IO schemas and genome-wide A3 work, including G12 amendments; it is not a G01-only change set. Preserve it as a source candidate, not as the authoritative current-main implementation baseline.

## 4. G01 A3 candidate reconciliation

| Candidate | Head SHA | Exact-head run | Result | Scope / disposition |
|---|---|---|---|---|
| PR #122 identity-root | `3802690359f5cbe6215e5ae6643ec77612fad734` | #44242558076 | PASS | G01 identity-root candidate; based on stale A3 genome branch |
| PR #125 lineage | `c1948ab736189b8a67bc0b8a1805909fe27a001c` | #44242792688 | PASS | G01 lineage candidate; verification branch; based on stale A3 genome branch |
| PR #124 compatibility | `2df8c7ef18e49fcd695530045317cdcaee221937` | #44242657541 | PASS | G01 compatibility candidate; based on stale A3 genome branch |
| PR #126 production authority registries | `ad612d9fda8cd2be8c5b5d89d103f2570a1625aa` | #44254408239 | FAIL | Authority registry/root candidate; dependency advisory failed; SBOM skipped |
| PR #50 tenant reconciliation | `3928255a0b2e70259f60ce5b093e65be2d8ca589` | Separate stacked evidence | Not used as standalone G01 pass | G01 root provisioning + tenant/reviewer proof; depends on G02 owner authority |
| PR #51/#52 and BRAIN integration | `10aca6e4fc5ed3a85d7218d6473f72f0c155d154`; `47edea227fdf1dc7b6ac1667b7e7f9cbb5b4cf39`; `0968221b55563a9aacbec4fa499fdac7679e9915` | Separate stacked evidence | Not used as standalone G01 pass | G05/G01/G02/G11 integration; preserve for later dependency conformance |

The exact-head logs for #122, #124 and #125 show the tested checkout SHA exactly matches the listed head SHA. Their passing tests establish bounded gene candidate behavior only; they do not establish compatibility with current main.

### Exact blob conflicts / porting requirements

| Path | Current main blob | A3 genome base / PR #122/#124/#125 blob | PR #126 blob | Reconciliation |
|---|---|---|---|---|
| `identity.rs` | `36b4230be95e4f72f79e1d4b6b1b29e9062de051` | Same | Same | No blob divergence |
| `identity_crypto.rs` | `1ae42e7439129af0d27148ccc9f8f0b11cd28575` | `82a4339c82f33a2cba03485d0b8fc66cd49169c2` | `834b29768f5287cd20b72910d1cc9321dd1adcc0` | Current main must be the port target; preserve its newer verifier behavior |
| `security_store.rs` | `bc989b99fc923aa0320ba5d072db6060fae72f40` | `0049c2e9448b316a04398c832c3203518b3b1ee4` | `c7e68a257be39c7d0f5493e0660eddd91cd92470` | Current main differs; port checkpoint/revocation behavior narrowly and re-test |
| `trust_lifecycle.rs` | `d6d1027e19442415e887b9e97dffaf8a59f60899` | `b1f8f7fe46a812aef870541d8ff4dee105d989bb` | Same old blob | Candidate branch is stale; do not overwrite current main |
| `lib.rs` | `ea24c0c0cc03ee417d539ad96235ba9114dae61f` | PR #122 `978293270251997a31f56394918e636b9c6b5f2b`; #125 `60c77402cfede8ccfb131ebbc0d9a9cb17dd14b0`; #124 `8ec69abced7de6780eb1debc932474dff251eb0c` | `7a748a75fe5914f5ee47cb26a3550b2270b543b8` | Four distinct candidate versions; reconcile exports against current main, never wholesale replace |
| `g01_identity_root.rs` | Absent | PR #122 `c48c4e4fbc91a7994989383f434eab55ec0b84cd` | PR #126 `b432a8be6736a3b335e1b889ba2b07ce28a93b86` | Two distinct root implementations; compare semantics before selecting |
| `g01_lineage.rs` | Absent | PR #125 `3862e53c98c5471878403b0ef0d2ebfc1a9668d7` | Absent | Port candidate and revalidate |
| `g01_compatibility.rs` | Absent | PR #124 `06f82d041ea11d54d43b2b563cf93833b43063d4` | Absent | Port candidate and revalidate |
| `g01_authority_registry.rs` | Absent | Absent | PR #126 `14c4700e5777b6671da1db1331ca5d9181e31a3e` | Port only after audit remediation and adapter review |
| `G01-IDENTITY-CONTRACT.md` | `bb3786ba04b5163b39896d871a1447ec757759b7` | Same across inspected candidates | Same | Normative contract unchanged |
| `G01-CREDENTIAL-VERIFICATION.md` | `d64a33f360c23b737f1d3e775369d47219a26212` | Same across inspected candidates | Same | Normative contract unchanged |

PR #126 run #44254408239 completed FAILURE. Formatting, compilation, production-feature safeguard, complete unit/contract tests, A3 schema audit and Clippy passed. `cargo audit --deny warnings` failed on `libsqlite3-sys 0.30.1`, advisory `RUSTSEC-2026-0459` (CVE-2026-119375); patched version is >=0.39.0. CycloneDX SBOM generation/upload was skipped. The PR description's "pending" wording is stale relative to this terminal run. SEC-01 and SEC-03 are still PARTIAL; production witness, coordinated rollback drill, concrete verifier/key resolver and cryptographic adversarial tests remain open.

## 5. Exact tree snapshot inventory

The following 22 directly relevant branch heads were resolved through their commit objects to their actual tree SHAs, then compared file-by-file against current-main tree `8d169547...`. Every recursive tree was non-truncated. Counts are added / modified / current-main files absent from that branch snapshot.

| Branch | Head SHA | Tree SHA | A / M / D |
|---|---|---|---:|
| `architecture/a2-implementation-contract-reconciliation` | `348d95311f53c9e34581828c49b8daa8c88d04ce` | `322cdaab9b9aa9514672815075f4ea540d76c8b9` | 1 / 0 / 1 |
| `architecture/a2-character-gene-contracts-v2` | `d2d2a8d80a6a19dca3a910af71ad478c70cbf7b6` | `a2c2e8672c0a80cc03a0d66cb82c7083c3f6bf4c` | 9 / 1 / 4 |
| `architecture/genesis-gene-contract-amendment-proposal` | `f1f5c505dbb9e896d150f5ecc141b5fdf9764d1e` | `a346da316c79c80ec7b7c227c9f783c58db56c77` | 84 / 1 / 4 |
| `architecture/a2-innia-neural-reconciliation` | `e0d25d9e0cc40998da153f60de33e0f3f0fa2bbf` | `02e88c69e2e45085b50f210c373389cbb318f7c2` | 2 / 0 / 2 |
| `architecture/g05-g01-g02-g11-integration-contracts` | `0e8009bee94b321211636656448837a0636232fd` | `b2e0d1cf87987f5ae019513afdaac601ef6073d9` | 2 / 1 / 4 |
| `implementation/a3-character-genome-v1` | `1169be55c2025f47b960d0cb1bf018372e633c65` | `ea0c5f51d8c8aa975e33546f02c2364c3944d39e` | 91 / 6 / 4 |
| `implementation/a3-1-g01-identity` | `43f664df3c613abd482139fc582ad56757b9769d` | `9e9beca4c8134963e4fb658dc34ff208c3aa9f7e` | 92 / 6 / 4 |
| `implementation/a3-1-1-g01-identity-root` | `3802690359f5cbe6215e5ae6643ec77612fad734` | `5204ad8f51532b9eebe61ec0e32917b150b66e0d` | 96 / 6 / 4 |
| `implementation/a3-1-2-g01-lineage` | `1f3f856e1b3c929a600d4554434713a237980a15` | `94ab1f16a9f7f6f14b2a1bade0a99ba724cecf5f` | 92 / 6 / 4 |
| `implementation/a3-1-3-g01-compatibility` | `2df8c7ef18e49fcd695530045317cdcaee221937` | `8b943ab797cbf9c0e88f18f50a8a2985ff09a192` | 96 / 6 / 4 |
| `verification/a3-1-2-g01-lineage-exact-head` | `c1948ab736189b8a67bc0b8a1805909fe27a001c` | `8dd9fee6df898b944ff9f46fdb32c7148acbb220` | 96 / 6 / 4 |
| `implementation/a3-1-production-authority-registries` | `ad612d9fda8cd2be8c5b5d89d103f2570a1625aa` | `f7cc6e7de725f8e9b8c354e9f796a7f3a4158612` | 105 / 6 / 4 |
| `implementation/a3-g01-identity-root` | `421070671fda20ea5f688e0a68034bbb4e572e14` | `24addd0bc8d20cb7634c76caa32c11e3a1867d8f` | 101 / 6 / 4 |
| `feat/a3-8-g01-tenant-reconciliation` | `3928255a0b2e70259f60ce5b093e65be2d8ca589` | `597b71b78528a948f7fac4a77264eb74ef001784` | 24 / 7 / 4 |
| `feat/a3-8-g02-owner-organization-authority` | `31dd1cff9ab48c7ecedb941e920281f5e1924051` | `69d60077a0c9dbe81b02a2c85623404da32becd8` | 14 / 2 / 4 |
| `feat/a3-8-g05-verified-reviewer-integration` | `10aca6e4fc5ed3a85d7218d6473f72f0c155d154` | `7c45b6444b437f127f53bca0a83fd9a5033d9aa5` | 15 / 10 / 4 |
| `feat/g05-g01-reviewer-proof-integration` | `47edea227fdf1dc7b6ac1667b7e7f9cbb5b4cf39` | `c554c042ca6779d07cbe75d8e8a0b858d082b94a` | 30 / 8 / 4 |
| `feat/brain-a3-g05-g01-g02-g11-integration` | `0968221b55563a9aacbec4fa499fdac7679e9915` | `48a598b80aa1c2fac59bfa617163f3a01e440293` | 15 / 12 / 4 |
| `ci/g05-g01-g02-g11-e2e-verify` | `1a817ca9b3d5e99b524e43b245a2d3a5c135d438` | `84168298ca80a029cbb2632ca3e054ef6cb30877` | 25 / 8 / 4 |
| `security/g01-trust-lifecycle-g02-owner-approval` | `710b36a506d3277c7b307a01522629db43b4698f` | `ec19478f1896b62d4a8e792a1926fd87d09325c4` | 0 / 10 / 40 |
| `feat/a3-security-workstreams` | `86a96cd4bf6abf0eaea6b87917a94d6819fb9566` | `c3017e941b3a92fd0b5b85cbe73fa175a803fce6` | 107 / 10 / 4 |
| `feat/a3-shared-evidence-contracts` | `d79c87418bf65dd1e66ecfa6560aeab504b45dea` | `673f4856faa7332e3fa00cd8d0708fbe4570f312` | 85 / 1 / 4 |

The repeated 4-file absence on the stale implementation families is not a deletion instruction. Those current-main files are:
- `.github/workflows/iroka-production-readonly-preflight.yml`
- `docs/architecture/IROKA-A1-MASTER-BASELINE-AND-CLOSURE-REGISTER-v1.0.0.md`
- `docs/architecture/IROKA-OWNER-DIRECTION-2026-11-17-PREDEPLOYMENT-INDEPENDENT-ASSESSMENT.md`
- `docs/governance/OWNER-DIRECTIVE-2026-11-17-INDEPENDENT-REVIEW-GATE.md`

Do not merge/rebase/retarget these candidate branches as a shortcut. Their common A3 genome base is stale and carries many cross-chromosome files. The security branch is older still (40 current-main paths absent). The G05/G01/G02/G11 branches are integration candidates, not independent G01 implementations.

## 6. G01 starting baseline and next implementation gate

**Authoritative G01 starting baseline:**
- Normative ownership: Owner-ratified IROKA A1 Master + Owner-approved IGACMS v1.0.0 A2.
- Character/gene semantic overlay: PR #86 A2 candidate, with its required PR #85 base and combined-tree verification; preserve exact refs and do not represent it as merged.
- Code baseline: current `main` SHA `911e4e0dd75d0f51d5f4200666064217c54f1793`.
- Existing G01 runtime baseline blobs: `identity.rs` `36b4230b...`, `identity_crypto.rs` `1ae42e74...`, `trust_lifecycle.rs` `d6d1027e...`, `security_store.rs` `bc989b99...`, `lib.rs` `ea24c0c0...`.
- G01 implementation scope, in order: identity-root → lineage → compatibility → production authority/key-registry adapters and revocation → exact G01 conformance and cross-domain G02/G05/G11 contract tests. Keep G01 identity separate from G02 authority, G07 agent identity and G09 execution.
- Port only the three verified gene candidates after reconciling their changed shared files against current main. PR #126's authority-registry work is not accepted until its dependency advisory failure is fixed and exact-head rerun passes.

**No implementation commit is made by this A2 addendum.** A3 may proceed only on a clean current-main starting point; none of the existing G01 candidate branches is both current-main-based and G01-only. A new branch is not created by this record.

## 7. Remaining A2 disposition

A2 is **NOT CLOSED**. This addendum closes the read-only G01-related branch/tree reconciliation for the 22 listed refs only. Remaining system-level A2 blockers include:
- the stacked PR #85/#86 A2 contract line is still draft/unmerged and must be reconciled with current main without losing the four current-main files;
- PR #87's A3 current head is not exact-SHA verified and is based on a stale A2 head;
- G02 canonical organization/tenant authority source and integrated G02/G05/G11/G09 composition remain unresolved;
- PR #84 PostgreSQL ingress failure and PR #83 missing exact-head verification remain open;
- G08 trusted-time Owner decisions and coordinator API gap remain open;
- INNIA A1/A2, Android A2 and OS/INL/VYRAQON evidence gates remain separate and incomplete.

No merge, branch rewrite, deployment, production key provisioning, production migration or runtime activation was performed.
