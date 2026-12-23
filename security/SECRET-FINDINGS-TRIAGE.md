# IROKA Gitleaks finding triage

**Assessed source SHA:** `d076e795c57778547ceb2711fac43b416a47e22d`  
**Security workflow SHA:** `9f44b3042b973eff47b7a37153780295803f0608`  
**Evidence run:** [51212323132](https://github.com/akefadaka-git/iroka/actions/runs/51212323132) (attempt 1; completed successfully).  
**Retained evidence artifact:** [iroka-security-assurance-51212323132-d076e795c57778547ceb2711fac43b416a47e22d](https://github.com/akefadaka-git/iroka/actions/runs/51212323132/artifacts/17614268754), file `gitleaks-redacted.json`. Artifact ID: `17614268754`.

## Current scan result

Gitleaks 8.24.2 scanned the full checked-out Git history: 3,894 commits (approximately 12.61 MB). The job log reports `no leaks found`; the retained redacted report is an empty JSON array (`[]`). This means no new or unallowlisted finding was detected under the checked-in configuration. It does not mean the repository history contains no historical sensitive-looking material.

## Historical PEM private-key fixtures — 3 reviewed fingerprints

Three historical detections are PEM private-key constants in `crates/iroka-cognitive/src/postgres_emergency_stop.rs`, within the TLS probe-server test module. They are test identities used to exercise TLS trust-chain and hostname verification behavior.

These are real private-key material retained in public Git history. Their disposition is **test-fixture-only; permanently prohibited from production or reuse**. They must never be used to protect production data, sign releases, authenticate a deployed service, or derive Owner trust. No production credential revocation is inferred from these test fixtures. Their exact historical fingerprints remain narrowly allowlisted; they are not evidence that the underlying key material was erased or made safe for production.

## Generic API-key rule — 7 reviewed lexical false-positive fingerprints

The seven previously reviewed detections are lexical false positives in these contexts:

- `docs/operations/G01-OFFLINE-ROOT-GENERATION.md`: cryptographic algorithm prose describing ChaCha20-Poly1305 authenticated encryption; no key value.
- `crates/iroka-g05-memory/migrations/postgres/0003_g02_owner_key_registry.sql`: SQL identifiers naming the owner-key registry; no credential.
- `crates/iroka-g05-memory/src/g02_postgres.rs` (two historical fingerprints): SQL table/column identifiers for owner-key registry data; no credential.
- `docs/architecture/IROKA-A1-MASTER-BASELINE-AND-CLOSURE-REGISTER-v1.0.0.md` (two historical fingerprints): the phrase “auth context” and an adjacent documentation token; no authentication secret.
- `docs/integrations/TALORA-IROKA-A2-COMPONENT-RECONCILIATION-ASSESSMENT-v0.1.0.md`: a Cargo manifest blob identifier, not a credential.

## Gate and suppression semantics

The checked-in `.gitleaks.toml` contains ten fingerprint-specific reviewed allowlist entries (three PEM test-fixture findings and seven lexical false positives). No broad path, regex, rule, or directory suppression is used. A new or changed fingerprint remains reportable and blocking; the successful gate must not be interpreted as a blanket approval of historical secrets.

This reconciliation records the result of run 51212323132. It does not change that run, its SARIF or redacted JSON, the uploaded artifact, or the scan configuration used for that run.
