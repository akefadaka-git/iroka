# IROKA Gitleaks finding triage

**Assessed source SHA:** `a47072088e443f873a175492571cf3493c33654a`  
**Evidence source:** run 51191491591, redacted Gitleaks JSON, Gitleaks 8.24.2.  
**Disposition:** narrow, fingerprint-specific suppressions only. Any new fingerprint remains blocking.

## Private-key rule — 3 findings

The three detections are PEM private-key constants in `crates/iroka-cognitive/src/postgres_emergency_stop.rs`, inside the TLS probe-server test module. The surrounding test code names them as test certificates/keys and uses them only to exercise TLS trust-chain and hostname verification behavior. They are generated test identities, not application configuration, production service credentials, or Owner signing keys.

The keys are nevertheless real private-key material and are present in public Git history. Their only safe disposition is **test-fixture-only; permanently prohibited from production or reuse**. They must never be used to protect production data, sign releases, authenticate a deployed service, or derive Owner trust. No production credential revocation is inferred from these findings. The fingerprint allowlist is limited to the three exact historical findings; a changed line, commit, file, or key will be reported.

## Generic API key rule — 7 findings

All seven detections are lexical false positives, confirmed from their recorded file/line and commit contexts:

- `docs/operations/G01-OFFLINE-ROOT-GENERATION.md`: cryptographic algorithm prose describing ChaCha20-Poly1305 authenticated encryption; no key value.
- `crates/iroka-g05-memory/migrations/postgres/0003_g02_owner_key_registry.sql`: SQL identifiers naming the owner-key registry; no credential.
- `crates/iroka-g05-memory/src/g02_postgres.rs` (two historical fingerprints): SQL table/column identifiers for owner-key registry data; no credential.
- `docs/architecture/IROKA-A1-MASTER-BASELINE-AND-CLOSURE-REGISTER-v1.0.0.md` (two historical fingerprints): the phrase “auth context” and an adjacent documentation token; no authentication secret.
- `docs/integrations/TALORA-IROKA-A2-COMPONENT-RECONCILIATION-ASSESSMENT-v0.1.0.md`: a Cargo manifest blob identifier, not a credential.

These seven exact fingerprints are allowlisted. No broad path, regex, rule, or directory suppression is used.

## Gate semantics

The Gitleaks command scans the full Git history of the checked-out target. The checked-in `.gitleaks.toml` contains only the ten reviewed fingerprints from the prior evidence bundle. A new finding fails the gate and is retained in a redacted report. This file is a technical triage record, not a claim that arbitrary historical secret exposure is harmless.
