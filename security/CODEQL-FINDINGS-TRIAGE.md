# IROKA CodeQL findings triage

**Assessed source SHA:** `d076e795c57778547ceb2711fac43b416a47e22d`  
**Security workflow SHA:** `9f44b3042b973eff47b7a37153780295803f0608`  
**Evidence run:** [51212323132](https://github.com/akefadaka-git/iroka/actions/runs/51212323132) (attempt 1; completed successfully).  
**Retained evidence artifact:** [iroka-security-assurance-51212323132-d076e795c57778547ceb2711fac43b416a47e22d](https://github.com/akefadaka-git/iroka/actions/runs/51212323132/artifacts/17614268754), file `codeql/rust.sarif`. Artifact ID: `17614268754`.

The SARIF report contains nine CodeQL results:

- Eight `rust/hard-coded-cryptographic-value` results: seven fixed nonce strings in the `#[cfg(test)]` module of `crates/iroka-cognitive/src/consent_ledger.rs`, and one fixed nonce string in the `#[cfg(test)]` module of `crates/iroka-cognitive/src/consent.rs`.
- One `rust/cleartext-storage-database` result: a test password inside a test function in `crates/iroka-cognitive/src/postgres_emergency_stop.rs`.

**Disposition at the exact assessed source SHA:** the source context for all nine results is test-only. The nonce values are deterministic test fixtures, not runtime consent nonces. The password is used by a test, not a production database credential. The findings remain present in the SARIF report; no CodeQL rule, query, or finding was suppressed.

This is a source-context triage, not a zero-findings claim. Any newly introduced finding, especially one outside test-only code, requires fresh review and must not inherit this disposition automatically. The successful CodeQL workflow step confirms analysis and SARIF upload completed; it does not mean the SARIF report contains zero findings.
