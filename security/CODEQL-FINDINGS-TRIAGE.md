# IROKA CodeQL findings triage

**Assessed source SHA:** `a47072088e443f873a175492571cf3493c33654a`  
**Evidence source:** run 51191491591, `codeql/rust.sarif`.

The SARIF report contains nine findings:

- Eight `rust/hard-coded-cryptographic-value` results point to fixed nonce strings in `#[cfg(test)]` consent-ledger and consent-verifier tests. They are deterministic test vectors used to test replay rejection and ledger persistence. They are not runtime-generated consent nonces and must not be copied into production requests.
- One `rust/cleartext-storage-database` result points to the literal test-only password used when a test creates a restricted temporary PostgreSQL role in the PostgreSQL emergency-stop test module. It is not a production database credential.

**Disposition:** all nine findings are test-only fixtures based on the inspected source context. They are retained in SARIF and explicitly documented here; no CodeQL query, rule, or finding is suppressed. A future finding in non-test code remains a review blocker. This triage does not replace review of any newly introduced CodeQL result.
