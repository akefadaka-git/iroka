# IROKA CodeQL findings triage

**Assessed source SHA:** `92b99b9565ed2fa7ccf98e5fee3b3fcd16c0c492`  
**Workflow SHA:** `8d773b9c1db7fce6209d7737f78699a0602308dc`  
**Evidence source:** [security assurance run 51206450595](https://github.com/akefadaka-git/iroka/actions/runs/51206450595), retained artifact `iroka-security-assurance-51206450595-92b99b9565ed2fa7ccf98e5fee3b3fcd16c0c492`, `codeql/rust.sarif`.

The SARIF report for the assessed source contains nine findings:

- Eight `rust/hard-coded-cryptographic-value` results point to fixed nonce strings in `#[cfg(test)]` consent-ledger and consent-verifier tests. They are deterministic test vectors used to test replay rejection and ledger persistence. They are not runtime-generated consent nonces and must not be copied into production requests.
- One `rust/cleartext-storage-database` result points to the literal test-only password used when a test creates a restricted temporary PostgreSQL role in the PostgreSQL emergency-stop test module. It is not a production database credential.

**Disposition:** all nine findings are test-only fixtures based on the inspected source context at the exact assessed SHA. They are retained in the run's SARIF artifact and explicitly documented here; no CodeQL query, rule, or finding is suppressed. A future finding in non-test code remains a review blocker. This triage does not replace review of any newly introduced CodeQL result.
