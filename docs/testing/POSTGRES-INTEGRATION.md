# PostgreSQL security-store integration tests

## Purpose

The PostgreSQL adapter must preserve the `SecurityStore` contract under real
PostgreSQL transaction, privilege, TLS and concurrency semantics. SQLite tests
remain mandatory; they are not a substitute for these database-backed tests.

## Provisioning and runtime boundary

Schema provisioning is a migration/owner operation:

`PostgresSecurityStore::initialize_schema(database_url, schema, ca_certificate)`

It requires a verified TLS connection and is the only adapter entry point that
creates the schema or its tables.

Application runtime connections use:

`PostgresSecurityStore::connect_with_schema(database_url, schema, ca_certificate)`

Runtime connect performs no DDL. It requires an existing schema and all
expected tables, requires schema USAGE, and rejects schema CREATE and database
TEMP privileges. The connection sets a single validated schema as its
search_path; it does not add public as a fallback. The runtime role must not
own the schema and must have only the DML privileges needed by the adapter.
The database administrator must revoke TEMP from PUBLIC and must not grant it
back to the runtime role. This prevents temporary relation shadowing of
unqualified security-store table names.

Use separate credentials for schema initialization and application runtime.
Never run the initializer using the long-lived application role.

## TLS requirements

Every adapter connection requires a CA certificate path. The client:

- Requires PostgreSQL TLS; there is no NoTls or plaintext fallback.
- Validates the server certificate chain against the explicitly supplied CA.
- Verifies the certificate hostname/SAN against the configured database host.
- Sends SNI and requires TLS 1.2 or newer.
- Fails closed for missing CA configuration, untrusted CA, hostname mismatch,
  expired certificates, plaintext-only servers and TLS handshake errors.
- Does not log database URLs, passwords, private keys or certificate contents.

Certificate rotation should issue a new server certificate from a CA already
trusted by the client, or distribute the replacement CA through the approved
trust-configuration process before switching the server certificate. Do not
disable hostname verification during rotation.

## CI database

The Rust kernel workflow creates an ephemeral PostgreSQL 16 container with TLS
enabled and a generated test CA/server certificate. It creates a separate
`iroka_runtime` role, revokes database TEMP from PUBLIC, and gives the runtime
role only CONNECT plus per-test schema USAGE and table DML grants.

CI environment:

- `IROKA_TEST_ADMIN_DATABASE_URL`: disposable migration/owner role.
- `IROKA_TEST_DATABASE_URL`: disposable least-privilege runtime role.
- `IROKA_TEST_CA_CERT`: trusted test CA certificate.
- `IROKA_TEST_UNTRUSTED_CA_CERT`: independent CA used for negative tests.

All values are CI-only. Never put production database URLs, passwords,
deployment credentials or private keys into this workflow.

## Test isolation and acceptance coverage

PostgreSQL integration tests must:

1. Initialize a unique schema through the migration connection.
2. Grant runtime schema USAGE and only the table DML privileges required.
3. Connect through the runtime role using verified TLS.
4. Open independent PostgreSQL connections for concurrency tests.
5. Confirm runtime cannot create schemas, tables or temporary objects.
6. Confirm selected-schema isolation and that public/search_path objects cannot
   shadow security-store relations.
7. Exercise trust-version atomicity, approval single-use, signer-revocation
   serialization, command replay namespace isolation and digest conflicts.
8. Verify transaction rollback and fail-closed error mapping.
9. Verify trusted TLS succeeds and untrusted CA, hostname mismatch and missing
   trust configuration fail.
10. Clean up the unique schema after each test, including when tests run in
    parallel.

Concurrency assertions permit only valid serial outcomes. A signing-key
revocation racing approval consumption must either commit first and reject
consumption, or commit after a successful consumption; it must never produce
partial state or two successful consumptions.

## Local execution

Start a disposable PostgreSQL 16 instance with TLS enabled and create a test
CA/server certificate whose SAN matches the hostname in both connection URLs.
Create separate migration and runtime roles. Revoke database TEMP from PUBLIC,
then create a runtime role with no schema CREATE privilege. Export the four CI
variables above using only disposable local credentials and run:

```sh
cargo fmt --all -- --check
cargo check --workspace --all-targets
cargo test --workspace --all-targets
cargo test -p iroka-kernel --features postgres-integration --test postgres_security_store
cargo clippy --workspace --all-targets --all-features -- -D warnings -A clippy::pedantic
```

Never point these variables at production or a shared operational database.


## P2 G01 extension

The P2 adapter extends the shared-store contract with three state classes that
are mandatory for current IROKA Kernel behavior:

- `reviewer_proof_consumptions`: unique by issuer, credential ID and proof ID;
  the proof digest is exactly 32 bytes.
- `tenant_memberships`: unique by subject and tenant ID; active state, positive
  monotonic version, update timestamp and originating signed command ID are
  persisted together.
- `authority_registry_checkpoints`: one monotonic revision/digest per P1 G01
  registry identifier (`identity_roots`, `identity_succession`,
  `compatibility`).

All three are created by the migration-only initializer and required by the
runtime adapter's schema preflight. Runtime connections do not perform DDL.

P2 acceptance additionally requires tests for reviewer-proof duplicate
consumption, tenant composite-key isolation and version rollback, and authority
checkpoint revision/digest monotonicity across independent PostgreSQL
connections. These tests must execute against the disposable PostgreSQL CI
service with the exact pull-request head SHA.
