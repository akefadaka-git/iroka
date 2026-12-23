# PostgreSQL security-store integration tests

## Purpose

The PostgreSQL adapter must preserve the `SecurityStore` contract under real
PostgreSQL transaction and concurrency semantics. SQLite tests remain mandatory;
they are not a substitute for these database-backed tests.

## CI database

The `rust-kernel` GitHub Actions verification job provisions a disposable
PostgreSQL 16 service for the lifetime of that job. It exposes:

- `IROKA_TEST_DATABASE_URL`: connection URL for the isolated CI database.
- Host: `localhost`, port: `5432`.
- Database/user: `iroka_test`.
- Password: `iroka_test` (ephemeral CI-only value; never a production secret).

The job waits for `pg_isready` before running Rust checks. The database is
destroyed with the runner. Do not add production database URLs, repository
secrets, deployment credentials, or persistent database services to this job.

## Test isolation requirements

PostgreSQL integration tests must:

1. Read the connection URL from `IROKA_TEST_DATABASE_URL`; never silently
   fall back to a developer or production database.
2. Create a unique schema for each test (or an equivalently isolated database
   namespace), apply the adapter schema within that namespace, and clean it up
   after the test. Test isolation must hold when Rust tests execute in parallel.
3. Open multiple independent PostgreSQL connections for concurrency tests.
   Do not use an in-process mutex as a substitute for database locking.
4. Exercise atomic trust-version advancement, same-version idempotency and
   conflict, rollback rejection, single-use approval consumption, and the
   race between revocation and approval consumption.
5. Verify transaction rollback and fail-closed error mapping on database
   failures, and verify that committed state is visible from a fresh connection.
6. Avoid assumptions about SQLite-specific SQL, locking, or error codes.

Concurrency assertions must permit only contract-valid serial outcomes. In
particular, a signing-key revocation racing approval consumption must either
commit first and reject consumption, or commit after a successful consumption;
it must never produce partial state or two successful consumptions.

## Local execution

Start a disposable PostgreSQL 16 instance, create a dedicated test database and
user, then export `IROKA_TEST_DATABASE_URL` to point only at that database.
Never point this variable at production or a shared operational database.

The PostgreSQL test target and its exact Cargo invocation will be added with
the adapter and integration-test harness. Until that target exists, the current
workflow provisions the database but does not claim that PostgreSQL adapter
tests have passed. The existing complete workspace test suite remains active.
