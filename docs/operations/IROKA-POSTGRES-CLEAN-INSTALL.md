# IROKA PostgreSQL baseline and isolated clean-install procedure

## Scope and safety boundary

This procedure freezes the four existing PostgreSQL migrations for G05/G11 and G02, then applies them only to a separately created isolated Neon test branch.

It does not authorize or perform a production migration, production reset, production role grant, or production data change. The production database must remain untouched until a separate A5 authorization.

The migration runner intentionally requires all of the following:

- `IROKA_MIGRATION_TARGET=isolated-neon-test`
- a dedicated `IROKA_TEST_DATABASE_URL` secret
- an exact `IROKA_TEST_DATABASE_HOST` allowlist value
- an exact `IROKA_TEST_DATABASE_NAME`
- a direct Neon endpoint (no `-pooler.` hostname)
- `sslmode=verify-full`
- a dedicated migration login on the isolated branch with `LOGIN`, `CREATEROLE`, `NOSUPERUSER`, `NOCREATEDB`, and `NOBYPASSRLS` (the runner verifies all five flags before DDL)

The workflow never references the production database secret. The exact-host check binds the URL to the configured test endpoint; it does not independently discover Neon branch identity. Set the host only after verifying the branch name and branch ID in Neon Console.

## Frozen migration baseline

The frozen source is the existing PR #82 head branch:

`feat/g02-owner-signed-commands-checkpoint-http-a3`

Baseline parent/head at initial reconciliation:

`55efea9b45408f79f44368f07b676a94b288ea5d`

The following Git blob SHA-1 identifiers are pinned in
`crates/iroka-g05-memory/migrations/postgres/MANIFEST.git-blob-sha1`:

| Version | File | Git blob SHA-1 |
|---|---|---|
| 0001 | `0001_shared_g05_g11.sql` | `6120de29d0a0e498a8c18c8513563863b41df214` |
| 0002 | `0002_g02_authority.sql` | `c6d492d8b0f006265d2ccd109a8dc871096bc586` |
| 0003 | `0003_g02_owner_key_registry.sql` | `97ee7440123b1beac5b6fc1d3b252c367b0a84ac` |
| 0004 | `0004_g05_episodic_consent.sql` | `6fb0301b2156b145f63d44791a3bb1a9a588a216` |

These are Git object IDs for the exact file contents, not SHA-256 digests. The runner verifies the four files with `git hash-object` before opening a database connection.

Dependency order:

1. 0001 creates G05 shared memory/outbox and G11 audit/checkpoint structures.
2. 0002 creates G02 command, policy, membership, revocation and authority-outbox structures.
3. 0003 adds the Owner-key registry, revocation history, the two NOLOGIN runtime roles, and G02 writer grants.
4. 0004 adds episodic consent and the G05 runtime grants.

## Ledger and runner behavior

The runner is `scripts/postgres-migrate-isolated-neon.sh`.

It:

1. Validates the isolated-target marker, direct endpoint, exact hostname, database name, TLS mode and full source SHA; it also connects read-only first and checks the actual database identity.
2. Verifies the manifest and each migration Git blob ID.
3. Acquires a session-scoped PostgreSQL advisory lock (key 77305110) to serialize the whole baseline, including the interval between each migration commit and its ledger insert.
4. If no ledger exists, refuses to bootstrap when the `public` schema already contains relation objects; this prevents silently treating a non-empty database as a clean install.
5. Creates `public.iroka_migration_ledger` owned by the migration login, if absent.
6. Rejects a ledger owned by another role, an unexpected ledger column layout, a version/name mismatch or a checksum mismatch.
7. Applies migrations in order and records each committed migration with its exact Git blob ID and source commit.
8. Verifies all 17 expected application tables and both NOLOGIN runtime roles.
9. Prints the four ledger rows as the installation evidence.

Each migration already owns its own transaction. The runner records the ledger row immediately after the migration commits, on the same locked connection. If the process stops after a migration commits but before its ledger row is inserted, rerunning is safe only because these four migrations are currently written to tolerate the expected re-application patterns (IF NOT EXISTS, guarded role creation, and replaceable triggers). Any migration that is not safely repeatable must be redesigned before adding it to this runner.

The ledger records the Git blob SHA-1 and source commit. It is an operational migration record, not a cryptographic audit ledger. Production-grade tamper evidence and backup retention remain separate requirements.

## Isolated Neon branch setup

1. In Neon Console, open project `Iroka`.
2. Create a new branch from `production`, named for example `iroka-schema-rebuild-test`. Do not modify the parent production branch.
3. Select the new branch and database `neondb`.
4. Create or select a dedicated migration login on that test branch. It must be a non-superuser with `CREATEROLE`, because migration 0003 creates the G05 and G02 NOLOGIN roles. Do not use a production credential.
5. Generate a direct connection string with `sslmode=verify-full`.
6. In GitHub repository settings, create secret `IROKA_TEST_DATABASE_URL` using that test-branch URL.
7. Add repository variables:
   - `IROKA_TEST_DATABASE_HOST`: exact hostname from the test-branch URL, without a port.
   - `IROKA_TEST_DATABASE_NAME`: `neondb`.
   - `IROKA_TEST_BRANCH_READY`: `true` only after the isolated branch and secret/variables are verified.
8. Never put a production URL in the test secret or use the production host as the test-host variable.

## Trigger and evidence

The workflow is `.github/workflows/postgres-migration-isolated-neon.yml`. It checks out the exact event SHA and runs only when `IROKA_TEST_BRANCH_READY=true`.

It has a push trigger limited to the existing PR #82 branch and the migration/runner paths. After the test branch and GitHub configuration are ready, a subsequent commit to the existing PR branch will trigger the isolated run. The workflow_dispatch trigger is retained for future use once the workflow is available on the repository default branch; do not merge this PR merely to make the dispatch button available.

Required evidence from the run:

- workflow run ID and exact checked-out SHA
- four ledger rows with the expected migration names and Git blob IDs
- all 17 required tables present
- both runtime roles exist with NOLOGIN
- successful completion of the script and no secret values in logs

The clean-install test is not complete until these results are captured from the isolated Neon branch. This source preparation does not claim that the migrations have been applied or that the runner has passed a live database test.

## Known gates after the clean-install test

- Inspect every table, index, constraint, trigger and function against the migration source.
- Verify exact grants and prove the G05 runtime cannot write G02 authority tables.
- Verify G02 writer cannot modify append-only command, policy or Owner-key history.
- Verify login-to-NOLOGIN role memberships using the actual application service-login names.
- Exercise concurrent bootstrap, repeat execution, interrupted-run recovery and checksum mismatch rejection.
- Verify trusted-clock provider and pinned production trust-root provisioning separately.
- Perform a backup/restore drill on the isolated branch.
- Keep production A5 blocked until a separate deployment decision is authorized.
