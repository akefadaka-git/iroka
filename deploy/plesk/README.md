# IROKA W1 — Plesk shared-host deployment

This is the canonical no-SSH deployment handoff for iroka.maalearna.com.et. The target is the existing ARNA Plesk shared host, using its PHP 8.3.37 / MySQL 8.0.32 environment as the compatibility baseline. IROKA has its own site, document root, database, users and secrets. **Do not modify ARNA or reuse any ARNA production resource.**

## Architecture

| Layer | Implementation | Hosting requirement |
|---|---|---|
| Frontend | Existing modular HTML/CSS/JS app | Plesk Git deployment |
| API | PHP 8.3 front controller using PDO MySQL | Plesk PHP-FPM; no daemon or SSH |
| Database | Dedicated IROKA MySQL 8.0.32 database | Plesk database manager |
| Schema | Idempotent PHP migration + migration ledger | Plesk Scheduled Tasks |
| Owner bootstrap | One-time CLI-only PHP script | Plesk Scheduled Tasks |
| Secrets | Private environment file and provider CA | Plesk File Manager outside httpdocs |

The API is routed internally by Apache rewrite rules. /v1/* and /health/* are handled by api/index.php; public frontend routes continue to use the SPA fallback. This design avoids Rust binaries, systemd, loopback listeners, Nginx reverse-proxy directives and shell commands on the shared host.

## Exact-SHA release branch

The branch deploy/plesk-site is generated from an exact source SHA only after PHP lint, MySQL 8.0.32 integration tests, least-privilege grant tests, frontend tests and package checks pass. The branch includes only the explicit allowlist in deploy/plesk/site-files.txt. Review its BUILD-MANIFEST.txt before pulling it in Plesk.

The build can be independently reproduced from a source checkout:

    bash deploy/plesk/build-site.sh /tmp/iroka-plesk-site <40-character-source-sha>
    find /tmp/iroka-plesk-site -type f -print | sort
    cat /tmp/iroka-plesk-site/BUILD-MANIFEST.txt

The public deployment branch includes API PHP and operator scripts because the host has no persistent service. It excludes credentials, .env files, CA certificates, grant SQL, tests, Rust source, and database backups. api/.htaccess, bin/.htaccess and migrations/.htaccess protect source/operator paths from direct HTTP access.

## Plesk setup — no SSH

1. Create the IROKA subdomain with a separate document root and PHP 8.3.37 handler. Keep all ARNA domains and vhosts unchanged.
2. Enable the IROKA SSL certificate, HTTPS redirect, Apache mod_rewrite, and .htaccess processing.
3. Create a dedicated IROKA MySQL database. Require exactly MySQL 8.0.32; other server versions are not validated by this release. Confirm the actual server version in Plesk/provider information.
4. Create two distinct database users: a migration/operator identity with DDL, SELECT and INSERT privileges limited to the dedicated IROKA database (no TRIGGER privilege is required), and an application runtime identity. Keep the migration account for schema changes and one-time Owner bootstrap; remove temporary credential files after use, not the database account. Do not reuse ARNA's database or account.
5. Obtain the provider's MySQL TLS hostname and trusted CA certificate. The runtime fails closed unless certificate verification succeeds and MySQL reports an active TLS cipher.
6. In Plesk Git, add the HTTPS remote https://github.com/akefadaka-git/iroka.git, select branch deploy/plesk-site, and set the deployment target to the IROKA document root. This is a public repository; no server SSH shell or Git-over-SSH setup is required. Use manual deployment first. Back up the current IROKA document root before publishing.
7. Pull and deploy. Confirm BUILD-MANIFEST.txt has the exact approved source SHA.
8. In File Manager, create <subscription-root>/private/iroka.env outside httpdocs. Populate it from deploy/api.env.example; replace all placeholders. Store the trusted CA outside httpdocs too and set DB_SSL_CA to its absolute path. Restrict file permissions to the IROKA subscription account.
9. Create <subscription-root>/private/iroka-migrator.env from deploy/api-migrator.env.example with the migration DB credentials and verified TLS settings. Use Plesk Scheduled Tasks to run httpdocs/bin/migrate.php once as the IROKA subscription account; the script reads that private file automatically. Inspect task output and verify the schema_migrations record. Do not run migrations from a web request.
10. Apply deploy/mysql-runtime-grants.sql through Plesk's database privilege interface or an authorized DB administrator. The runtime account must have only the table/column privileges shown. It must not have schema DDL, DELETE, global privileges or access to schema_migrations.
11. Test /health/live, /health/ready, unauthenticated /v1/me (JSON 401), sign-in, logout, forced password change, role restrictions and owner-scoped conversations. Confirm HTTPS cookie attributes.
12. Create <subscription-root>/private/iroka-bootstrap.env from deploy/api-bootstrap.env.example only after database and API readiness are confirmed. It contains the migration identity plus IROKA_BOOTSTRAP_ADMIN_EMAIL and IROKA_BOOTSTRAP_ADMIN_PASSWORD. Run httpdocs/bin/bootstrap-owner.php once via Plesk Scheduled Tasks. The password must be at least 14 characters. Remove the bootstrap file/task immediately after successful creation.
13. Confirm exactly one Owner exists, no bootstrap values remain, and normal account provisioning is performed from the Owner console.

If Plesk Scheduled Tasks cannot execute PHP CLI scripts on this plan, stop and ask the provider for an approved operator execution mechanism. Do not make migration or bootstrap scripts HTTP-accessible as a workaround.

## Database and migration semantics

migrations/0001_initial.php creates InnoDB tables, foreign keys, indexes and case-insensitive email uniqueness. Owner identity is stored in a singleton owner_identity table whose primary key/check constraint permits exactly one Owner. The migration identity alone can insert the singleton; the runtime identity receives SELECT only. The API derives the effective Owner role from this protected row, so the Owner cannot be promoted, demoted or reassigned through runtime user-role updates. bin/migrate.php applies sorted migrations and records successful completion in schema_migrations. The application runtime cannot read or alter that ledger.

MySQL DDL implicitly commits. A multi-statement DDL migration is not one transaction. The current schema migration uses idempotent CREATE TABLE IF NOT EXISTS operations so an interrupted run can be safely retried after inspection. InnoDB data changes inside the API are transactional. Back up the dedicated IROKA database before production schema application.

## Runtime configuration and TLS

Use deploy/api.env.example as the key reference. The actual private file must be outside the public document root, normally <subscription-root>/private/iroka.env.

Required runtime keys: IROKA_ENV, APP_TIMEZONE, PUBLIC_ORIGIN, DB_HOST, DB_PORT, DB_NAME, DB_USER, DB_PASSWORD, DB_SSL_CA. Use deploy/api-migrator.env.example and deploy/api-bootstrap.env.example for the separate operator files. SESSION_TTL_HOURS is optional and clamped to 1–24. Use a database hostname matching the trusted CA certificate; do not assume localhost if it does not match the certificate. Production PDO connections require CA validation, server certificate verification and a non-empty Ssl_cipher.

Never put a production password, CA, connection string or bootstrap variable in Git, the Plesk public document root, deployment logs or ChatGPT.

## Least-privilege runtime grants

The runtime account needs:
- users: SELECT/INSERT plus UPDATE only on password hash, first-login flag, updated timestamp, role and status;
- owner_identity: SELECT only; no INSERT, UPDATE or DELETE;
- sessions: SELECT/INSERT plus UPDATE only on revocation timestamp;
- conversations: SELECT/INSERT plus UPDATE only on updated timestamp;
- messages, audit_events, login_attempts: SELECT/INSERT;
- no access to schema_migrations.

No DELETE, CREATE, ALTER, DROP, INDEX, TRIGGER, global privilege or GRANT OPTION is required for the runtime account. Apply grants only to the dedicated IROKA database and the exact Plesk runtime account/host.

## Readiness and rollback

Do not treat a successful Git pull as production acceptance. Require exact-SHA package validation, PHP extension checks, MySQL TLS verification, migration-ledger confirmation, runtime-grant checks, JSON health responses, authentication tests, owner uniqueness, cookie checks and access-control tests.

Rollback only the IROKA document root to the prior IROKA package. Restore only the dedicated IROKA database from its own reviewed backup if necessary. Never alter ARNA resources during IROKA rollback.

W1 does not enable external model-provider execution. The API continues to disclose provider_not_configured until that separate capability is implemented and approved.
