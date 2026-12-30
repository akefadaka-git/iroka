# IROKA W1 API — Plesk PHP 8.3 / MySQL

The production W1 API is a PHP 8.3 front controller using PDO MySQL. It is designed for the existing Plesk shared-hosting environment: PHP-FPM, Apache rewrite rules, a dedicated MySQL database and no SSH or persistent background process. It does not require Composer, Rust, systemd, Node.js or a daemon on the host.

## Preserved API contract

- Health: GET /health/live, GET /health/ready
- Identity: POST /v1/auth/login, POST /v1/auth/logout, GET /v1/me, POST /v1/auth/change-password
- Workspace: GET|POST /v1/conversations, GET|POST /v1/conversations/:id/messages
- Admin read: GET /v1/admin/overview, GET /v1/admin/users, GET /v1/admin/audit
- Owner-only writes: POST /v1/admin/users, PATCH /v1/admin/users/:id/role, PATCH /v1/admin/users/:id/status, POST /v1/admin/users/:id/sessions/revoke

Registration remains closed. The system has one Owner; the Owner provisions accounts and assigns only admin, user or auditor. Admins may inspect the operational console but cannot provision users or change roles/statuses. The Owner cannot be modified through the console.

Temporary account passwords must contain at least 14 characters and must be changed at first login. Sessions use random opaque tokens; only SHA-256 token digests are stored. Passwords use PHP Argon2id. Cookies are HttpOnly, SameSite=Strict and Secure in production. Mutating browser requests require an exact configured Origin. Failed sign-ins are throttled by a hashed email identifier; retain edge/IP rate limiting and WAF controls.

Conversations are owner-scoped. W1 does not invoke an external model provider; messages are persisted and the API returns assistant null with assistant_status=provider_not_configured.

## Runtime baseline

- PHP 8.3.x; target host evidence: PHP 8.3.37.
- Required PHP extensions: pdo_mysql, mbstring, Argon2id password hashing.
- Exactly MySQL 8.0.32, matching the ARNA host inventory and CI target; MariaDB and other versions are rejected by the runtime.
- InnoDB, utf8mb4, UTC session timezone.
- Apache mod_rewrite and .htaccess processing enabled.
- PHP-FPM configured for the IROKA subdomain.
- HTTPS enabled.

The API is request/response PHP and needs no always-on process. API timestamps are stored in UTC and serialized using APP_TIMEZONE=Africa/Addis_Ababa by default. PHP-FPM handles API requests in the same hosting model as ARNA's PHP application.

## MySQL isolation and migration

Create a dedicated IROKA database and two database identities in Plesk:
1. A separate migration/operator identity with DDL, SELECT and INSERT privileges, used only for reviewed migrations and Owner bootstrap. No TRIGGER or global privilege is required; remove temporary credential files after use, not the database account.
2. An application runtime identity with the exact table/column grants in deploy/mysql-runtime-grants.sql.

Never reuse ARNA's database, database user, password, backup, schema or application secrets. Use a separate IROKA database even though both applications share the Plesk host.

The migration runner is bin/migrate.php; it loads configuration from the private environment file and applies sorted PHP migrations under migrations/. The schema migration uses idempotent CREATE TABLE IF NOT EXISTS statements and a schema_migrations ledger. It can be safely retried after inspecting a partial run. The migration ledger is not readable or writable by the application runtime identity.

**MySQL DDL limitation:** MySQL implicitly commits DDL statements. Therefore, a group of CREATE TABLE operations cannot be wrapped in one all-or-nothing transaction. InnoDB data changes are transactional; each MySQL 8 DDL operation is atomic, and the migration is retry-safe because its DDL is idempotent. Back up the new/empty IROKA database before applying schema changes. Do not run production migrations automatically on web requests or application startup.

The owner_identity table enforces exactly one Owner with a singleton primary key and CHECK constraint. Only the migration identity can insert or change this row; the runtime identity receives SELECT only. API authorization derives the effective Owner role from this immutable identity row, not the mutable user role column. Concurrent bootstrap attempts are serialized by the singleton key. Email uniqueness is case-insensitive. UUIDs are stored as canonical 36-character strings; token/email digests are binary SHA-256 values.

## TLS and private configuration

Use the provider's MySQL hostname and trusted CA certificate. Production connections fail closed unless:
- DB_SSL_CA points to a readable trusted CA file;
- PDO MySQL has certificate verification support;
- server certificate verification is enabled; and
- the connected session reports a non-empty Ssl_cipher.

Do not disable TLS or use an unverified connection to make deployment pass. If the hosting provider does not support MySQL TLS for this database endpoint, stop and obtain a secure supported connection method before production activation.

Place the real environment file outside the document root at <subscription-root>/private/iroka.env. The web runtime reads this file. The migration runner separately reads <subscription-root>/private/iroka-migrator.env, and the one-time Owner bootstrap reads <subscription-root>/private/iroka-bootstrap.env. Both operator files must contain the dedicated migration identity and verified TLS settings; the bootstrap file additionally contains the initial Owner email/password. Alternatively set IROKA_ENV_FILE to an absolute path in Plesk PHP settings when the task interface supports environment variables. Use File Manager to create the file and restrict its permissions to the subscription account. Never upload it into httpdocs, Git, the deployment artifact or chat.

Required values:
- IROKA_ENV=production
- APP_TIMEZONE=Africa/Addis_Ababa
- PUBLIC_ORIGIN=https://iroka.maalearna.com.et
- DB_HOST=<Plesk MySQL hostname matching the TLS certificate>
- DB_PORT=3306
- DB_NAME=<dedicated IROKA database>
- DB_USER=<IROKA runtime user>
- DB_PASSWORD=<runtime password>
- DB_SSL_CA=<absolute path to provider CA certificate>
- SESSION_TTL_HOURS=12

The private file is a simple KEY=value format. Do not use shell export prefixes. Values containing # or line breaks are not supported by this minimal parser; use generated URL-safe passwords.

## Plesk no-SSH deployment

1. Create the IROKA subdomain iroka.maalearna.com.et with its own document root and PHP 8.3 handler. Do not change ARNA domains, document roots or PHP settings.
2. Enable HTTPS and Apache rewrite/.htaccess processing for IROKA.
3. Create a dedicated empty IROKA MySQL database. Confirm the server is MySQL 8.0.32 (other versions are not yet validated). Obtain the provider's TLS hostname and CA certificate.
4. Create separate migration and runtime database users in Plesk. The migration user needs DDL, SELECT and INSERT on the dedicated database; no trigger definer or global privilege is needed. The runtime user receives only the scoped grants. Do not reuse ARNA credentials.
5. Connect the IROKA Plesk Git extension to the IROKA repository, branch deploy/plesk-site, and select the IROKA document root. Start with manual deployment. Back up the current IROKA document root before publishing.
6. Pull/deploy the generated branch. It contains only the allowlisted frontend, PHP API front controller, protected migration/owner scripts, and schema migration. It does not contain secrets or SQL grants.
7. In Plesk File Manager, create <subscription-root>/private/iroka.env outside httpdocs. Add the required settings and the runtime DB credentials. Keep the CA certificate outside the document root too.
8. Create <subscription-root>/private/iroka-migrator.env from deploy/api-migrator.env.example with the migration DB credentials and verified TLS settings. Open Plesk Scheduled Tasks and create a one-time PHP task for httpdocs/bin/migrate.php under the IROKA subscription account. The script reads iroka-migrator.env automatically. Inspect task output and the schema_migrations ledger. Do not use the runtime identity for DDL.
9. Apply the table/column grants in deploy/mysql-runtime-grants.sql using Plesk's database privilege UI or an authorized DB administrator. Confirm the runtime user cannot read schema_migrations, delete audit rows, or alter schema.
10. Test /health/live and /health/ready; both must return JSON. Test unauthenticated /v1/me returns JSON 401, not the welcome page. Test sign-in, password change, owner-only controls and conversation isolation over HTTPS.
11. Only after API and MySQL readiness checks pass, create <subscription-root>/private/iroka-bootstrap.env from deploy/api-bootstrap.env.example. Use the migration identity plus IROKA_BOOTSTRAP_ADMIN_EMAIL and IROKA_BOOTSTRAP_ADMIN_PASSWORD. Run httpdocs/bin/bootstrap-owner.php once through Plesk Scheduled Tasks; the script reads this file automatically. Remove the bootstrap file and task immediately after successful creation. Do not send credentials to ChatGPT or put them in Git.
12. Confirm exactly one Owner exists and the bootstrap task and temporary credentials are removed.

Plesk Scheduled Tasks may invoke PHP scripts without interactive SSH. If this hosting plan does not permit PHP CLI scheduled tasks, do not expose migration or bootstrap scripts over HTTP; ask the provider for a supported secure operator execution mechanism.

## Public path and access controls

The root .htaccess routes /v1/* and /health/* to api/index.php, while unknown frontend routes fall back to index.html. The api/ directory permits execution of only index.php; bin/ and migrations/ deny direct web access. The app returns JSON errors and never substitutes SPA HTML for API responses.

The environment file and TLS CA remain outside the document root. Do not publish test scripts, migration grants, .env files, CA files, database backups or logs.

## Verification and rollback

Before activation, verify:
- deployment manifest source SHA matches the accepted Git commit;
- PHP 8.3.37, pdo_mysql, mbstring and Argon2id are available;
- TLS is active and certificate verification succeeds;
- /health/ready can connect to MySQL;
- /v1/me returns JSON 401 unauthenticated;
- cookie flags are Secure, HttpOnly and SameSite=Strict on HTTPS;
- user creation requires Owner, admin reads require Owner/Admin, and Owner is immutable;
- duplicate Owner identity insertion is rejected by the MySQL singleton primary key, and runtime cannot write the Owner identity table;
- runtime grants are column/table scoped and cannot mutate audit/login history or schema;
- conversations/messages are owner-scoped;
- no bootstrap variables remain.

Rollback the IROKA document root to the previous IROKA release only. Restore only the dedicated IROKA database from its separately verified backup if required. Never alter ARNA during IROKA rollback.

W1 production readiness does not mean full IROKA model execution is active. External model-provider execution remains disabled until separately implemented, authorized and validated.
