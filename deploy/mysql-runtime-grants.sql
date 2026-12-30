-- IROKA W1 least-privilege MySQL runtime grants.
-- Replace IROKA_DB and the account/host with the dedicated values created in Plesk.
-- Never run against ARNA. Apply only after the reviewed IROKA schema exists.
-- Keep the separate migration identity: it is the definer of the Owner guard triggers.
-- Runtime access is column-scoped where writes are needed.

GRANT SELECT, INSERT ON `IROKA_DB`.`users` TO 'iroka_runtime'@'localhost';
GRANT UPDATE (password_hash,must_change_password,updated_at,`role`,status) ON `IROKA_DB`.`users` TO 'iroka_runtime'@'localhost';

GRANT SELECT, INSERT ON `IROKA_DB`.`sessions` TO 'iroka_runtime'@'localhost';
GRANT UPDATE (revoked_at) ON `IROKA_DB`.`sessions` TO 'iroka_runtime'@'localhost';

GRANT SELECT, INSERT ON `IROKA_DB`.`conversations` TO 'iroka_runtime'@'localhost';
GRANT UPDATE (updated_at) ON `IROKA_DB`.`conversations` TO 'iroka_runtime'@'localhost';

GRANT SELECT, INSERT ON `IROKA_DB`.`messages` TO 'iroka_runtime'@'localhost';
GRANT SELECT, INSERT ON `IROKA_DB`.`audit_events` TO 'iroka_runtime'@'localhost';
GRANT SELECT, INSERT ON `IROKA_DB`.`login_attempts` TO 'iroka_runtime'@'localhost';

-- No DELETE, CREATE, ALTER, DROP, INDEX, FILE, PROCESS, GRANT OPTION or global privileges.
-- schema_migrations is intentionally not granted to the application runtime.
