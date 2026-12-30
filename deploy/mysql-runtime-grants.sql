-- IROKA W1 least-privilege MySQL runtime grants.
-- Replace IROKA_DB and the account/host with the dedicated values created in Plesk.
-- Never run against ARNA. Apply only after the reviewed IROKA schema exists.
-- Owner identity is a protected singleton row; runtime receives SELECT only.
-- Runtime access is column-scoped where writes are needed.

GRANT SELECT, INSERT ON `IROKA_DB`.`users` TO 'iroka_runtime'@'localhost';
GRANT SELECT ON `IROKA_DB`.`owner_identity` TO 'iroka_runtime'@'localhost';
GRANT UPDATE (password_hash,must_change_password,updated_at,`role`,status) ON `IROKA_DB`.`users` TO 'iroka_runtime'@'localhost';

GRANT SELECT, INSERT ON `IROKA_DB`.`sessions` TO 'iroka_runtime'@'localhost';
GRANT UPDATE (revoked_at) ON `IROKA_DB`.`sessions` TO 'iroka_runtime'@'localhost';

GRANT SELECT, INSERT ON `IROKA_DB`.`conversations` TO 'iroka_runtime'@'localhost';
GRANT UPDATE (updated_at) ON `IROKA_DB`.`conversations` TO 'iroka_runtime'@'localhost';

GRANT SELECT, INSERT ON `IROKA_DB`.`messages` TO 'iroka_runtime'@'localhost';
GRANT SELECT, INSERT ON `IROKA_DB`.`audit_events` TO 'iroka_runtime'@'localhost';
GRANT SELECT, INSERT ON `IROKA_DB`.`login_attempts` TO 'iroka_runtime'@'localhost';

-- No DELETE, CREATE, ALTER, DROP, INDEX, TRIGGER, FILE, PROCESS, GRANT OPTION or global privileges.
-- schema_migrations is intentionally not granted to the application runtime.
