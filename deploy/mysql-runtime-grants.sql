-- IROKA W1 least-privilege MySQL runtime grants.
-- Replace IROKA_DB and the account/host with the dedicated values created in Plesk.
-- Do not run against ARNA. Do not grant schema ownership or global privileges.
-- Apply after the reviewed schema exists, using the Plesk database privilege UI
-- or an authorized database administrator account.

GRANT SELECT, INSERT, UPDATE ON \`IROKA_DB\`.\`users\` TO 'iroka_runtime'@'localhost';
GRANT SELECT, INSERT, UPDATE ON \`IROKA_DB\`.\`sessions\` TO 'iroka_runtime'@'localhost';
GRANT SELECT, INSERT, UPDATE ON \`IROKA_DB\`.\`conversations\` TO 'iroka_runtime'@'localhost';
GRANT SELECT, INSERT ON \`IROKA_DB\`.\`messages\` TO 'iroka_runtime'@'localhost';
GRANT SELECT, INSERT ON \`IROKA_DB\`.\`audit_events\` TO 'iroka_runtime'@'localhost';
GRANT SELECT, INSERT ON \`IROKA_DB\`.\`login_attempts\` TO 'iroka_runtime'@'localhost';

-- schema_migrations is intentionally not granted to the application runtime.
-- The runtime must not have CREATE, ALTER, DROP, INDEX, DELETE or GRANT OPTION.
