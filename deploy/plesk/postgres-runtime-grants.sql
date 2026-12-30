-- IROKA W1 runtime grants template.
-- Run as the dedicated IROKA database owner after the reviewed migrations.
-- Execute only inside the dedicated IROKA database; never against ARNA or a shared database.
-- Example: psql -X -v ON_ERROR_STOP=1 -v database_name=iroka -v runtime_role=iroka_runtime -f postgres-runtime-grants.sql

\set ON_ERROR_STOP on

REVOKE CONNECT ON DATABASE :"database_name" FROM PUBLIC;
GRANT CONNECT ON DATABASE :"database_name" TO :"runtime_role";
GRANT USAGE ON SCHEMA public TO :"runtime_role";

-- Runtime reads and updates identity/session/workspace state as required by W1.
GRANT SELECT, INSERT, UPDATE ON TABLE users, sessions, conversations TO :"runtime_role";
GRANT SELECT, INSERT ON TABLE messages, audit_events, login_attempts TO :"runtime_role";

-- Keep schema ownership and DDL privileges with the separate migration owner.
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
REVOKE CREATE ON SCHEMA public FROM :"runtime_role";

-- Audit and login-attempt history are append-only from the application runtime.
REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON TABLE audit_events, login_attempts FROM :"runtime_role";
REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON TABLE messages FROM :"runtime_role";
