-- Shared PostgreSQL episodic-consent authority for multi-instance G05 services.
BEGIN;
SELECT pg_advisory_xact_lock(77305114);
CREATE TABLE IF NOT EXISTS g05_episodic_consents (
    consent_ref TEXT PRIMARY KEY,
    tenant_ref TEXT NOT NULL,
    subject_ref TEXT NOT NULL,
    purpose TEXT NOT NULL,
    grant_issuer TEXT NOT NULL,
    grant_credential_id TEXT NOT NULL,
    granted_at BIGINT NOT NULL CHECK (granted_at >= 0),
    expires_at BIGINT NOT NULL CHECK (expires_at > granted_at),
    revoked_at BIGINT,
    version BIGINT NOT NULL CHECK (version > 0),
    action_ref TEXT NOT NULL,
    CHECK (revoked_at IS NULL OR revoked_at >= granted_at)
);
CREATE INDEX IF NOT EXISTS g05_consent_scope ON g05_episodic_consents(tenant_ref,subject_ref,purpose);
REVOKE ALL ON g05_episodic_consents FROM PUBLIC;
REVOKE UPDATE ON g05_episodic_consents FROM iroka_g05_runtime;
GRANT SELECT, INSERT ON g05_episodic_consents TO iroka_g05_runtime;
GRANT UPDATE (revoked_at,version) ON g05_episodic_consents TO iroka_g05_runtime;
GRANT SELECT, INSERT, UPDATE ON g05_memory_records, g05_memory_g11_outbox TO iroka_g05_runtime;
GRANT SELECT, INSERT ON g11_memory_audit_events, g11_memory_receipts TO iroka_g05_runtime;
GRANT SELECT, UPDATE ON g11_memory_audit_head TO iroka_g05_runtime;
GRANT SELECT, INSERT, UPDATE ON g11_signed_checkpoints TO iroka_g05_runtime;
-- The deployment DBA must grant this NOLOGIN role to the dedicated G05/G09 login.
-- G02 command processors use the separate iroka_g02_authority_writer role.
COMMIT;
