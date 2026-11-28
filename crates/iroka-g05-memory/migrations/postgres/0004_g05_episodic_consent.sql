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
GRANT SELECT, INSERT, UPDATE ON g05_episodic_consents TO iroka_g05_runtime;
COMMIT;
