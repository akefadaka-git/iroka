-- IROKA G0 PostgreSQL emergency-stop coordinator, schema version 1.
-- First installation is stopped. Reapplication never resets state or deletes permits.
CREATE TABLE IF NOT EXISTS iroka_g0_emergency_stop (
    singleton_key BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton_key = TRUE),
    schema_version INTEGER NOT NULL CHECK (schema_version = 1),
    active BOOLEAN NOT NULL DEFAULT TRUE,
    fencing_generation BIGINT NOT NULL DEFAULT 0 CHECK (fencing_generation >= 0),
    activated_by TEXT,
    activation_reason TEXT,
    activated_at TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

INSERT INTO iroka_g0_emergency_stop (singleton_key, schema_version, active, fencing_generation)
VALUES (TRUE, 1, TRUE, 0)
ON CONFLICT (singleton_key) DO NOTHING;

CREATE TABLE IF NOT EXISTS iroka_g0_dispatch_permits (
    permit_id TEXT PRIMARY KEY,
    fencing_generation BIGINT NOT NULL CHECK (fencing_generation >= 0),
    admitted_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    backend_pid INTEGER NOT NULL,
    backend_start TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS iroka_g0_dispatch_permits_generation_idx
    ON iroka_g0_dispatch_permits (fencing_generation);

-- Lifecycle audit is append-only. State changes and their activation event are
-- written in the same transaction. Runtime roles receive INSERT/SELECT only.
CREATE TABLE IF NOT EXISTS iroka_g0_lifecycle_audit (
    event_id TEXT PRIMARY KEY,
    event_type TEXT NOT NULL CHECK (event_type IN (
        'activation_committed',
        'activation_already_active',
        'drain_completed',
        'drain_timed_out',
        'orphan_detected'
    )),
    actor_subject TEXT NOT NULL,
    reason TEXT NOT NULL,
    fencing_generation BIGINT NOT NULL CHECK (fencing_generation >= 0),
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

CREATE OR REPLACE FUNCTION iroka_g0_reject_lifecycle_audit_mutation()
RETURNS trigger
LANGUAGE plpgsql
AS $iroka$
BEGIN
    RAISE EXCEPTION 'IROKA lifecycle audit is append-only';
    RETURN OLD;
END;
$iroka$;

DROP TRIGGER IF EXISTS iroka_g0_lifecycle_audit_immutable
    ON iroka_g0_lifecycle_audit;
CREATE TRIGGER iroka_g0_lifecycle_audit_immutable
    BEFORE UPDATE OR DELETE ON iroka_g0_lifecycle_audit
    FOR EACH ROW EXECUTE FUNCTION iroka_g0_reject_lifecycle_audit_mutation();

REVOKE UPDATE, DELETE, TRUNCATE ON iroka_g0_lifecycle_audit FROM PUBLIC;

