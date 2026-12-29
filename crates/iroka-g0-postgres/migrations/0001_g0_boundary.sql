-- IROKA G0 standalone PostgreSQL boundary, schema v1.
-- New installations start STOPPED. Reapplication never resets state or removes permits.
CREATE TABLE IF NOT EXISTS iroka_g0_emergency_stop (
    singleton_key BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton_key = TRUE),
    schema_version INTEGER NOT NULL CHECK (schema_version = 1),
    active BOOLEAN NOT NULL DEFAULT TRUE,
    fencing_generation BIGINT NOT NULL DEFAULT 0 CHECK (fencing_generation >= 0),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

INSERT INTO iroka_g0_emergency_stop (singleton_key, schema_version, active, fencing_generation)
VALUES (TRUE, 1, TRUE, 0)
ON CONFLICT (singleton_key) DO NOTHING;

CREATE TABLE IF NOT EXISTS iroka_g0_dispatch_permits (
    permit_id TEXT PRIMARY KEY,
    actor_subject TEXT NOT NULL,
    fencing_generation BIGINT NOT NULL CHECK (fencing_generation >= 0),
    admitted_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    backend_pid INTEGER NOT NULL,
    backend_start TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS iroka_g0_dispatch_permits_generation_idx
    ON iroka_g0_dispatch_permits (fencing_generation);

CREATE TABLE IF NOT EXISTS iroka_g0_lifecycle_audit (
    event_id BIGSERIAL PRIMARY KEY,
    event_type TEXT NOT NULL CHECK (event_type IN (
        'dispatch_admitted',
        'dispatch_completed',
        'activation_committed',
        'orphan_reconciled',
        'orphan_reconciliation_denied'
    )),
    actor_subject TEXT NOT NULL,
    permit_id TEXT,
    fencing_generation BIGINT NOT NULL CHECK (fencing_generation >= 0),
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

CREATE OR REPLACE FUNCTION iroka_g0_reject_lifecycle_audit_mutation()
RETURNS trigger LANGUAGE plpgsql AS $iroka$
BEGIN
    RAISE EXCEPTION 'IROKA G0 lifecycle audit is append-only';
END;
$iroka$;

DROP TRIGGER IF EXISTS iroka_g0_lifecycle_audit_immutable ON iroka_g0_lifecycle_audit;
CREATE TRIGGER iroka_g0_lifecycle_audit_immutable
    BEFORE UPDATE OR DELETE ON iroka_g0_lifecycle_audit
    FOR EACH ROW EXECUTE FUNCTION iroka_g0_reject_lifecycle_audit_mutation();

-- Row triggers do not fire for TRUNCATE; protect the append-only log explicitly.
DROP TRIGGER IF EXISTS iroka_g0_lifecycle_audit_no_truncate ON iroka_g0_lifecycle_audit;
CREATE TRIGGER iroka_g0_lifecycle_audit_no_truncate
    BEFORE TRUNCATE ON iroka_g0_lifecycle_audit
    FOR EACH STATEMENT EXECUTE FUNCTION iroka_g0_reject_lifecycle_audit_mutation();

REVOKE UPDATE, DELETE, TRUNCATE ON iroka_g0_lifecycle_audit FROM PUBLIC;
