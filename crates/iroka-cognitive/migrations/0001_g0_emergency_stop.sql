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
