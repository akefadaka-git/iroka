-- Dedicated non-login function owner must own this function and have only
-- the catalog visibility required to inspect backend liveness.
-- Runtime roles receive EXECUTE only; never grant pg_read_all_stats to runtime.
CREATE OR REPLACE FUNCTION iroka_g0_backend_identity_alive(
    p_backend_pid INTEGER,
    p_backend_start TEXT
)
RETURNS BOOLEAN
LANGUAGE SQL
STABLE
SECURITY DEFINER
SET search_path = pg_catalog
AS $iroka$
    SELECT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_stat_activity AS activity
        WHERE activity.pid = p_backend_pid
          AND activity.backend_start::TEXT = p_backend_start
    );
$iroka$;

REVOKE ALL ON FUNCTION iroka_g0_backend_identity_alive(INTEGER, TEXT) FROM PUBLIC;
