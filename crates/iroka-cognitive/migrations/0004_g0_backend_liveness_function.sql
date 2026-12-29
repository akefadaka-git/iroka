-- Narrow SECURITY DEFINER bridge for checking backend liveness.
-- The function owner must be a dedicated non-login role with pg_read_all_stats.
-- The runtime role receives EXECUTE only; it does not receive pg_read_all_stats.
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
