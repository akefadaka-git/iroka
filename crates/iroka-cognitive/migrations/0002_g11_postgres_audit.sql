-- PostgreSQL-authoritative G11 append-only hash chain.
CREATE TABLE IF NOT EXISTS iroka_g11_audit_events (
    sequence BIGSERIAL PRIMARY KEY,
    event_id TEXT NOT NULL UNIQUE,
    correlation_id TEXT NOT NULL,
    subject TEXT NOT NULL,
    capability TEXT NOT NULL,
    resource TEXT NOT NULL,
    policy_version TEXT NOT NULL,
    decision TEXT NOT NULL CHECK (decision IN ('ALLOW','DENY','REQUIRE_APPROVAL','ESCALATE')),
    occurred_at BIGINT NOT NULL CHECK (occurred_at >= 0),
    previous_hash BYTEA NOT NULL CHECK (octet_length(previous_hash) = 32),
    event_hash BYTEA NOT NULL UNIQUE CHECK (octet_length(event_hash) = 32)
);

CREATE OR REPLACE FUNCTION iroka_g11_reject_audit_mutation()
RETURNS trigger LANGUAGE plpgsql AS $iroka$
BEGIN
    RAISE EXCEPTION 'IROKA G11 audit is append-only';
    RETURN OLD;
END;
$iroka$;

DROP TRIGGER IF EXISTS iroka_g11_audit_immutable ON iroka_g11_audit_events;
CREATE TRIGGER iroka_g11_audit_immutable
    BEFORE UPDATE OR DELETE ON iroka_g11_audit_events
    FOR EACH ROW EXECUTE FUNCTION iroka_g11_reject_audit_mutation();

REVOKE UPDATE, DELETE, TRUNCATE ON iroka_g11_audit_events FROM PUBLIC;
REVOKE ALL ON SEQUENCE iroka_g11_audit_events_sequence_seq FROM PUBLIC;

REVOKE TRUNCATE ON iroka_g11_audit_events FROM PUBLIC;
