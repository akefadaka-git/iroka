-- Extend the append-only lifecycle event vocabulary for explicit orphan reconciliation.
-- Drop/re-add keeps this migration safe to reapply on existing installations.
ALTER TABLE iroka_g0_lifecycle_audit
    DROP CONSTRAINT IF EXISTS iroka_g0_lifecycle_audit_event_type_check;

ALTER TABLE iroka_g0_lifecycle_audit
    ADD CONSTRAINT iroka_g0_lifecycle_audit_event_type_check
    CHECK (event_type IN (
        'activation_committed',
        'activation_already_active',
        'drain_completed',
        'drain_timed_out',
        'orphan_detected',
        'orphan_reconciled'
    ));
