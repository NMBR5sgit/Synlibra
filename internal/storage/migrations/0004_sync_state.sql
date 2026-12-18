-- Organization synchronization state (Phase 10b, R-20). One row.
-- audit_acked_sequence is the highest audit event_sequence the organization
-- has durably acknowledged; audit events themselves stay append-only and are
-- re-sent until acknowledged.
CREATE TABLE sync_state (
  singleton_id         INTEGER PRIMARY KEY CHECK (singleton_id = 1),
  sync_url             TEXT NULL CHECK (sync_url IS NULL OR sync_url LIKE 'https://%'),
  subscription_state   TEXT NOT NULL DEFAULT 'active' CHECK (subscription_state IN ('trial','active','grace','suspended','terminated')),
  audit_acked_sequence INTEGER NOT NULL DEFAULT 0 CHECK (audit_acked_sequence >= 0),
  last_sync_at         TEXT NULL,
  last_error_code      TEXT NULL,
  consecutive_failures INTEGER NOT NULL DEFAULT 0 CHECK (consecutive_failures >= 0),
  next_attempt_at      TEXT NULL
) STRICT;
INSERT INTO sync_state(singleton_id) VALUES (1);
CREATE TRIGGER trg_sync_ack_monotonic BEFORE UPDATE ON sync_state
WHEN NEW.audit_acked_sequence < OLD.audit_acked_sequence
BEGIN SELECT RAISE(ABORT, 'audit acknowledgment cannot move backward'); END;