-- Credential lifetime and the organization service's last stable error code
-- (Phase 10d, R-23). The credential itself lives in the data directory, never
-- in the database.
ALTER TABLE sync_state ADD COLUMN credential_expires_at TEXT NULL;
ALTER TABLE sync_state ADD COLUMN last_remote_code TEXT NULL;