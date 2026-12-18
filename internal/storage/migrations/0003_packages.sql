-- Synlibra Core schema version 3: package import (RPS §12-13, API §16, R-16).

-- A validated import is bound to the principal and agent instance that
-- validated it, the stored package and the requested options, and expires.
ALTER TABLE import_jobs ADD COLUMN agent_instance_id TEXT NULL REFERENCES agent_instances(id);
ALTER TABLE import_jobs ADD COLUMN package_blob TEXT NULL REFERENCES blobs(sha256);
ALTER TABLE import_jobs ADD COLUMN options_hash TEXT NULL CHECK (options_hash IS NULL OR length(options_hash) = 64);
ALTER TABLE import_jobs ADD COLUMN expires_at TEXT NULL;

-- Provenance of every revision created by a package import (RPS §13).
-- Provenance describes origin; it is not proof that content is unchanged
-- after later local revisions, which keep their own author and reason.
CREATE TABLE resource_provenance (
  revision_id                TEXT PRIMARY KEY REFERENCES resource_revisions(id),
  resource_id                TEXT NOT NULL REFERENCES resources(id),
  import_job_id              TEXT NOT NULL REFERENCES import_jobs(id),
  operation                  TEXT NOT NULL CHECK (operation IN ('copy','install_update')),
  package_id                 TEXT NOT NULL,
  package_version            TEXT NOT NULL,
  publisher_id               TEXT NOT NULL,
  original_resource_id       TEXT NOT NULL,
  original_revision_id       TEXT NOT NULL,
  original_revision_sequence INTEGER NOT NULL CHECK (original_revision_sequence > 0),
  package_hash               TEXT NOT NULL CHECK (length(package_hash) = 64),
  manifest_digest            TEXT NOT NULL CHECK (length(manifest_digest) = 64),
  signature_key_id           TEXT NULL,
  signature_result           TEXT NOT NULL CHECK (signature_result IN ('unsigned','valid_untrusted','trusted')),
  trust_decision             TEXT NOT NULL CHECK (trust_decision IN ('untrusted','verified','locally_trusted','organization_trusted','system_trusted')),
  imported_by                TEXT NOT NULL REFERENCES principals(id),
  agent_instance_id          TEXT NULL REFERENCES agent_instances(id),
  imported_at                TEXT NOT NULL
) STRICT;
CREATE INDEX ix_provenance_resource ON resource_provenance(resource_id, imported_at);
CREATE TRIGGER trg_provenance_immutable BEFORE UPDATE ON resource_provenance
BEGIN SELECT RAISE(ABORT, 'provenance records are immutable'); END;
CREATE TRIGGER trg_provenance_no_delete BEFORE DELETE ON resource_provenance
BEGIN SELECT RAISE(ABORT, 'provenance records cannot be deleted'); END;

-- A trust anchor's key material and identity never change; only status and
-- validity end may (revocation, retirement).
CREATE TRIGGER trg_trust_anchor_identity BEFORE UPDATE ON trust_anchors
WHEN NEW.key_id IS NOT OLD.key_id OR NEW.public_key IS NOT OLD.public_key OR NEW.algorithm IS NOT OLD.algorithm
  OR NEW.organization_id IS NOT OLD.organization_id OR NEW.anchor_kind IS NOT OLD.anchor_kind
  OR NEW.publisher_id IS NOT OLD.publisher_id OR NEW.valid_from IS NOT OLD.valid_from OR OLD.status = 'revoked'
BEGIN SELECT RAISE(ABORT, 'trust anchors are immutable except for status; revocation is final'); END;
