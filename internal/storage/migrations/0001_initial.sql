-- Synlibra Core schema version 1.
-- Source: Core Database Specification §4-§5, with AUTHZ permission_grants
-- (docs/SPEC_RECONCILIATION.md R-02..R-04). All tables are STRICT.
-- Timestamps: TEXT RFC3339 UTC millisecond. IDs: TEXT UUIDv7 lowercase.

CREATE TABLE core_settings (
  key         TEXT PRIMARY KEY,
  value_json  TEXT NOT NULL CHECK (json_valid(value_json)),
  updated_at  TEXT NOT NULL,
  updated_by  TEXT NULL
) STRICT;

CREATE TABLE principals (
  id             TEXT PRIMARY KEY,
  principal_type TEXT NOT NULL CHECK (principal_type IN ('local_user','group','agent','service','system','organization')),
  id_namespace   TEXT NULL,
  external_id    TEXT NULL,
  display_name   TEXT NOT NULL CHECK (length(display_name) > 0),
  source         TEXT NOT NULL DEFAULT 'local' CHECK (source IN ('local','organization','system')),
  status         TEXT NOT NULL CHECK (status IN ('active','disabled','revoked')),
  created_at     TEXT NOT NULL,
  updated_at     TEXT NOT NULL,
  CHECK ((external_id IS NULL) = (id_namespace IS NULL))
) STRICT;
CREATE UNIQUE INDEX ux_principals_external ON principals(id_namespace, external_id) WHERE external_id IS NOT NULL;
CREATE INDEX ix_principals_type_status ON principals(principal_type, status);
-- The system principal cannot be removed.
CREATE TRIGGER trg_principals_no_delete_system BEFORE DELETE ON principals
WHEN OLD.principal_type = 'system'
BEGIN SELECT RAISE(ABORT, 'system principal cannot be removed'); END;

CREATE TABLE principal_memberships (
  group_id   TEXT NOT NULL REFERENCES principals(id),
  member_id  TEXT NOT NULL REFERENCES principals(id),
  created_at TEXT NOT NULL,
  created_by TEXT NOT NULL REFERENCES principals(id),
  PRIMARY KEY (group_id, member_id),
  CHECK (group_id <> member_id)
) STRICT;
CREATE INDEX ix_memberships_member ON principal_memberships(member_id, group_id);
CREATE TRIGGER trg_membership_group_only BEFORE INSERT ON principal_memberships
WHEN (SELECT principal_type FROM principals WHERE id = NEW.group_id) IS NOT 'group'
BEGIN SELECT RAISE(ABORT, 'group_id must reference a group principal'); END;
-- Circular membership: reject if NEW.group_id is (transitively) a member of NEW.member_id.
CREATE TRIGGER trg_membership_no_cycle BEFORE INSERT ON principal_memberships
WHEN EXISTS (
  WITH RECURSIVE anc(g) AS (
    SELECT group_id FROM principal_memberships WHERE member_id = NEW.group_id
    UNION SELECT pm.group_id FROM principal_memberships pm JOIN anc ON pm.member_id = anc.g
  ) SELECT 1 FROM anc WHERE g = NEW.member_id
)
BEGIN SELECT RAISE(ABORT, 'circular group membership'); END;

CREATE TABLE machines (
  id                   TEXT PRIMARY KEY,
  machine_fingerprint  TEXT NOT NULL UNIQUE,
  status               TEXT NOT NULL CHECK (status IN ('active','pending_enrollment','revoked','disabled')),
  organization_id      TEXT NULL,
  enrollment_id        TEXT NULL,
  created_at           TEXT NOT NULL,
  updated_at           TEXT NOT NULL,
  last_policy_sequence INTEGER NOT NULL DEFAULT 0 CHECK (last_policy_sequence >= 0),
  last_verified_at     TEXT NULL
) STRICT;

CREATE TABLE agent_instances (
  id                TEXT PRIMARY KEY,
  principal_id      TEXT NOT NULL REFERENCES principals(id),
  user_principal_id TEXT NOT NULL REFERENCES principals(id),
  machine_id        TEXT NOT NULL REFERENCES machines(id),
  agent_type        TEXT NOT NULL CHECK (length(agent_type) BETWEEN 1 AND 128),
  agent_name        TEXT NOT NULL,
  adapter_version   TEXT NOT NULL,
  core_api_version  TEXT NOT NULL,
  capability_level  INTEGER NOT NULL CHECK (capability_level IN (1,2,3)),
  status            TEXT NOT NULL CHECK (status IN ('active','disabled','revoked')),
  registered_at     TEXT NOT NULL,
  last_seen_at      TEXT NULL,
  capabilities_json TEXT NOT NULL CHECK (json_valid(capabilities_json)),
  host_profile_json TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(host_profile_json))
) STRICT;
CREATE INDEX ix_agent_instances_machine ON agent_instances(machine_id, status);

CREATE TABLE resources (
  id                  TEXT PRIMARY KEY,
  resource_type       TEXT NOT NULL CHECK (length(resource_type) BETWEEN 1 AND 128),
  owner_principal_id  TEXT NOT NULL REFERENCES principals(id),
  scope               TEXT NOT NULL CHECK (scope IN ('personal','local_shared','organization')),
  organization_id     TEXT NULL,
  lifecycle_state     TEXT NOT NULL CHECK (lifecycle_state IN ('draft','pending_validation','active','inactive','archived','quarantined','deprecated','deleted')),
  trust_level         TEXT NOT NULL CHECK (trust_level IN ('untrusted','verified','locally_trusted','organization_trusted','system_trusted')),
  current_revision_id TEXT NULL,
  created_at          TEXT NOT NULL,
  updated_at          TEXT NOT NULL,
  deleted_at          TEXT NULL,
  created_by          TEXT NOT NULL REFERENCES principals(id),
  updated_by          TEXT NOT NULL REFERENCES principals(id),
  CHECK ((scope = 'organization') = (organization_id IS NOT NULL)),
  CHECK ((lifecycle_state = 'deleted') = (deleted_at IS NOT NULL)),
  FOREIGN KEY (id, current_revision_id) REFERENCES resource_revisions(resource_id, id) DEFERRABLE INITIALLY DEFERRED
) STRICT;
CREATE INDEX ix_resources_state_type ON resources(lifecycle_state, resource_type);
CREATE INDEX ix_resources_scope ON resources(scope, organization_id, lifecycle_state);
CREATE INDEX ix_resources_owner ON resources(owner_principal_id, lifecycle_state);
-- A resource cannot be active without a current revision.
CREATE TRIGGER trg_resources_active_needs_revision BEFORE UPDATE OF lifecycle_state ON resources
WHEN NEW.lifecycle_state = 'active' AND NEW.current_revision_id IS NULL
BEGIN SELECT RAISE(ABORT, 'active resource requires a current revision'); END;
CREATE TRIGGER trg_resources_no_delete BEFORE DELETE ON resources
BEGIN SELECT RAISE(ABORT, 'resources are tombstoned, not deleted'); END;

CREATE TABLE resource_revisions (
  id                     TEXT PRIMARY KEY,
  resource_id            TEXT NOT NULL REFERENCES resources(id),
  revision_sequence      INTEGER NOT NULL CHECK (revision_sequence > 0),
  parent_revision_id     TEXT NULL,
  schema_version         TEXT NOT NULL,
  resource_version       TEXT NOT NULL,
  content_format         TEXT NOT NULL CHECK (content_format IN ('json','text','binary','package_manifest')),
  content_json           TEXT NULL CHECK (content_json IS NULL OR json_valid(content_json)),
  content_blob_hash      TEXT NULL REFERENCES blobs(sha256),
  content_hash           TEXT NOT NULL CHECK (length(content_hash) = 64),
  content_size           INTEGER NOT NULL CHECK (content_size >= 0),
  retrieval_json         TEXT NOT NULL CHECK (json_valid(retrieval_json)),
  created_at             TEXT NOT NULL,
  created_by             TEXT NOT NULL REFERENCES principals(id),
  change_reason          TEXT NOT NULL CHECK (length(change_reason) > 0),
  validation_status      TEXT NOT NULL CHECK (validation_status IN ('pending','valid','invalid')),
  validation_report_json TEXT NULL CHECK (validation_report_json IS NULL OR json_valid(validation_report_json)),
  UNIQUE (resource_id, revision_sequence),
  UNIQUE (resource_id, id),
  CHECK ((content_json IS NULL) <> (content_blob_hash IS NULL)),
  FOREIGN KEY (resource_id, parent_revision_id) REFERENCES resource_revisions(resource_id, id)
) STRICT;
CREATE INDEX ix_revisions_seq ON resource_revisions(resource_id, revision_sequence DESC);
CREATE INDEX ix_revisions_hash ON resource_revisions(content_hash);
CREATE TRIGGER trg_revisions_immutable BEFORE UPDATE ON resource_revisions
BEGIN SELECT RAISE(ABORT, 'resource revisions are immutable'); END;
CREATE TRIGGER trg_revisions_no_delete BEFORE DELETE ON resource_revisions
BEGIN SELECT RAISE(ABORT, 'resource revisions cannot be deleted'); END;

CREATE TABLE blobs (
  sha256        TEXT PRIMARY KEY CHECK (length(sha256) = 64 AND sha256 NOT GLOB '*[^0-9a-f]*'),
  size_bytes    INTEGER NOT NULL CHECK (size_bytes >= 0),
  media_type    TEXT NOT NULL,
  created_at    TEXT NOT NULL,
  verified_at   TEXT NULL,
  storage_state TEXT NOT NULL CHECK (storage_state IN ('available','missing','corrupt','pending_delete')),
  state_changed_at TEXT NOT NULL
) STRICT;

CREATE TABLE revision_blob_refs (
  revision_id  TEXT NOT NULL REFERENCES resource_revisions(id),
  blob_sha256  TEXT NOT NULL REFERENCES blobs(sha256),
  logical_name TEXT NOT NULL CHECK (length(logical_name) BETWEEN 1 AND 256),
  media_type   TEXT NOT NULL,
  required     INTEGER NOT NULL DEFAULT 1 CHECK (required IN (0,1)),
  created_at   TEXT NOT NULL,
  PRIMARY KEY (revision_id, blob_sha256, logical_name)
) STRICT;
CREATE INDEX ix_blob_refs_blob ON revision_blob_refs(blob_sha256);

-- Dependencies are declared per revision so that historical revisions keep
-- their meaning (DB spec §4.11: "Dependency changes create a new resource revision").
-- target_resource_id has no FK on purpose: a declared dependency may be absent
-- locally and must then be reported as missing, not rejected at insert time.
CREATE TABLE resource_dependencies (
  revision_id        TEXT NOT NULL REFERENCES resource_revisions(id),
  resource_id        TEXT NOT NULL REFERENCES resources(id),
  target_resource_id TEXT NOT NULL,
  dependency_type    TEXT NOT NULL CHECK (dependency_type IN ('required','optional')),
  version_constraint TEXT NOT NULL CHECK (length(version_constraint) > 0),
  publisher_id       TEXT NULL,
  pinned_revision_id TEXT NULL,
  created_at         TEXT NOT NULL,
  PRIMARY KEY (revision_id, target_resource_id),
  CHECK (resource_id <> target_resource_id)
) STRICT;
CREATE INDEX ix_dependencies_target ON resource_dependencies(target_resource_id);
CREATE INDEX ix_dependencies_resource ON resource_dependencies(resource_id);

CREATE TABLE collection_members (
  collection_resource_id TEXT NOT NULL REFERENCES resources(id),
  member_resource_id     TEXT NOT NULL REFERENCES resources(id),
  position               INTEGER NOT NULL CHECK (position >= 0),
  required               INTEGER NOT NULL DEFAULT 0 CHECK (required IN (0,1)),
  created_at             TEXT NOT NULL,
  PRIMARY KEY (collection_resource_id, member_resource_id),
  CHECK (collection_resource_id <> member_resource_id)
) STRICT;
CREATE INDEX ix_collection_member ON collection_members(member_resource_id);
CREATE TRIGGER trg_collection_owner_type BEFORE INSERT ON collection_members
WHEN (SELECT resource_type FROM resources WHERE id = NEW.collection_resource_id) IS NOT 'collection'
BEGIN SELECT RAISE(ABORT, 'only collection resources may own members'); END;
CREATE TRIGGER trg_collection_no_cycle BEFORE INSERT ON collection_members
WHEN EXISTS (
  WITH RECURSIVE sub(m) AS (
    SELECT member_resource_id FROM collection_members WHERE collection_resource_id = NEW.member_resource_id
    UNION SELECT cm.member_resource_id FROM collection_members cm JOIN sub ON cm.collection_resource_id = sub.m
  ) SELECT 1 FROM sub WHERE m = NEW.collection_resource_id
)
BEGIN SELECT RAISE(ABORT, 'collection cycle'); END;

-- AUTHZ §5.1/§15: positive grants only.
CREATE TABLE permission_grants (
  id                 TEXT PRIMARY KEY,
  principal_id       TEXT NOT NULL REFERENCES principals(id),
  permission         TEXT NOT NULL CHECK (length(permission) BETWEEN 3 AND 128),
  scope_type         TEXT NOT NULL CHECK (scope_type IN ('resource','user','agent','machine','team','organization','global')),
  scope_id           TEXT NULL,
  resource_id        TEXT NULL REFERENCES resources(id),
  grant_source       TEXT NOT NULL CHECK (grant_source IN ('local','organization','system')),
  granted_by         TEXT NULL REFERENCES principals(id),
  authority_grant_id TEXT NULL REFERENCES permission_grants(id),
  created_at         TEXT NOT NULL,
  expires_at         TEXT NULL,
  revoked_at         TEXT NULL,
  revoked_by         TEXT NULL REFERENCES principals(id),
  revocation_reason  TEXT NULL,
  CHECK ((scope_type = 'resource') = (resource_id IS NOT NULL)),
  CHECK (scope_type IN ('resource','global') OR scope_id IS NOT NULL)
) STRICT;
CREATE INDEX ix_grants_principal ON permission_grants(principal_id, permission) WHERE revoked_at IS NULL;
CREATE INDEX ix_grants_resource ON permission_grants(resource_id) WHERE resource_id IS NOT NULL;
CREATE INDEX ix_grants_authority ON permission_grants(authority_grant_id) WHERE authority_grant_id IS NOT NULL;
-- grant_source and the grant's subject are immutable; only revocation fields may change.
CREATE TRIGGER trg_grants_immutable BEFORE UPDATE ON permission_grants
WHEN NEW.principal_id IS NOT OLD.principal_id OR NEW.permission IS NOT OLD.permission
  OR NEW.scope_type IS NOT OLD.scope_type OR NEW.scope_id IS NOT OLD.scope_id
  OR NEW.resource_id IS NOT OLD.resource_id OR NEW.grant_source IS NOT OLD.grant_source
  OR NEW.granted_by IS NOT OLD.granted_by OR NEW.authority_grant_id IS NOT OLD.authority_grant_id
  OR NEW.created_at IS NOT OLD.created_at OR NEW.expires_at IS NOT OLD.expires_at
  OR (OLD.revoked_at IS NOT NULL)
BEGIN SELECT RAISE(ABORT, 'permission grants are immutable except for revocation'); END;
CREATE TRIGGER trg_grants_no_delete BEFORE DELETE ON permission_grants
BEGIN SELECT RAISE(ABORT, 'permission grants are revoked, not deleted'); END;

CREATE TABLE trust_anchors (
  id                   TEXT PRIMARY KEY,
  organization_id      TEXT NULL,
  anchor_kind          TEXT NOT NULL CHECK (anchor_kind IN ('organization_policy','package_publisher','local_publisher')),
  key_id               TEXT NOT NULL,
  algorithm            TEXT NOT NULL CHECK (algorithm = 'Ed25519'),
  public_key           BLOB NOT NULL CHECK (length(public_key) = 32),
  publisher_id         TEXT NULL,
  status               TEXT NOT NULL CHECK (status IN ('pending','active','retired','revoked')),
  valid_from           TEXT NOT NULL,
  valid_until          TEXT NULL,
  introduced_by_key_id TEXT NULL,
  created_at           TEXT NOT NULL,
  updated_at           TEXT NOT NULL
) STRICT;
CREATE UNIQUE INDEX ux_trust_anchors_key ON trust_anchors(ifnull(organization_id, ''), key_id);

CREATE TABLE policy_bundles (
  id              TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL,
  policy_sequence INTEGER NOT NULL CHECK (policy_sequence > 0),
  schema_version  TEXT NOT NULL,
  issued_at       TEXT NOT NULL,
  received_at     TEXT NOT NULL,
  verified_at     TEXT NULL,
  signing_key_id  TEXT NOT NULL,
  manifest_json   TEXT NOT NULL CHECK (json_valid(manifest_json)),
  signature       BLOB NOT NULL,
  bundle_hash     TEXT NOT NULL CHECK (length(bundle_hash) = 64),
  status          TEXT NOT NULL CHECK (status IN ('received','verified','active','rejected','superseded')),
  rejection_code  TEXT NULL,
  UNIQUE (organization_id, policy_sequence)
) STRICT;
CREATE INDEX ix_policy_bundles_seq ON policy_bundles(organization_id, policy_sequence DESC);
CREATE INDEX ix_policy_bundles_status ON policy_bundles(status);

CREATE TABLE policy_state (
  singleton_id       INTEGER PRIMARY KEY CHECK (singleton_id = 1),
  organization_id    TEXT NULL,
  active_bundle_id   TEXT NULL REFERENCES policy_bundles(id),
  active_sequence    INTEGER NOT NULL DEFAULT 0 CHECK (active_sequence >= 0),
  policy_generation  INTEGER NOT NULL DEFAULT 0 CHECK (policy_generation >= 0),
  last_verified_at   TEXT NULL,
  freshness_deadline TEXT NULL,
  updated_at         TEXT NOT NULL
) STRICT;
CREATE TRIGGER trg_policy_state_no_rollback BEFORE UPDATE OF active_sequence ON policy_state
WHEN NEW.active_sequence < OLD.active_sequence
BEGIN SELECT RAISE(ABORT, 'policy sequence rollback rejected'); END;

CREATE TABLE acknowledgments (
  id                  TEXT PRIMARY KEY,
  requirement_id      TEXT NOT NULL,
  resource_id         TEXT NULL REFERENCES resources(id),
  revision_id         TEXT NULL REFERENCES resource_revisions(id),
  principal_id        TEXT NOT NULL REFERENCES principals(id),
  agent_instance_id   TEXT NULL REFERENCES agent_instances(id),
  event_kind          TEXT NOT NULL DEFAULT 'employee_acknowledgment' CHECK (event_kind IN ('employee_acknowledgment','administrator_approval')),
  acknowledged_at     TEXT NOT NULL,
  evidence_type       TEXT NOT NULL,
  evidence_json       TEXT NOT NULL CHECK (json_valid(evidence_json)),
  verification_status TEXT NOT NULL CHECK (verification_status IN ('verified','unverified','rejected')),
  created_at          TEXT NOT NULL
) STRICT;
CREATE INDEX ix_ack_principal ON acknowledgments(principal_id, requirement_id);
CREATE INDEX ix_ack_status ON acknowledgments(verification_status, requirement_id);
CREATE TRIGGER trg_ack_immutable BEFORE UPDATE ON acknowledgments
BEGIN SELECT RAISE(ABORT, 'acknowledgments are append-only'); END;
CREATE TRIGGER trg_ack_no_delete BEFORE DELETE ON acknowledgments
BEGIN SELECT RAISE(ABORT, 'acknowledgments are append-only'); END;

-- Append-only audit with a hash chain (tamper-evident, NOT tamper-proof; DB spec §9).
CREATE TABLE audit_events (
  id                 TEXT PRIMARY KEY,
  event_sequence     INTEGER NOT NULL UNIQUE CHECK (event_sequence > 0),
  occurred_at        TEXT NOT NULL,
  recorded_at        TEXT NOT NULL,
  actor_principal_id TEXT NULL REFERENCES principals(id),
  machine_id         TEXT NULL REFERENCES machines(id),
  agent_instance_id  TEXT NULL REFERENCES agent_instances(id),
  event_type         TEXT NOT NULL CHECK (length(event_type) BETWEEN 3 AND 128),
  target_type        TEXT NULL,
  target_id          TEXT NULL,
  result             TEXT NOT NULL CHECK (result IN ('success','denied','failed','informational')),
  reason_code        TEXT NULL,
  correlation_id     TEXT NULL,
  policy_sequence    INTEGER NULL,
  details_json       TEXT NOT NULL CHECK (json_valid(details_json)),
  prev_hash          TEXT NOT NULL CHECK (length(prev_hash) = 64),
  event_hash         TEXT NOT NULL CHECK (length(event_hash) = 64)
) STRICT;
CREATE INDEX ix_audit_occurred ON audit_events(occurred_at);
CREATE INDEX ix_audit_type ON audit_events(event_type, occurred_at);
CREATE INDEX ix_audit_target ON audit_events(target_type, target_id);
CREATE TRIGGER trg_audit_no_update BEFORE UPDATE ON audit_events
BEGIN SELECT RAISE(ABORT, 'audit events are append-only'); END;
CREATE TRIGGER trg_audit_no_delete BEFORE DELETE ON audit_events
BEGIN SELECT RAISE(ABORT, 'audit events are append-only'); END;

CREATE TABLE change_log (
  sequence       INTEGER PRIMARY KEY AUTOINCREMENT,
  entity_type    TEXT NOT NULL,
  entity_id      TEXT NOT NULL,
  change_type    TEXT NOT NULL CHECK (change_type IN ('created','updated','deleted','revoked','policy_changed')),
  changed_at     TEXT NOT NULL,
  generation     INTEGER NOT NULL,
  correlation_id TEXT NULL
) STRICT;
CREATE INDEX ix_change_log_entity ON change_log(entity_type, entity_id, sequence);

CREATE TABLE import_jobs (
  id                     TEXT PRIMARY KEY,
  package_hash           TEXT NOT NULL CHECK (length(package_hash) = 64),
  source                 TEXT NOT NULL,
  operation              TEXT NOT NULL CHECK (operation IN ('copy','install_update')),
  status                 TEXT NOT NULL CHECK (status IN ('received','validating','validated','rejected','committed','failed')),
  validation_report_json TEXT NULL CHECK (validation_report_json IS NULL OR json_valid(validation_report_json)),
  created_at             TEXT NOT NULL,
  updated_at             TEXT NOT NULL,
  created_by             TEXT NOT NULL REFERENCES principals(id),
  committed_at           TEXT NULL
) STRICT;
CREATE INDEX ix_import_jobs_status ON import_jobs(status, created_at);

-- Derived retrieval index for the current revision of each resource. Maintained
-- in the same transaction as revision changes; never authoritative (rebuildable).
CREATE TABLE resource_index (
  resource_id   TEXT PRIMARY KEY REFERENCES resources(id),
  revision_id   TEXT NOT NULL REFERENCES resource_revisions(id),
  name          TEXT NOT NULL,
  name_fold     TEXT NOT NULL,
  category      TEXT NULL,
  tags_json     TEXT NOT NULL CHECK (json_valid(tags_json)),
  tier          INTEGER NOT NULL CHECK (tier IN (1,2)),
  priority      INTEGER NOT NULL CHECK (priority BETWEEN 0 AND 1000),
  content_size  INTEGER NOT NULL CHECK (content_size >= 0),
  terms         TEXT NOT NULL
) STRICT;
CREATE INDEX ix_resource_index_tier ON resource_index(tier, priority DESC);
CREATE INDEX ix_resource_index_name ON resource_index(name_fold);

CREATE TABLE resource_index_terms (
  term        TEXT NOT NULL,
  resource_id TEXT NOT NULL REFERENCES resources(id),
  PRIMARY KEY (term, resource_id)
) STRICT, WITHOUT ROWID;

-- API idempotency (API spec §17), retained >= 24h.
CREATE TABLE idempotency_records (
  principal_id  TEXT NOT NULL,
  method        TEXT NOT NULL,
  key           TEXT NOT NULL,
  request_hash  TEXT NOT NULL CHECK (length(request_hash) = 64),
  status        TEXT NOT NULL CHECK (status IN ('completed')),
  response_json TEXT NOT NULL CHECK (json_valid(response_json)),
  created_at    TEXT NOT NULL,
  expires_at    TEXT NOT NULL,
  PRIMARY KEY (principal_id, method, key)
) STRICT;
CREATE INDEX ix_idempotency_expiry ON idempotency_records(expires_at);

-- Content transfers (API spec §13).
CREATE TABLE transfers (
  id                TEXT PRIMARY KEY,
  principal_id      TEXT NOT NULL REFERENCES principals(id),
  agent_instance_id TEXT NULL REFERENCES agent_instances(id),
  connection_id     TEXT NOT NULL,
  direction         TEXT NOT NULL CHECK (direction IN ('upload','download')),
  purpose           TEXT NOT NULL,
  content_size      INTEGER NOT NULL CHECK (content_size >= 0),
  sha256            TEXT NOT NULL CHECK (length(sha256) = 64),
  media_type        TEXT NOT NULL,
  received_bytes    INTEGER NOT NULL DEFAULT 0,
  next_chunk_index  INTEGER NOT NULL DEFAULT 0,
  status            TEXT NOT NULL CHECK (status IN ('open','finished','cancelled','expired','failed')),
  source_blob       TEXT NULL,
  created_at        TEXT NOT NULL,
  expires_at        TEXT NOT NULL,
  finished_at       TEXT NULL
) STRICT;
CREATE INDEX ix_transfers_status ON transfers(status, expires_at);
