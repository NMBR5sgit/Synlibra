-- Synlibra Core schema version 2: authorization generation triggers.
-- AUTHZ §12.1 step 2 and §13.3: every change that can alter an authorization
-- decision advances authorization.generation in the same transaction. The
-- authorization engine validates cached decisions against this counter, so
-- no code path can forget an invalidation. policy_state.policy_generation is
-- the separate policy counter (AUTHZ §13.2).

-- Ensure the counter exists (databases initialized before v2 already have it).
INSERT INTO core_settings(key, value_json, updated_at, updated_by)
SELECT 'authorization.generation', '1', strftime('%Y-%m-%dT%H:%M:%fZ','now'), NULL
WHERE NOT EXISTS (SELECT 1 FROM core_settings WHERE key = 'authorization.generation')
  AND EXISTS (SELECT 1 FROM core_settings WHERE key = 'core.instance_id');

CREATE TRIGGER trg_authz_gen_grant_insert AFTER INSERT ON permission_grants
BEGIN UPDATE core_settings SET value_json = CAST(CAST(value_json AS INTEGER) + 1 AS TEXT),
  updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE key = 'authorization.generation'; END;

CREATE TRIGGER trg_authz_gen_grant_update AFTER UPDATE ON permission_grants
BEGIN UPDATE core_settings SET value_json = CAST(CAST(value_json AS INTEGER) + 1 AS TEXT),
  updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE key = 'authorization.generation'; END;

CREATE TRIGGER trg_authz_gen_principal AFTER UPDATE OF status, principal_type, source, id_namespace, external_id ON principals
BEGIN UPDATE core_settings SET value_json = CAST(CAST(value_json AS INTEGER) + 1 AS TEXT),
  updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE key = 'authorization.generation'; END;

CREATE TRIGGER trg_authz_gen_membership_insert AFTER INSERT ON principal_memberships
BEGIN UPDATE core_settings SET value_json = CAST(CAST(value_json AS INTEGER) + 1 AS TEXT),
  updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE key = 'authorization.generation'; END;

CREATE TRIGGER trg_authz_gen_membership_delete AFTER DELETE ON principal_memberships
BEGIN UPDATE core_settings SET value_json = CAST(CAST(value_json AS INTEGER) + 1 AS TEXT),
  updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE key = 'authorization.generation'; END;

CREATE TRIGGER trg_authz_gen_agent AFTER UPDATE OF status, capability_level, capabilities_json, principal_id, user_principal_id, machine_id ON agent_instances
BEGIN UPDATE core_settings SET value_json = CAST(CAST(value_json AS INTEGER) + 1 AS TEXT),
  updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE key = 'authorization.generation'; END;

CREATE TRIGGER trg_authz_gen_machine AFTER UPDATE OF status, organization_id, enrollment_id ON machines
BEGIN UPDATE core_settings SET value_json = CAST(CAST(value_json AS INTEGER) + 1 AS TEXT),
  updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE key = 'authorization.generation'; END;

CREATE TRIGGER trg_authz_gen_resource AFTER UPDATE OF lifecycle_state, scope, organization_id, owner_principal_id, trust_level ON resources
BEGIN UPDATE core_settings SET value_json = CAST(CAST(value_json AS INTEGER) + 1 AS TEXT),
  updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE key = 'authorization.generation'; END;

CREATE TRIGGER trg_authz_gen_policy AFTER UPDATE OF organization_id, active_bundle_id, active_sequence, policy_generation ON policy_state
BEGIN UPDATE core_settings SET value_json = CAST(CAST(value_json AS INTEGER) + 1 AS TEXT),
  updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE key = 'authorization.generation'; END;

-- Creations also change decisions (a cached "not found" / "unknown identity"
-- denial must not survive the record being created).
CREATE TRIGGER trg_authz_gen_principal_insert AFTER INSERT ON principals
BEGIN UPDATE core_settings SET value_json = CAST(CAST(value_json AS INTEGER) + 1 AS TEXT),
  updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE key = 'authorization.generation'; END;

CREATE TRIGGER trg_authz_gen_machine_insert AFTER INSERT ON machines
BEGIN UPDATE core_settings SET value_json = CAST(CAST(value_json AS INTEGER) + 1 AS TEXT),
  updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE key = 'authorization.generation'; END;

CREATE TRIGGER trg_authz_gen_agent_insert AFTER INSERT ON agent_instances
BEGIN UPDATE core_settings SET value_json = CAST(CAST(value_json AS INTEGER) + 1 AS TEXT),
  updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE key = 'authorization.generation'; END;

CREATE TRIGGER trg_authz_gen_resource_insert AFTER INSERT ON resources
BEGIN UPDATE core_settings SET value_json = CAST(CAST(value_json AS INTEGER) + 1 AS TEXT),
  updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE key = 'authorization.generation'; END;
