// Generates the Phase 7/8 retrieval and governance method schemas. Run with:
//   node scripts/gen-governance-method-schemas.mjs
// The output is checked in; TestMethodSchemasMatchImplementation keeps the
// property sets equal to the Go params/result structs.
import { writeFileSync } from "node:fs";
import { join } from "node:path";

const dir = join(import.meta.dirname, "..", "schemas", "api", "1.0", "methods");
const uuid = { type: "string", pattern: "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$" };
const types = ["collection", "configuration", "document", "fact", "mcp_server", "skill", "standing_rule", "template", "tool_definition", "workflow"];
const nstr = { type: ["string", "null"] };
const objs = (description) => ({ type: "array", items: { type: "object" }, description });

const schema = (name, description, defs) => ({
  $schema: "https://json-schema.org/draft/2020-12/schema",
  $id: `https://schemas.synlibra.invalid/api/1.0/methods/${name}.json`,
  title: name,
  description,
  $defs: defs,
});
const closed = (properties, required = Object.keys(properties)) => ({ type: "object", additionalProperties: false, required, properties });
const params = (properties) => ({ type: "object", additionalProperties: false, properties });

const matchContext = {
  type: ["object", "null"],
  description: "Matching inputs (MATCH 4.2): request_type, application_name, task_categories, task_tags, project_id, project_tags, language, frameworks, file_types, environment_tags, explicit_resource_ids, exclusions. These are inputs, never proof of identity or authorization. Verified fields (principal, machine, agent, organization, teams) are established by Core and are rejected if supplied. Limits: lists 256 items, 1024 in total, identifiers 1-256 bytes, text 1024 characters, whole context 64 KiB.",
};
const status = ["complete", "complete_with_warnings", "incomplete", "blocked"];
const evalStatus = ["complete", "complete_with_optional_omissions", "degraded", "mandatory_context_overflow", "conflict", "mandatory_context_incomplete", "blocked", "failed"];

const refs = (d) => objs(d);
const retrieveResult = closed({
  retrieval_id: { $ref: "#/$defs/uuid" },
  status: { enum: status },
  evaluation_status: { enum: evalStatus },
  mandatory_complete: { type: "boolean" },
  mandatory_resources: refs("Tier 1 references in presentation order (authority, priority, ID). Never filtered or ranked away."),
  conditional_resources: refs("Tier 2 references in documented deterministic order."),
  dependencies: refs("Resolved dependencies delivered with their dependents; each keeps its own authority."),
  omissions: refs("Resources not delivered, with reasons; only resources the caller may read are named."),
  conflicts: refs("Declared conflicts and how authority resolved them."),
  requirements: refs("Acknowledgment requirements and states."),
  blocking_requirements: refs("Requirements that block managed operations."),
  errors: refs("Structured evaluation errors (MATCH 15.1)."),
  delivery: { type: "object", description: "Budget and enforcement facts; enforcement_verified is always false." },
  mandatory_resource_count: { type: "integer", minimum: 0 },
  optional_resource_count: { type: "integer", minimum: 0 },
  omitted_resource_count: { type: "integer", minimum: 0 },
  change_sequence: { type: "integer" },
  policy_generation: { type: "integer" },
  matching_language_version: { type: "string" },
  context_fields: refs("Context fields evaluated, with their source (core_verified, agent_supplied, ...); values are not echoed."),
});

const files = {
  "resource.retrieve": schema("resource.retrieve",
    "Core API spec 8.3, R-17. Evaluates the caller's whole context in one snapshot: every applicable Tier 1 rule (never truncated, never filtered), then Tier 2 resources in deterministic order within the byte budget (limits.maximum_content_bytes of canonical JSON, default none) and result limit (limits.maximum_results 1-1000, default none: every matching Tier 2 resource is returned). Requires resource.list on the caller's user scope; each resource is filtered by resource.read. status complete_with_warnings only for optional omissions; incomplete when mandatory content cannot be delivered; blocked on unresolved conflict or acknowledgment requirement. Statuses other than complete are audited. include_content defaults to true.",
    {
      uuid,
      params: params({
        context: matchContext,
        query: { type: "string", maxLength: 4096, description: "Free text matched against Tier 2 triggers only (whole normalized terms). Never selects Tier 1." },
        resource_types: { type: ["array", "null"], maxItems: 32, uniqueItems: true, items: { enum: types }, description: "Restricts Tier 2 only; Tier 1 is never filtered." },
        limits: { type: ["object", "null"], additionalProperties: false, properties: {
          maximum_results: { type: "integer", minimum: 1, maximum: 1000 },
          maximum_content_bytes: { type: "integer", minimum: 1 } } },
        include_dependencies: { type: ["boolean", "null"] },
        include_content: { type: ["boolean", "null"] },
      }),
      result: retrieveResult,
    }),
  "resource.evaluate_rules": schema("resource.evaluate_rules",
    "Core API spec 8.4, R-06, R-17. Evaluates standing rules (Tier 1 and matching Tier 2) without content. decision: allow | deny | require_acknowledgment | conflict | incomplete; only allow is permissive, and an allow is an evaluation result, never proof that a host enforced anything (enforcement.enforcement_verified is always false). operation_id is echoed. Requires resource.list on the caller's user scope.",
    {
      uuid,
      params: params({
        context: matchContext,
        query: { type: "string", maxLength: 4096 },
        operation_id: { oneOf: [{ $ref: "#/$defs/uuid" }, { type: "null" }] },
      }),
      result: closed({
        decision: { enum: ["allow", "deny", "require_acknowledgment", "conflict", "incomplete"] },
        completeness: { enum: status },
        evaluation_status: { enum: evalStatus },
        matched_rules: refs("Standing rules selected, Tier 1 first."),
        mandatory_requirements: refs("Blocking acknowledgment requirements."),
        conflicts: refs("Declared conflicts."),
        errors: refs("Structured evaluation errors."),
        enforcement: { type: "object" },
        operation_id: { oneOf: [{ $ref: "#/$defs/uuid" }, { type: "null" }] },
        policy_generation: { type: "integer" },
        change_sequence: { type: "integer" },
        decision_id: { $ref: "#/$defs/uuid" },
      }),
    }),
  "acknowledgment.get_status": schema("acknowledgment.get_status",
    "Core API spec 11.1. Requirements applicable to the caller's person with their states (required, acknowledged_unverified, acknowledgment_rejected, revision_changed, verified, expired, rescinded, exception_applies). determinable=false means requirements cannot be determined (an organization is enrolled but no verified policy source is available); an empty list then means unknown, not none. Requires acknowledgment.view on the caller's user scope.",
    {
      params: params({}),
      result: closed({ requirements: refs("Requirement states."), blocking: { type: "boolean" }, determinable: { type: "boolean" } }),
    }),
  "acknowledgment.submit": schema("acknowledgment.submit",
    "Core API spec 11.2. Records an acknowledgment for the caller's person (never another identity or a caller-supplied time). Verified only when Core can establish the user action: a direct local session with evidence interactive_local, or an agent of capability level 2+ with host_verified_user_action and a host_event_id. Anything else is stored as unverified and never satisfies a requirement. CORE.ACK.INVALID when the requirement is unknown, rescinded or bound to another revision. Requires acknowledgment.record. Supports idempotency keys.",
    {
      uuid,
      params: params({
        requirement_id: { type: "string", minLength: 1, maxLength: 256 },
        revision_id: { oneOf: [{ $ref: "#/$defs/uuid" }, { type: "null" }] },
        evidence: { type: "object", additionalProperties: false, required: ["type"], properties: {
          type: { enum: ["interactive_local", "host_verified_user_action", "host_reported"] },
          host_event_id: { type: ["string", "null"], minLength: 1, maxLength: 256 } } },
      }),
      result: closed({ acknowledgment_id: { $ref: "#/$defs/uuid" }, verification_status: { enum: ["verified", "unverified"] }, requirement_status: { type: "string" } }),
    }),
  "policy.get_status": schema("policy.get_status",
    "Core API spec 12.1. Enrollment, active sequence, generation, last verification, freshness deadline and whether synchronization is required. Standalone installations report not_enrolled / not_applicable. Never exposes signing material. Requires policy.view.",
    {
      params: params({}),
      result: closed({
        enrollment_status: { enum: ["not_enrolled", "enrolled"] },
        organization_id: nstr,
        active_sequence: { type: "integer" },
        policy_generation: { type: "integer" },
        last_verified_at: nstr,
        freshness_deadline: nstr,
        verification_status: { enum: ["not_applicable", "none", "verified"] },
        sync_required: { type: "boolean" },
        within_offline_period: { type: "boolean" },
      }),
    }),
  "policy.get_requirements": schema("policy.get_requirements",
    "Core API spec 12.2. Applicable mandatory requirements. An empty list means no restrictions only when policy_evaluation is complete; an enrolled installation without a verified, fresh policy and requirement source reports incomplete with a reason. Requires policy.view.",
    {
      params: params({}),
      result: closed({
        policy_evaluation: { enum: ["complete", "incomplete"] },
        reason: nstr,
        requirements: { type: "array", items: closed({
          kind: { enum: ["acknowledgment", "policy_freshness"] }, requirement_id: nstr, state: { type: "string" }, blocking: { type: "boolean" }, resource_id: nstr }) },
        policy_generation: { type: "integer" },
        change_sequence: { type: "integer" },
      }),
    }),
  "changes.get_since": schema("changes.get_since",
    "Core API spec 14.1. Committed changes after after_sequence (maximum_results 1-1000, default 500). entity_id is disclosed only for resources the caller may read or owns; other entries are redacted but still signal that something changed. full_refresh=true when after_sequence is older than the retained history or ahead of Core: discard caches and reload. Resume from last_sequence. Changes are not authorization decisions. Requires resource.list.",
    {
      params: params({ after_sequence: { type: "integer", minimum: 0 }, maximum_results: { type: "integer", minimum: 1, maximum: 1000 } }),
      result: closed({
        changes: { type: "array", items: closed({
          sequence: { type: "integer" }, entity_type: { type: "string" }, entity_id: nstr, change_type: { type: "string" }, changed_at: { type: "string" }, generation: { type: "integer" } }) },
        latest_sequence: { type: "integer" },
        last_sequence: { type: "integer" },
        has_more: { type: "boolean" },
        full_refresh: { type: "boolean" },
      }),
    }),
  "audit.get_events": schema("audit.get_events",
    "Core API spec 15.1. Read-only audit records after after_sequence (maximum_results 1-1000, default 100). Requires audit.read on the caller's user scope; without audit.read at global scope only events of the caller's person and their agents are returned (scope restriction applies before records are read). Resume from last_sequence.",
    {
      params: params({
        after_sequence: { type: "integer", minimum: 0 },
        maximum_results: { type: "integer", minimum: 1, maximum: 1000 },
        filters: { type: ["object", "null"], additionalProperties: false, properties: {
          event_types: { type: ["array", "null"], maxItems: 32, items: { type: "string", minLength: 3, maxLength: 128 } },
          target_id: { type: ["string", "null"], minLength: 1, maxLength: 128 } } },
      }),
      result: closed({ events: objs("Audit events (id, event_sequence, event_type, result, details, hash chain ...)."), last_sequence: { type: "integer" }, has_more: { type: "boolean" } }),
    }),
  "maintenance.health_check": schema("maintenance.health_check",
    "Core API spec 6. Runs the database, foreign-key, audit-chain and blob checks without repairing anything (repair is a CLI action). verify_blob_hashes re-hashes every blob. Requires maintenance.run at global scope.",
    {
      params: params({ verify_blob_hashes: { type: "boolean" } }),
      result: closed({
        state: { type: "string" }, checked_at: { type: "string" }, problems: objs("Problems found (check, code, subject, severity)."),
        blobs_checked: { type: "integer" }, blobs_verified: { type: "integer" }, orphan_blob_files: { type: "integer" },
        abandoned_temp_files: { type: "integer" }, audit_first_bad_sequence: { type: "integer" },
      }),
    }),
  "agent.register": schema("agent.register",
    "Core API spec 5.2, R-19. Registers an agent integration for the calling person. Only a direct person session holding agent.register may register; an agent cannot register agents and connecting grants nothing. requested_capabilities are requests, not grants: resource.retrieval, resource.management and acknowledgment map to scoped grants on the person's user scope; anything else (including lifecycle.interception and execution.control) grants nothing. capability_level is always 1 (advisory); higher levels are a person decision made out of band. The returned agent_instance_id is named in the agent_instance_id envelope field of later requests. Supports idempotency keys.",
    {
      uuid,
      params: params({
        agent_type: { type: "string", minLength: 1, maxLength: 128 },
        agent_name: { type: "string", minLength: 1, maxLength: 256 },
        adapter_version: { type: "string", minLength: 1, maxLength: 64 },
        requested_capabilities: { type: ["array", "null"], maxItems: 32, items: { type: "string", minLength: 1, maxLength: 128 } },
        host_profile: { type: ["object", "null"], additionalProperties: false, properties: {
          host_version: { type: "string", maxLength: 64 },
          supported_events: { type: ["array", "null"], maxItems: 64, items: { type: "string", minLength: 1, maxLength: 128 } } } },
      }),
      result: closed({
        agent_instance_id: { $ref: "#/$defs/uuid" },
        status: { enum: ["active"] },
        capability_level: { type: "integer", minimum: 1, maximum: 3 },
        granted_capabilities: { type: "array", items: { type: "string" } },
        core_api_version: { type: "string" },
      }),
    }),
  "agent.get_status": schema("agent.get_status",
    "Core API spec 5.4. Registration and capability status of the agent instance the session is bound to (bind by naming agent_instance_id in a request envelope). Refused for unknown, revoked, other-machine or other-person instances.",
    {
      params: params({}),
      result: closed({
        agent_instance_id: { type: "string" }, status: { type: "string" }, capability_level: { type: "integer", minimum: 1, maximum: 3 },
        granted_capabilities: { type: "array", items: { type: "string" } }, agent_type: { type: "string" }, adapter_version: { type: "string" },
        registered_at: { type: "string" }, last_seen_at: nstr, core_api_version: { type: "string" },
      }),
    }),
  "agent.heartbeat": schema("agent.heartbeat",
    "Core API spec 6. Records liveness for the bound agent instance and returns the current change_sequence and policy_generation so the agent can notice stale caches. A liveness signal only; it proves nothing about enforcement.",
    {
      params: params({}),
      result: closed({
        agent_instance_id: { type: "string" }, status: { type: "string" }, server_time: { type: "string" },
        change_sequence: { type: "integer" }, policy_generation: { type: "integer" },
      }),
    }),};

for (const [name, s] of Object.entries(files)) {
  writeFileSync(join(dir, `${name}.json`), JSON.stringify(s, null, 2) + "\n");
}
