// Generates schemas/api/1.0/methods/resource.*.json. Run with:
//   node scripts/gen-resource-method-schemas.mjs
// The output is checked in; TestMethodSchemasMatchImplementation keeps the
// property sets equal to the Go params/result structs.
import { writeFileSync } from "node:fs";
import { join } from "node:path";

const dir = join(import.meta.dirname, "..", "schemas", "api", "1.0", "methods");
const uuid = { type: "string", pattern: "^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$" };
const nullable = (ref) => ({ oneOf: [{ $ref: ref }, { type: "null" }] });
const states = ["draft", "pending_validation", "active", "inactive", "archived", "quarantined", "deprecated", "deleted"];
const types = ["collection", "configuration", "document", "fact", "mcp_server", "skill", "standing_rule", "template", "tool_definition", "workflow"];
const reason = { type: "string", minLength: 1, maxLength: 1024 };
const warning = {
  type: "object", additionalProperties: false, required: ["code", "path"],
  properties: { code: { type: "string" }, path: { type: "string" } },
};
const documentRef = {
  type: "object",
  description: "Authored RPS document (schemas/resource/1.0.0/resource.schema.json $defs/authored): the envelope without the Core-managed resource.id, revision_id, revision_sequence, created_at and updated_at.",
};
const retrieval = {
  type: ["object", "null"],
  description: "Core-local retrieval profile (R-10, R-15): tier 1|2, priority 0-1000, matching (synlibra.match 1.0.0), triggers, unknown_context, conflict_group, conflicts_with, supersedes. For standing_rule only triggers and the conflict declarations are accepted; the rest derives from payload.rule. Tier 1 needs trust locally_trusted or higher, otherwise the resource is indexed as Tier 2 with a warning.",
};
const mutationResult = {
  type: "object", additionalProperties: false,
  required: ["resource_id", "revision_id", "revision_sequence", "lifecycle_state", "trust_level", "effective_tier", "change_sequence", "warnings"],
  properties: {
    resource_id: { $ref: "#/$defs/uuid" },
    revision_id: { $ref: "#/$defs/uuid" },
    revision_sequence: { type: "integer", minimum: 1 },
    lifecycle_state: { enum: states },
    trust_level: { enum: ["untrusted", "verified", "locally_trusted", "organization_trusted", "system_trusted"] },
    effective_tier: { enum: [1, 2] },
    change_sequence: { type: "integer" },
    warnings: { type: "array", items: { $ref: "#/$defs/warning" } },
  },
};
const summary = {
  type: "object", additionalProperties: false,
  required: ["id", "type", "name", "version", "revision_id", "revision_sequence", "scope", "trust_level", "lifecycle_state", "owner_principal_id", "tags", "tier", "priority", "updated_at"],
  properties: {
    id: { $ref: "#/$defs/uuid" },
    type: { enum: types },
    name: { type: "string" },
    version: { type: "string" },
    revision_id: { $ref: "#/$defs/uuid" },
    revision_sequence: { type: "integer", minimum: 1 },
    scope: { enum: ["personal", "local_shared", "organization"] },
    trust_level: { type: "string" },
    lifecycle_state: { enum: states },
    owner_principal_id: { type: "string" },
    tags: { type: "array", items: { type: "string" } },
    tier: { enum: [1, 2], description: "Effective tier." },
    priority: { type: "integer" },
    updated_at: { type: "string" },
  },
};
const content = {
  type: ["object", "null"], additionalProperties: false, required: ["delivery", "value"],
  properties: { delivery: { const: "inline" }, value: { type: "object", description: "Full RPS document with managed fields injected." } },
};

function schema(name, description, params, result, extra = {}) {
  return {
    $schema: "https://json-schema.org/draft/2020-12/schema",
    $id: `https://schemas.synlibra.invalid/api/1.0/methods/${name}.json`,
    title: name,
    description,
    $defs: { uuid, warning, ...extra, params: { type: "object", additionalProperties: false, ...params }, result },
  };
}

const files = {
  "resource.create": schema("resource.create",
    "Core API spec 9.1, R-15. Requires resource.create on the target scope (personal: the caller's user; local_shared: this machine; organization: the verified organization). Creates the resource and revision 1 atomically. initial_state draft (default) or active (additionally requires resource.activate and resolvable required dependencies). Agent-authored content is untrusted. Supports idempotency_key.",
    {
      required: ["document", "expected_scope", "change_reason"],
      properties: {
        document: documentRef,
        expected_scope: { enum: ["personal", "local_shared", "organization"] },
        change_reason: reason,
        retrieval,
        initial_state: { enum: ["draft", "active"] },
      },
    }, mutationResult),
  "resource.update": schema("resource.update",
    "Core API spec 9.2. Requires resource.revise. Always creates a new immutable revision; expected_revision_id must equal the current revision (else CORE.RESOURCE.REVISION_CONFLICT with details.current_revision_id). The resource type cannot change. An agent edit resets trust to untrusted; a direct human edit sets locally_trusted. Supports idempotency_key.",
    {
      required: ["resource_id", "expected_revision_id", "document", "change_reason"],
      properties: {
        resource_id: { $ref: "#/$defs/uuid" },
        expected_revision_id: { $ref: "#/$defs/uuid" },
        document: documentRef,
        retrieval,
        change_reason: reason,
      },
    }, mutationResult),
  "resource.set_state": schema("resource.set_state",
    "Core API spec 9.3, R-15 transition table. Each transition needs its own permission (quarantine, release, delete and restore are separate sensitive permissions). Invalid or same-state transitions return CORE.RESOURCE.INVALID_STATE and are audited. Activation requires resolvable required dependencies and active required static collection members. Supports idempotency_key.",
    {
      required: ["resource_id", "expected_revision_id", "new_state", "reason"],
      properties: {
        resource_id: { $ref: "#/$defs/uuid" },
        expected_revision_id: { $ref: "#/$defs/uuid" },
        new_state: { enum: states },
        reason,
      },
    }, mutationResult),
  "resource.get": schema("resource.get",
    "Core API spec 8.1. Requires resource.read; unreadable resources are CORE.RESOURCE.NOT_FOUND, quarantined ones CORE.RESOURCE.QUARANTINED. include_content defaults to true; content is always inline (documents are at most 64 KiB, R-15).",
    {
      required: ["resource_id"],
      properties: {
        resource_id: { $ref: "#/$defs/uuid" },
        revision_id: nullable("#/$defs/uuid"),
        include_content: { type: "boolean" },
      },
    }, {
      type: "object", additionalProperties: false, required: ["resource", "content"],
      properties: { resource: { $ref: "#/$defs/summary" }, content: { $ref: "#/$defs/content" } },
    }, { summary, content }),
  "resource.get_revision": schema("resource.get_revision",
    "Core API spec 9.4. Returns an immutable historical revision without changing the current revision. Requires resource.read on the resource.",
    {
      required: ["resource_id", "revision_id"],
      properties: {
        resource_id: { $ref: "#/$defs/uuid" },
        revision_id: { $ref: "#/$defs/uuid" },
        include_content: { type: "boolean" },
      },
    }, {
      type: "object", additionalProperties: false, required: ["resource", "revision", "content"],
      properties: { resource: { $ref: "#/$defs/summary" }, revision: { $ref: "#/$defs/revision" }, content: { $ref: "#/$defs/content" } },
    }, {
      summary, content,
      revision: {
        type: "object", additionalProperties: false,
        required: ["id", "revision_sequence", "parent_revision_id", "is_current", "created_at", "created_by", "change_reason", "content_hash", "content_size", "validation_status", "warnings"],
        properties: {
          id: { $ref: "#/$defs/uuid" },
          revision_sequence: { type: "integer", minimum: 1 },
          parent_revision_id: nullable("#/$defs/uuid"),
          is_current: { type: "boolean" },
          created_at: { type: "string" },
          created_by: { type: "string" },
          change_reason: { type: "string" },
          content_hash: { type: "string", pattern: "^[0-9a-f]{64}$" },
          content_size: { type: "integer", minimum: 0 },
          validation_status: { type: "string" },
          warnings: { type: "array", items: { $ref: "#/$defs/warning" } },
        },
      },
    }),
  "resource.list": schema("resource.list",
    "Core API spec 8.2. Requires resource.list on the caller's user scope; results are filtered by resource.read. Ordered by case-folded name then ID. page_size 1-500 (default 100). Default states: all except deleted. The continuation token is opaque, encrypted, bound to the filters and valid only for the running Core process; a null token means the listing is complete. Content is never included.",
    {
      properties: {
        filters: {
          type: ["object", "null"], additionalProperties: false,
          properties: {
            resource_types: { type: ["array", "null"], maxItems: 32, uniqueItems: true, items: { enum: types } },
            lifecycle_states: { type: ["array", "null"], maxItems: 8, uniqueItems: true, items: { enum: states } },
            tags_all: { type: ["array", "null"], maxItems: 32, uniqueItems: true, items: { type: "string", minLength: 1, maxLength: 128 } },
            scopes: { type: ["array", "null"], maxItems: 3, uniqueItems: true, items: { enum: ["personal", "local_shared", "organization"] } },
          },
        },
        page_size: { type: "integer", minimum: 1, maximum: 500 },
        continuation_token: { type: ["string", "null"], maxLength: 1024 },
        sort: { enum: ["name_ascending"] },
      },
    }, {
      type: "object", additionalProperties: false, required: ["resources", "continuation_token", "change_sequence"],
      properties: {
        resources: { type: "array", items: { $ref: "#/$defs/summary" } },
        continuation_token: { type: ["string", "null"] },
        change_sequence: { type: "integer" },
      },
    }, { summary }),
  "resource.resolve_dependencies": schema("resource.resolve_dependencies",
    "Core API spec 9.5. Resolves the direct dependencies of the current (or a given) revision against local state only; nothing is fetched. A dependency the caller cannot read is reported as missing. Deprecated targets resolve with a warning.",
    {
      required: ["resource_id"],
      properties: { resource_id: { $ref: "#/$defs/uuid" }, revision_id: nullable("#/$defs/uuid") },
    }, {
      type: "object", additionalProperties: false,
      required: ["resource_id", "revision_id", "status", "dependencies", "missing_required_count", "missing_optional_count", "warnings"],
      properties: {
        resource_id: { $ref: "#/$defs/uuid" },
        revision_id: { $ref: "#/$defs/uuid" },
        status: { enum: ["resolved", "resolved_with_missing_optional", "unresolved"] },
        dependencies: { type: "array", items: { $ref: "#/$defs/resolution" } },
        missing_required_count: { type: "integer", minimum: 0 },
        missing_optional_count: { type: "integer", minimum: 0 },
        warnings: { type: "array", items: { type: "string" } },
      },
    }, {
      resolution: {
        type: "object", additionalProperties: false,
        required: ["resource_id", "required", "version_constraint", "publisher_id", "pinned_revision_id", "status", "resolved_revision_id", "resolved_version", "deprecated"],
        properties: {
          resource_id: { $ref: "#/$defs/uuid" },
          required: { type: "boolean" },
          version_constraint: { type: "string" },
          publisher_id: { type: ["string", "null"] },
          pinned_revision_id: nullable("#/$defs/uuid"),
          status: { enum: ["resolved", "missing", "unavailable", "version_mismatch", "publisher_mismatch", "pinned_revision_mismatch"] },
          resolved_revision_id: nullable("#/$defs/uuid"),
          resolved_version: { type: ["string", "null"] },
          deprecated: { type: "boolean" },
        },
      },
    }),
};

for (const [name, s] of Object.entries(files)) {
  writeFileSync(join(dir, `${name}.json`), JSON.stringify(s, null, 2) + "\n");
}
