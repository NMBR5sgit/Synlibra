// Generates schemas/resource/1.0.0/payloads.schema.json (RPS §7) and
// retrieval.schema.json (Core-local retrieval profile, R-10/R-15). Run with:
//   node scripts/gen-resource-payload-schemas.mjs
// TestShapesMatchSchemas keeps every $defs object equal to
// internal/resources.Shapes. Semantic rules that JSON Schema cannot express
// (placeholder declarations, cycle checks, credential references, trust) are
// enforced by Core and documented in the descriptions.
import { writeFileSync } from "node:fs";
import { join } from "node:path";

const dir = join(import.meta.dirname, "..", "schemas", "resource", "1.0.0");
const ident = { type: "string", pattern: "^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$" };
const uuid = { type: "string", pattern: "^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$" };
const text = (min, max) => ({ type: "string", minLength: min, maxLength: max });
const idents = (max) => ({ type: "array", maxItems: max, uniqueItems: true, items: { $ref: "#/$defs/identifier" } });
const obj = (required, properties) => ({ type: "object", additionalProperties: false, required, properties });
const ref = (n) => ({ $ref: `#/$defs/${n}` });
const timestampOrNull = { type: ["string", "null"], format: "date-time" };
const types = ["collection", "configuration", "document", "fact", "mcp_server", "skill", "standing_rule", "template", "tool_definition", "workflow"];
const states = ["draft", "pending_validation", "active", "inactive", "archived", "quarantined", "deprecated", "deleted"];
const matchDoc = {
  type: "object",
  description: "synlibra.match 1.0.0 document {language, version, expression} (MATCH §4, R-15). Validated by Core: depth <= 16, <= 256 nodes, registered fields and operators only.",
  required: ["language", "version", "expression"],
  additionalProperties: false,
  properties: { language: { const: "synlibra.match" }, version: { const: "1.0.0" }, expression: { type: "object" } },
};

const defs = {
  identifier: ident,
  uuid,
  match: matchDoc,
  standing_rule: obj(["rule"], { rule: ref("standing_rule.rule") }),
  "standing_rule.rule": obj(["rule_id", "instruction", "priority", "tier", "matching", "behavior"], {
    rule_id: ref("identifier"),
    instruction: text(1, 16384),
    priority: { type: "integer", minimum: 0, maximum: 1000 },
    tier: { enum: [1, 2] },
    matching: ref("match"),
    behavior: ref("standing_rule.behavior"),
  }),
  "standing_rule.behavior": {
    ...obj(["enforcement", "conflict_handling"], {
      enforcement: { enum: ["mandatory", "advisory"], description: "Author declaration only; organizational authority comes from verified policy." },
      conflict_handling: { enum: ["surface_conflict"] },
      unknown_context: { enum: ["apply", "exclude", "require_clarification", "fail"], description: "exclude is invalid for Tier 1 rules (MATCH §6.4)." },
    }),
  },
  fact: obj(["fact"], { fact: ref("fact.fact") }),
  "fact.fact": obj(["fact_id", "value", "value_type"], {
    fact_id: ref("identifier"),
    value: { description: "Must match value_type." },
    value_type: { enum: ["string", "integer", "number", "boolean", "object", "array"] },
    unit: { type: ["string", "null"], minLength: 1, maxLength: 64 },
    description: { type: "string", maxLength: 8192 },
    validity: ref("fact.validity"),
  }),
  "fact.validity": obj(["effective_from", "effective_until"], { effective_from: timestampOrNull, effective_until: timestampOrNull }),
  skill: obj(["skill"], { skill: ref("skill.skill") }),
  "skill.skill": obj(["skill_id", "summary", "instructions", "activation", "host_requirements"], {
    skill_id: ref("identifier"),
    summary: text(1, 1024),
    instructions: text(1, 60000),
    activation: ref("skill.activation"),
    host_requirements: ref("skill.host_requirements"),
  }),
  "skill.activation": obj(["mode", "matching_rule_ids"], { mode: { enum: ["always", "conditional", "manual"] }, matching_rule_ids: idents(64) }),
  "skill.host_requirements": obj(["required_capabilities", "optional_capabilities"], { required_capabilities: idents(64), optional_capabilities: idents(64) }),
  tool_definition: obj(["tool"], { tool: ref("tool_definition.tool") }),
  "tool_definition.tool": obj(["tool_id", "description", "input_schema", "output_schema", "execution"], {
    tool_id: ref("identifier"),
    description: text(1, 8192),
    input_schema: { type: "object", description: "JSON Schema with type object; only local (#...) references." },
    output_schema: { type: "object", description: "JSON Schema; only local (#...) references." },
    execution: ref("tool_definition.execution"),
  }),
  "tool_definition.execution": obj(["mode", "handler_id"], { mode: { const: "external" }, handler_id: ref("identifier") }),
  mcp_server: obj(["mcp_server"], { mcp_server: ref("mcp_server.mcp_server") }),
  "mcp_server.mcp_server": obj(["server_id", "transport", "command", "arguments", "environment", "connection_policy"], {
    server_id: ref("identifier"),
    transport: { const: "stdio" },
    command: text(1, 1024),
    arguments: { type: "array", maxItems: 256, items: { type: "string", maxLength: 4096 } },
    environment: {
      type: "object", maxProperties: 128,
      propertyNames: { pattern: "^[A-Za-z_][A-Za-z0-9_]{0,127}$" },
      additionalProperties: { type: "string", maxLength: 4096 },
      description: "Credential-like names (KEY, TOKEN, SECRET, PASSWORD, ...) must use credential_ref:<id> values; secrets are never embedded.",
    },
    connection_policy: ref("mcp_server.connection_policy"),
  }),
  "mcp_server.connection_policy": obj(["require_explicit_approval", "allow_remote"], { require_explicit_approval: { type: "boolean" }, allow_remote: { const: false } }),
  workflow: obj(["workflow"], { workflow: ref("workflow.workflow") }),
  "workflow.workflow": obj(["workflow_id", "description", "steps", "entry_step"], {
    workflow_id: ref("identifier"),
    description: { type: "string", maxLength: 8192 },
    steps: { type: "array", minItems: 1, maxItems: 256, items: ref("workflow.step") },
    entry_step: { ...ident, description: "Must name a step id." },
  }),
  "workflow.step": obj(["id", "type", "resource_id", "configuration"], {
    id: ref("identifier"),
    type: { enum: ["instruction", "validation", "resource", "acknowledgment"] },
    resource_id: { oneOf: [ref("uuid"), { type: "null" }], description: "Required for resource steps." },
    configuration: { type: "object" },
  }),
  collection: obj(["collection"], { collection: ref("collection.collection") }),
  "collection.collection": obj(["mode", "description", "members", "query"], {
    mode: { enum: ["static", "dynamic"] },
    description: { type: "string", maxLength: 8192 },
    members: { type: "array", maxItems: 1000, items: ref("collection.member"), description: "Static only; empty for dynamic." },
    query: { oneOf: [ref("collection.query"), { type: "null" }], description: "Dynamic only; null for static." },
  }),
  "collection.member": obj(["resource_id", "required"], { resource_id: ref("uuid"), required: { type: "boolean" } }),
  "collection.query": {
    ...obj([], {
      resource_types: { type: "array", maxItems: 32, uniqueItems: true, items: { enum: types } },
      lifecycle_states: { type: "array", maxItems: 32, uniqueItems: true, items: { enum: states } },
      tags_all: { type: "array", maxItems: 32, uniqueItems: true, items: text(1, 128) },
    }),
    minProperties: 1,
  },
  document: obj(["document"], { document: ref("document.document") }),
  "document.document": obj(["format", "content"], { format: { enum: ["markdown", "text"] }, content: { type: "string" } }),
  template: obj(["template"], { template: ref("template.template") }),
  "template.template": obj(["template_id", "format", "content", "variables"], {
    template_id: ref("identifier"),
    format: { enum: ["text", "markdown"] },
    content: { type: "string", description: "{{variable_name}} placeholders only; every name must be declared." },
    variables: {
      type: "object", maxProperties: 128,
      propertyNames: { pattern: "^[A-Za-z_][A-Za-z0-9_]{0,63}$" },
      additionalProperties: ref("template.variable"),
    },
  }),
  "template.variable": obj(["type", "required"], { type: { enum: ["string", "integer", "number", "boolean"] }, required: { type: "boolean" } }),
  configuration: obj(["configuration"], { configuration: ref("configuration.configuration") }),
  "configuration.configuration": obj(["configuration_id", "schema", "values"], {
    configuration_id: ref("identifier"),
    schema: { type: "object", description: "Constrained JSON Schema subset (R-15): type, properties, required, additionalProperties (boolean), items, enum, const, minimum, maximum, exclusiveMinimum, exclusiveMaximum, minLength, maxLength, minItems, maxItems, uniqueItems, title, description, default." },
    values: { type: "object", description: "Must validate against schema." },
  }),
};

const payloads = {
  $schema: "https://json-schema.org/draft/2020-12/schema",
  $id: "https://schemas.synlibra.invalid/resource/1.0.0/payloads",
  title: "Synlibra resource payloads 1.0.0",
  description: "RPS §7 payload contracts. The payload of a resource of type T must validate against $defs/T.",
  $defs: defs,
};
const retrieval = {
  $schema: "https://json-schema.org/draft/2020-12/schema",
  $id: "https://schemas.synlibra.invalid/resource/1.0.0/retrieval",
  title: "Synlibra retrieval profile",
  description: "Core-local retrieval profile (R-10, R-15); not part of the portable envelope. For standing_rule resources only triggers and the conflict declarations are accepted. A declared Tier 1 requires trust locally_trusted or higher; otherwise the effective tier is 2.",
  $defs: {
    match: matchDoc,
    lexical: {
      type: "object", additionalProperties: false, required: [],
      description: "Explicit lexical matching metadata (R-27, a port of the Standing Rules Database engine). At least one trigger term or phrase is required. Trigger terms normalize to one word; phrases keep stop words and negations. Core validates the rest (stop-word-only triggers, candidate canonical terms, contextual candidates needing context).",
      properties: {
        trigger_terms: { type: "array", maxItems: 64, items: text(1, 256) },
        trigger_phrases: { type: "array", maxItems: 64, items: text(1, 256) },
        context_domains: { type: "array", maxItems: 64, items: text(1, 256) },
        applicability: {
          type: "object", additionalProperties: false, required: [],
          properties: {
            all_of: { type: "array", maxItems: 64, items: text(1, 256) },
            any_of: { type: "array", maxItems: 64, items: text(1, 256) },
            unless: { type: "array", maxItems: 64, items: text(1, 256) },
          },
        },
        context: {
          type: "object", additionalProperties: false, required: [],
          properties: {
            domains: { type: "array", maxItems: 64, items: text(1, 256) },
            applicability_terms: { type: "array", maxItems: 64, items: text(1, 256) },
            required_terms: { type: "array", maxItems: 64, items: text(1, 256) },
          },
        },
        equivalence_candidates: {
          type: "array", maxItems: 64,
          items: {
            type: "object", additionalProperties: false, required: ["term", "canonical_term", "relationship"],
            properties: {
              term: text(1, 256),
              canonical_term: text(1, 256),
              relationship: { enum: ["direct_equivalent", "contextual_equivalent", "related_not_equivalent"] },
              context: { type: "string", maxLength: 256 },
            },
          },
        },
      },
    },
    retrieval: {
      type: "object", additionalProperties: false, required: [],
      properties: {
        tier: { enum: [1, 2] },
        priority: { type: "integer", minimum: 0, maximum: 1000 },
        matching: { oneOf: [ref("match"), { type: "null" }] },
        triggers: { type: "array", maxItems: 64, uniqueItems: true, items: text(1, 256), description: "Plain trigger strings: one term is a trigger term, several words a trigger phrase (adjacent, same clause, negation-aware). Matched by the lexical engine (R-27)." },
        lexical: { oneOf: [ref("lexical"), { type: "null" }] },
        unknown_context: { enum: ["apply", "exclude", "require_clarification", "fail"], description: "Behavior when the matching condition is unknown (MATCH 6.4). Not accepted for standing_rule (derived from payload.rule.behavior). exclude is invalid at Tier 1." },
        conflict_group: { type: "string", pattern: "^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$", description: "Selected resources sharing a conflict group conflict (MATCH 10.3, R-17)." },
        conflicts_with: { type: "array", maxItems: 64, uniqueItems: true, items: { type: "string", minLength: 36, maxLength: 36 }, description: "Resource IDs this resource explicitly conflicts with." },
        supersedes: { type: "array", maxItems: 64, uniqueItems: true, items: { type: "string", minLength: 36, maxLength: 36 }, description: "Resource IDs this resource supersedes; valid only at equal or higher authority with the same owner, or at strictly higher authority (R-17)." },
      },
    },
  },
};
writeFileSync(join(dir, "payloads.schema.json"), JSON.stringify(payloads, null, 2) + "\n");
writeFileSync(join(dir, "retrieval.schema.json"), JSON.stringify(retrieval, null, 2) + "\n");
