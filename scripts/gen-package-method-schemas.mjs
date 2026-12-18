// Generates schemas/api/1.0/methods/{content,package}.*.json. Run with:
//   node scripts/gen-package-method-schemas.mjs
// The output is checked in; TestMethodSchemasMatchImplementation keeps the
// property sets equal to the Go params/result structs.
import { writeFileSync } from "node:fs";
import { join } from "node:path";

const dir = join(import.meta.dirname, "..", "schemas", "api", "1.0", "methods");
const uuid = { type: "string", pattern: "^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$" };
const sha256 = { type: "string", pattern: "^[0-9a-f]{64}$" };
const ts = { type: "string", description: "UTC RFC 3339 timestamp with milliseconds." };
const nullable = (s) => ({ oneOf: [s, { type: "null" }] });
const ops = { enum: ["copy", "install_update"] };
const trustLevels = ["untrusted", "verified", "locally_trusted", "organization_trusted", "system_trusted"];
const states = ["draft", "pending_validation", "active", "inactive", "archived", "quarantined", "deprecated", "deleted"];

const closed = (required, properties, extra = {}) => ({ type: "object", additionalProperties: false, required, properties, ...extra });

const begin = closed(["transfer_id", "maximum_chunk_size", "expires_at"], {
  transfer_id: { $ref: "#/$defs/uuid" },
  maximum_chunk_size: { const: 262144 },
  expires_at: ts,
});
const chunk = closed(["transfer_id", "received_bytes", "next_chunk_index", "data_base64", "final"], {
  transfer_id: { $ref: "#/$defs/uuid" },
  received_bytes: { type: "integer", minimum: 0 },
  next_chunk_index: { type: "integer", minimum: 0 },
  data_base64: { type: ["string", "null"], description: "Download: the chunk bytes (standard base64). Upload: null." },
  final: { type: "boolean", description: "True when this chunk completes the content." },
});
const finish = closed(["transfer_id", "status", "sha256", "content_size"], {
  transfer_id: { $ref: "#/$defs/uuid" },
  status: { enum: ["finished", "cancelled"] },
  sha256: { $ref: "#/$defs/sha256" },
  content_size: { type: "integer", minimum: 0 },
});
const publisher = closed(["id", "name"], {
  id: { type: "string", minLength: 1, maxLength: 128 },
  name: { type: "string", minLength: 1, maxLength: 256 },
});
const packageInfo = closed(["id", "name", "version", "created_at", "publisher", "minimum_core_version", "required_features"], {
  id: { $ref: "#/$defs/uuid" },
  name: { type: "string" },
  version: { type: "string" },
  created_at: ts,
  publisher: { $ref: "#/$defs/publisher" },
  minimum_core_version: { type: "string" },
  required_features: { type: "array", items: { type: "string" } },
});
const trust = closed(["result", "key_id", "trust_level", "anchor_id"], {
  result: {
    enum: ["unsigned", "unknown_key", "valid_untrusted", "trusted"],
    description: "RPS 11.1 outcome. invalid, revoked and expired signatures are rejected with CORE.PACKAGE.UNTRUSTED instead. unknown_key (R-16): the key is not registered locally; treated as unsigned.",
  },
  key_id: { type: ["string", "null"] },
  trust_level: { enum: ["untrusted", "locally_trusted", "organization_trusted"], description: "Trust level the imported resources receive." },
  anchor_id: nullable({ $ref: "#/$defs/uuid" }),
});
const change = closed(["resource_id", "expected_revision_id"], {
  resource_id: { $ref: "#/$defs/uuid" },
  expected_revision_id: { type: "string", description: "Current local revision the update replaces (empty for external dependencies in export results)." },
});
const item = closed(["original_resource_id", "original_revision_id", "original_revision_sequence", "resource_type", "name", "version",
  "local_resource_id", "change", "expected_revision_id", "required_permissions"], {
  original_resource_id: { $ref: "#/$defs/uuid" },
  original_revision_id: { $ref: "#/$defs/uuid" },
  original_revision_sequence: { type: "integer", minimum: 1 },
  resource_type: { type: "string" },
  name: { type: "string" },
  version: { type: "string" },
  local_resource_id: { $ref: "#/$defs/uuid", description: "Proposed local identity: the original for install_update, a new identifier for copy." },
  change: { enum: ["create", "update"] },
  expected_revision_id: nullable({ $ref: "#/$defs/uuid" }),
  required_permissions: { type: "array", items: { type: "string" } },
});
const dep = closed(["resource_id", "target_resource_id", "required", "internal", "status"], {
  resource_id: { $ref: "#/$defs/uuid" },
  target_resource_id: { $ref: "#/$defs/uuid" },
  required: { type: "boolean" },
  internal: { type: "boolean" },
  status: { type: "string", description: "internal, or the resource.resolve_dependencies status of an external target." },
});
const resourceEntry = closed(["resource_id", "revision_id", "path", "sha256"], {
  resource_id: { $ref: "#/$defs/uuid" },
  revision_id: { $ref: "#/$defs/uuid" },
  path: { type: "string" },
  sha256: { $ref: "#/$defs/sha256" },
});

const report = closed(["validated_import_id", "expires_at", "operation", "scope", "activate", "package", "package_sha256", "manifest_digest",
  "structure", "file_integrity", "file_count", "signature", "resources", "dependencies", "warnings", "required_permissions", "expected_changes"], {
  validated_import_id: { $ref: "#/$defs/uuid" },
  expires_at: ts,
  operation: ops,
  scope: { enum: ["personal", "local_shared", "organization"] },
  activate: { type: "boolean" },
  package: { $ref: "#/$defs/package_info" },
  package_sha256: { $ref: "#/$defs/sha256" },
  manifest_digest: { $ref: "#/$defs/sha256" },
  structure: { const: "valid" },
  file_integrity: { const: "valid" },
  file_count: { type: "integer", minimum: 0 },
  signature: { $ref: "#/$defs/trust" },
  resources: { type: "array", items: { $ref: "#/$defs/item" } },
  dependencies: { type: "array", items: { $ref: "#/$defs/dependency" } },
  warnings: { type: "array", items: { type: "string" } },
  required_permissions: { type: "array", items: { type: "string" } },
  expected_changes: { type: "array", items: { $ref: "#/$defs/change" }, description: "Pass unchanged to package.import." },
});
const importResult = closed(["import_id", "package_id", "operation", "signature", "resources", "change_sequence"], {
  import_id: { $ref: "#/$defs/uuid" },
  package_id: { $ref: "#/$defs/uuid" },
  operation: ops,
  signature: { $ref: "#/$defs/trust" },
  resources: {
    type: "array",
    items: closed(["original_resource_id", "resource_id", "revision_id", "revision_sequence", "created", "lifecycle_state", "trust_level", "effective_tier"], {
      original_resource_id: { $ref: "#/$defs/uuid" },
      resource_id: { $ref: "#/$defs/uuid" },
      revision_id: { $ref: "#/$defs/uuid" },
      revision_sequence: { type: "integer", minimum: 1 },
      created: { type: "boolean" },
      lifecycle_state: { enum: states },
      trust_level: { enum: trustLevels },
      effective_tier: { enum: [1, 2] },
    }),
  },
  change_sequence: { type: "integer" },
});
const exportResult = closed(["transfer_id", "maximum_chunk_size", "expires_at", "package_id", "package_sha256", "content_size", "manifest_digest",
  "signed", "resources", "external_dependencies"], {
  transfer_id: { $ref: "#/$defs/uuid", description: "Download transfer: read with content.transfer_chunk (no data_base64)." },
  maximum_chunk_size: { const: 262144 },
  expires_at: ts,
  package_id: { $ref: "#/$defs/uuid" },
  package_sha256: { $ref: "#/$defs/sha256" },
  content_size: { type: "integer", minimum: 1 },
  manifest_digest: { $ref: "#/$defs/sha256" },
  signed: { type: "boolean" },
  resources: { type: "array", items: { $ref: "#/$defs/resource_entry" } },
  external_dependencies: { type: "array", items: { $ref: "#/$defs/change" }, description: "Required dependencies and members not included in the package." },
});

const defs = { uuid, sha256, publisher, package_info: packageInfo, trust, change, item, dependency: dep, resource_entry: resourceEntry };

function schema(name, description, params, result) {
  return {
    $schema: "https://json-schema.org/draft/2020-12/schema",
    $id: `https://schemas.synlibra.invalid/api/1.0/methods/${name}.json`,
    title: name,
    description,
    $defs: { ...defs, params: { type: "object", additionalProperties: false, ...params }, result },
  };
}

const files = {
  "content.begin_transfer": schema("content.begin_transfer",
    "Core API spec 13.1, R-16. Opens an upload owned by the calling principal, agent instance and connection. Purposes: attachment (requires resource.create on the caller's user scope, at most 256 MiB) and package (requires resource.import, at most 512 MiB, media type application/zip or application/vnd.synlibra.package+zip). Clients cannot begin downloads; Core creates them (package.export). Transfers expire after 15 minutes and do not survive a Core restart.",
    {
      required: ["direction", "content_size", "sha256", "media_type", "purpose"],
      properties: {
        direction: { const: "upload" },
        content_size: { type: "integer", minimum: 0 },
        sha256: { $ref: "#/$defs/sha256" },
        media_type: { type: "string", maxLength: 127 },
        purpose: { enum: ["attachment", "package"] },
      },
    }, begin),
  "content.transfer_chunk": schema("content.transfer_chunk",
    "Core API spec 13.2, R-16. Chunks are 256 KiB except the last; offset must equal chunk_index * 262144; chunks are sent in order. Upload: data_base64 carries the chunk (needs the connection that began the transfer); repeating a received chunk with identical bytes is a no-op, different bytes are rejected. Download: omit data_base64 (or send null); the result carries the chunk.",
    {
      required: ["transfer_id", "chunk_index", "offset"],
      properties: {
        transfer_id: { $ref: "#/$defs/uuid" },
        chunk_index: { type: "integer", minimum: 0 },
        offset: { type: "integer", minimum: 0 },
        data_base64: { type: ["string", "null"], description: "Standard base64 with padding." },
      },
    }, chunk),
  "content.finish_transfer": schema("content.finish_transfer",
    "Core API spec 13.3. Verifies total size, complete coverage, the final SHA-256, purpose authorization and content type (ZIP magic for packages), then stores the content as an available blob. Finishing a download closes it.",
    { required: ["transfer_id"], properties: { transfer_id: { $ref: "#/$defs/uuid" } } }, finish),
  "content.cancel_transfer": schema("content.cancel_transfer",
    "Core API spec 13.4. Cancels an open transfer owned by the caller and discards partial content.",
    { required: ["transfer_id"], properties: { transfer_id: { $ref: "#/$defs/uuid" } } }, finish),
  "package.validate": schema("package.validate",
    "Core API spec 16.1, RPS 12, R-16. Requires resource.import on the caller's user scope plus resource.create on the target scope for new resources and resource.revise on existing ones (install_update). Fully validates a finished package upload (archive, limits, manifest, digest, inventory, integrity, resources, signature and trust, dependencies) without modifying resources, and records a validated import bound to the caller that package.import can commit within one hour. Invalid, revoked or expired signatures are rejected (CORE.PACKAGE.UNTRUSTED); require_trusted also rejects packages without a trusted signature.",
    {
      required: ["transfer_id", "operation"],
      properties: {
        transfer_id: { $ref: "#/$defs/uuid" },
        operation: ops,
        scope: { enum: ["personal", "local_shared", "organization"], description: "Scope for newly created resources (default personal)." },
        activate: { type: "boolean", description: "Activate newly created resources after import (requires resource.activate and resolvable required dependencies). Default false: imports are drafts." },
        require_trusted: { type: "boolean" },
      },
    }, report),
  "package.import": schema("package.import",
    "Core API spec 16.2, RPS 12 phase 6, R-16. Re-validates the stored package, confirms expected_changes equals exactly the updates the import would make now (each with the expected current revision), then commits every resource, revision, dependency, provenance record and audit event atomically. The validated import is single-use. Supports idempotency_key.",
    {
      required: ["validated_import_id", "operation", "expected_changes"],
      properties: {
        validated_import_id: { $ref: "#/$defs/uuid" },
        operation: ops,
        expected_changes: { type: "array", items: { $ref: "#/$defs/change" } },
      },
    }, importResult),
  "package.export": schema("package.export",
    "Core API spec 16.3, RPS 14, R-16. Requires resource.read and resource.export on every exported resource. include_required_dependencies adds required dependencies and required static members transitively; otherwise they are reported in external_dependencies. Every attachment must be available. sign uses the local signing key and is refused for agents. The archive is self-validated, stored, and returned through a download transfer.",
    {
      required: ["resource_ids"],
      properties: {
        resource_ids: { type: "array", minItems: 1, maxItems: 2000, uniqueItems: true, items: { $ref: "#/$defs/uuid" } },
        include_required_dependencies: { type: "boolean" },
        sign: { type: "boolean" },
        package: {
          type: "object", additionalProperties: false,
          description: "Optional package metadata. Defaults: name \"Synlibra export\", version 1.0.0, publisher synlibra.local (the signing key's publisher when signed).",
          properties: { name: { type: "string", minLength: 1, maxLength: 256 }, version: { type: "string", maxLength: 128 }, publisher: { $ref: "#/$defs/publisher" } },
        },
      },
    }, exportResult),
};

for (const [name, s] of Object.entries(files)) {
  writeFileSync(join(dir, name + ".json"), JSON.stringify(s, null, 2) + "\n");
}
