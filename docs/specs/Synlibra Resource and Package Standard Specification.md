# Synlibra Resource and Package Standard Specification

**Document type:** Normative implementation specification  
**Component:** Synlibra Shared Resource Package Standard  
**Applies to:** Synlibra Core, resource publishers, importers, exporters, and agent integrations  
**Status:** Implementation baseline  
**Package extension:** `.synpkg`  
**JSON Schema dialect:** Draft 2020-12

## 1. Purpose

This specification defines the portable representation of Synlibra resources and the package format used to distribute them.

It establishes:

- A common resource document structure.
- Resource identity and revision metadata.
- Resource type identifiers and payload requirements.
- Package directory and archive layout.
- File inventory and SHA-256 integrity verification.
- Optional cryptographic signatures.
- Publisher identity and trust handling.
- Dependency declarations.
- Import identity and remapping rules.
- Compatibility and versioning.
- Validation and rejection requirements.

The standard must be usable independently of Synlibra Dashboard. A resource package must not require an organizational account, central service, or network connection to be structurally validated.

## 2. Fundamental rules

The following rules are normative:

1. Every resource has a stable resource identity.
2. Every resource revision has a unique revision identity.
3. Published revisions are immutable.
4. Resource type and schema version are explicit.
5. Dependencies are declared, not inferred from arbitrary content.
6. Every payload file is inventoried and hashed.
7. Package integrity is verified before import.
8. Signatures establish publisher authenticity only when the signing key is trusted.
9. A valid signature does not grant permission to activate a resource.
10. Imported resources are untrusted by default unless an applicable trust policy establishes otherwise.
11. Importing a package must never silently override an existing resource.
12. Resource identity changes during copying or duplication are handled explicitly.
13. Unknown mandatory features cause rejection rather than silent degradation.
14. Package contents must never be executed merely because they have been imported.

## 3. Package archive layout

A `.synpkg` file is a ZIP-compatible archive.

Required layout:

```text
example.synpkg
├── manifest.json
├── manifest.sig                 # Optional detached signature
├── resources/
│   ├── <resource-id>/
│   │   └── resource.json
│   └── <resource-id>/
│       └── resource.json
└── blobs/
    └── sha256/
        ├── ab/
        │   └── cd/
        │       └── <full-sha256>
        └── ...
```

Optional directories may be added in future versions only through a documented package-format extension.

### 3.1 Required files

- `manifest.json` is the package manifest.
- Each resource directory contains exactly one `resource.json`.
- Blob files contain binary attachments or payloads referenced by resources.

### 3.2 Signature file

`manifest.sig` contains the detached package signature envelope.

It is not included in the manifest's payload file inventory.

A package may be unsigned. An unsigned package can be structurally valid and have verified file integrity, but it must not receive publisher-authenticated trust.

### 3.3 Archive path restrictions

All paths must:

- Use `/` separators.
- Be relative to the archive root.
- Use UTF-8.
- Contain no `.` or `..` path components.
- Contain no absolute paths.
- Contain no drive letters or UNC paths.
- Contain no null bytes.
- Contain no duplicate normalized paths.
- Contain no case-colliding paths when targeting case-insensitive filesystems.

Reject symbolic links, device files, sockets, and other non-regular archive entries.

The importer must defend against ZIP path traversal, archive bombs, excessive file counts, oversized individual files, and excessive decompressed size.

Limits must be configurable by the receiving application, but the importer must enforce finite limits. The initial default limits are:

| Limit | Default |
|---|---:|
| Compressed package size | 512 MiB |
| Total decompressed size | 1 GiB |
| Individual file size | 256 MiB |
| Number of files | 10,000 |
| Number of resources | 2,000 |
| Maximum path length | 512 UTF-8 bytes |
| Maximum JSON document | 8 MiB |
| Maximum nesting depth | 64 |

A receiver may impose stricter limits. A package must not be able to override receiver-side limits.

## 4. Resource identity

### 4.1 Resource ID

A resource ID is a UUIDv7 in canonical lowercase textual form.

Example:

```text
019b7d43-2a11-7b91-9b6a-1c6d4d5f8a20
```

The ID identifies the logical resource, not a particular revision.

### 4.2 Revision ID

Every revision has its own UUIDv7.

A revision ID identifies immutable content and metadata.

### 4.3 Publisher ID

A publisher ID identifies the publisher namespace used by the package author.

It is not proof of identity or trust. Trust is established by the receiving application's configured trust anchors and policy.

### 4.4 Import behavior

The importer supports two explicit operations:

**Install/update existing resource**

- Preserve the existing local resource ID.
- Require an explicit matching or authorized replacement decision.
- Verify expected revision or concurrency conditions.
- Create a new local revision rather than overwriting history.
- Preserve local ownership and permission settings unless a separately authorized operation changes them.

**Copy/duplicate resource**

- Generate new resource IDs for copied resources.
- Generate new revision IDs.
- Remap internal dependencies to the new resource IDs.
- Preserve external dependency references.
- Preserve original publisher metadata as provenance.
- Do not copy source permissions or grant the new resource additional authority.

A package import must not choose silently between these operations. The import request must specify the intended operation.

## 5. Resource document format

Each `resource.json` is a UTF-8 JSON document.

It contains a common envelope and a type-specific payload.

### 5.1 Common resource structure

```json
{
  "format": "synlibra.resource",
  "format_version": "1.0.0",
  "resource": {
    "id": "019b7d43-2a11-7b91-9b6a-1c6d4d5f8a20",
    "type": "standing_rule",
    "name": "Example standing rule",
    "description": "A concise description of this resource.",
    "version": "1.0.0",
    "revision_id": "019b7d44-2a11-7b91-9b6a-1c6d4d5f8a20",
    "revision_sequence": 1,
    "created_at": "2026-12-12T12:00:00.000Z",
    "updated_at": "2026-12-12T12:00:00.000Z",
    "publisher": {
      "id": "example.publisher",
      "name": "Example Publisher"
    },
    "tags": ["example"],
    "license": {
      "spdx": "MIT",
      "url": null
    },
    "compatibility": {
      "minimum_core_version": "1.0.0",
      "maximum_core_version": null
    }
  },
  "dependencies": [],
  "attachments": [],
  "payload": {}
}
```

This is an illustrative structure. Each field's normative rules are defined below.

### 5.2 Top-level fields

| Field | Required | Meaning |
|---|---|---|
| `format` | Yes | Must equal `synlibra.resource` |
| `format_version` | Yes | Resource envelope format version |
| `resource` | Yes | Resource identity and metadata |
| `dependencies` | Yes | Dependency declarations; empty array when none |
| `attachments` | Yes | Attachment declarations; empty array when none |
| `payload` | Yes | Type-specific resource content |

Unknown top-level fields are rejected in format version 1 unless the field is explicitly defined as an extension point.

### 5.3 Resource metadata

| Field | Required | Rules |
|---|---|---|
| `id` | Yes | UUIDv7 |
| `type` | Yes | Registered resource type |
| `name` | Yes | Nonempty UTF-8 string, maximum 256 characters |
| `description` | No | Maximum 8,192 characters |
| `version` | Yes | Semantic Versioning 2.0.0 |
| `revision_id` | Yes | UUIDv7 |
| `revision_sequence` | Yes | Positive integer |
| `created_at` | Yes | UTC RFC 3339 |
| `updated_at` | Yes | UTC RFC 3339 |
| `publisher` | Yes | Publisher metadata |
| `tags` | Yes | Array of unique strings; empty array permitted |
| `license` | Yes | License declaration |
| `compatibility` | Yes | Core compatibility declaration |

The resource's `version` is its public compatibility version. It is not a substitute for `revision_id` or `revision_sequence`.

### 5.4 Publisher metadata

```json
{
  "id": "example.publisher",
  "name": "Example Publisher",
  "homepage": "https://example.invalid"
}
```

`homepage` is optional.

Publisher metadata is descriptive. It is not a trust credential.

### 5.5 License declaration

```json
{
  "spdx": "MIT",
  "url": null
}
```

- `spdx` is a valid SPDX license identifier where one exists.
- `url` is optional and must be an HTTPS URL when supplied.
- A custom license may use a documented custom identifier and a license attachment.
- A missing or unrecognized license must not be silently interpreted as permission to redistribute.

The license declaration describes the resource's licensing terms. It does not establish that the publisher has the legal right to distribute it.

### 5.6 Compatibility declaration

```json
{
  "minimum_core_version": "1.0.0",
  "maximum_core_version": null,
  "required_features": [
    "resource.revisions"
  ]
}
```

`maximum_core_version` is optional.

`required_features` is an optional array of registered feature identifiers.

A receiver must reject a resource that requires an unsupported mandatory feature. It may accept a resource whose optional feature is unavailable only when the resource's behavior remains valid without that feature.

## 6. Resource type registry

Resource types are registered identifiers. The initial registry is:

| Type identifier | Purpose |
|---|---|
| `standing_rule` | Behavioral instruction or constraint |
| `fact` | Reference information, not a behavioral instruction |
| `skill` | Agent capability definition or instruction package |
| `tool_definition` | Structured tool description |
| `mcp_server` | MCP server connection definition |
| `workflow` | Ordered or conditional workflow definition |
| `collection` | Static or dynamic resource grouping |
| `document` | Reference documentation |
| `template` | Reusable content template |
| `configuration` | Typed configuration data |

Future types may be registered without changing the resource envelope.

Unknown resource types must be rejected unless the receiver has explicitly installed a compatible type handler.

A resource type handler validates and interprets payloads. It must not automatically execute payload content.

## 7. Initial payload contracts

### 7.1 Standing rule

```json
{
  "rule": {
    "rule_id": "code.review.no_silent_data_loss",
    "instruction": "Do not silently discard user data.",
    "priority": 100,
    "tier": 1,
    "matching": {
      "language": "synlibra.match",
      "version": "1.0.0",
      "expression": {
        "operator": "always"
      }
    },
    "behavior": {
      "enforcement": "mandatory",
      "conflict_handling": "surface_conflict"
    }
  }
}
```

Requirements:

- `rule_id` is stable within the publisher's namespace.
- `instruction` is nonempty.
- `priority` is an integer from 0 through 1000.
- `tier` is either 1 or 2.
- Tier 1 rules are mandatory always-load rules.
- Tier 2 rules are conditionally retrieved.
- `matching` uses the typed Synlibra matching language.
- `behavior` contains registered behavior identifiers only.

The matching grammar and AST are defined in the separate Core Matching Specification. This document does not authorize arbitrary expressions, embedded scripts, shell commands, or executable matching logic.

A resource cannot declare itself organizationally mandatory merely by setting `enforcement` to `mandatory`. Mandatory organizational authority must come from verified policy or an authorized local configuration.

### 7.2 Fact

```json
{
  "fact": {
    "fact_id": "example.product.default_timeout",
    "value": 30,
    "value_type": "integer",
    "unit": "seconds",
    "description": "Default timeout used by the example application.",
    "validity": {
      "effective_from": null,
      "effective_until": null
    }
  }
}
```

Facts provide information. They must not be interpreted as behavioral instructions unless another authorized resource explicitly references them.

Supported initial `value_type` values:

- `string`
- `integer`
- `number`
- `boolean`
- `object`
- `array`

The declared value type must match the JSON value.

### 7.3 Skill

```json
{
  "skill": {
    "skill_id": "example.document.analysis",
    "summary": "Analyze documents using the specified procedure.",
    "instructions": "Follow the procedure described here.",
    "activation": {
      "mode": "conditional",
      "matching_rule_ids": []
    },
    "host_requirements": {
      "required_capabilities": [],
      "optional_capabilities": []
    }
  }
}
```

A skill is a resource definition, not proof that a host can enforce or execute it.

Host-specific installation and activation are handled by Agent Integration.

### 7.4 Tool definition

```json
{
  "tool": {
    "tool_id": "example.search",
    "description": "Search an approved internal index.",
    "input_schema": {
      "type": "object",
      "properties": {
        "query": {
          "type": "string",
          "minLength": 1
        }
      },
      "required": ["query"],
      "additionalProperties": false
    },
    "output_schema": {
      "type": "object"
    },
    "execution": {
      "mode": "external",
      "handler_id": "example.search.handler"
    }
  }
}
```

A tool definition does not contain permission to execute itself.

Core must authorize tool access separately. Execution is performed only through an explicitly registered and authorized handler.

The schema must not permit an imported resource to select an arbitrary executable file or invoke unrestricted shell commands.

### 7.5 MCP server definition

```json
{
  "mcp_server": {
    "server_id": "example.internal",
    "transport": "stdio",
    "command": "approved-server-command",
    "arguments": [],
    "environment": {},
    "connection_policy": {
      "require_explicit_approval": true,
      "allow_remote": false
    }
  }
}
```

MCP definitions describe configuration. They are not executed or launched during package import.

Secret values must never be embedded in this payload. Use protected credential references resolved by the receiving installation.

The importer must not treat a command name or argument list as permission to execute the command.

Remote transports, if introduced, require an explicit registered transport type and separate security requirements.

### 7.6 Workflow

```json
{
  "workflow": {
    "workflow_id": "example.document.review",
    "description": "Review a document.",
    "steps": [
      {
        "id": "inspect",
        "type": "instruction",
        "resource_id": null,
        "configuration": {}
      },
      {
        "id": "validate",
        "type": "validation",
        "resource_id": null,
        "configuration": {}
      }
    ],
    "entry_step": "inspect"
  }
}
```

Requirements:

- Step IDs are unique within a workflow.
- The entry step must exist.
- All referenced steps must exist.
- Control-flow cycles must be explicitly supported by the workflow type and bounded.
- Unknown step types are rejected.
- A workflow definition cannot bypass Core authorization.
- Arbitrary code execution is not part of the initial workflow format.

### 7.7 Collection

```json
{
  "collection": {
    "mode": "static",
    "description": "Example resource collection.",
    "members": [
      {
        "resource_id": "019b7d43-2a11-7b91-9b6a-1c6d4d5f8a20",
        "required": true
      }
    ],
    "query": null
  }
}
```

For dynamic collections:

```json
{
  "collection": {
    "mode": "dynamic",
    "description": "All active standing rules tagged security.",
    "members": [],
    "query": {
      "resource_types": ["standing_rule"],
      "lifecycle_states": ["active"],
      "tags_all": ["security"]
    }
  }
}
```

Dynamic collection queries use a constrained declarative query structure. They cannot contain arbitrary SQL, executable expressions, or external network lookups.

Nested collections are permitted only if the resulting graph remains acyclic.

### 7.8 Document

```json
{
  "document": {
    "format": "markdown",
    "content": "Document content is stored as an attachment."
  }
}
```

Large documents should be represented through an attachment reference rather than duplicated inline.

### 7.9 Template

```json
{
  "template": {
    "template_id": "example.email.summary",
    "format": "text",
    "content": "Summary: {{summary}}",
    "variables": {
      "summary": {
        "type": "string",
        "required": true
      }
    }
  }
}
```

Template expansion must use a defined, non-executable interpolation mechanism. Arbitrary code evaluation is prohibited.

### 7.10 Configuration

```json
{
  "configuration": {
    "configuration_id": "example.application.settings",
    "schema": {
      "type": "object",
      "properties": {
        "timeout_seconds": {
          "type": "integer",
          "minimum": 1,
          "maximum": 300
        }
      },
      "additionalProperties": false
    },
    "values": {
      "timeout_seconds": 30
    }
  }
}
```

Configuration must validate against its declared schema. Sensitive values must be stored through protected credential mechanisms, not included in package content.

## 8. Dependency declaration

Every resource document contains a `dependencies` array.

Example:

```json
[
  {
    "resource_id": "019b7d43-2a11-7b91-9b6a-1c6d4d5f8a21",
    "publisher_id": "example.publisher",
    "version_constraint": "^1.2.0",
    "required": true,
    "pinned_revision_id": null
  }
]
```

Fields:

| Field | Required | Meaning |
|---|---|---|
| `resource_id` | Yes | Target resource identity |
| `publisher_id` | No | Expected publisher namespace |
| `version_constraint` | Yes | Semantic version constraint |
| `required` | Yes | Whether activation requires resolution |
| `pinned_revision_id` | No | Exact revision when pinned |

Rules:

- Required dependencies must resolve before activation.
- Optional dependencies may remain unresolved only where the receiving policy permits.
- Dependency cycles are rejected.
- Dependencies must not resolve to arbitrary network locations.
- A package cannot silently substitute a different publisher's resource for a declared dependency.
- The default resolution behavior is exact revision pinning when a pinned revision is supplied; otherwise use the declared version constraint.
- A resolved dependency is recorded in the local resource revision relationship data.

## 9. Attachment declaration

Attachments are declared in the resource document.

Example:

```json
[
  {
    "name": "reference.pdf",
    "path": "blobs/sha256/ab/cd/abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
    "sha256": "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
    "size": 102400,
    "media_type": "application/pdf",
    "required": true
  }
]
```

Rules:

- `name` is a logical display name, not a filesystem path.
- `path` must match the declared content-addressed package path.
- `sha256` is the digest of the exact attachment bytes.
- `size` is the exact byte count.
- `media_type` is a valid media type.
- `required` determines whether the resource can function without the attachment.
- The same attachment may be shared by multiple resources.
- An attachment must not be extracted outside the receiving application's managed storage directory.

## 10. Package manifest

The package manifest describes the archive and all payload files.

Example:

```json
{
  "format": "synlibra.package",
  "format_version": "1.0.0",
  "package": {
    "id": "019b7d45-2a11-7b91-9b6a-1c6d4d5f8a20",
    "name": "Example Resource Package",
    "version": "1.0.0",
    "created_at": "2026-12-12T12:00:00.000Z",
    "publisher": {
      "id": "example.publisher",
      "name": "Example Publisher"
    },
    "minimum_core_version": "1.0.0",
    "required_features": []
  },
  "resources": [
    {
      "resource_id": "019b7d43-2a11-7b91-9b6a-1c6d4d5f8a20",
      "revision_id": "019b7d44-2a11-7b91-9b6a-1c6d4d5f8a20",
      "path": "resources/019b7d43-2a11-7b91-9b6a-1c6d4d5f8a20/resource.json",
      "sha256": "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
    }
  ],
  "files": [
    {
      "path": "resources/019b7d43-2a11-7b91-9b6a-1c6d4d5f8a20/resource.json",
      "sha256": "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
      "size": 2048,
      "role": "resource"
    }
  ],
  "manifest_digest": "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
}
```

### 10.1 Manifest fields

| Field | Required | Meaning |
|---|---|---|
| `format` | Yes | Must equal `synlibra.package` |
| `format_version` | Yes | Package format version |
| `package.id` | Yes | UUIDv7 |
| `package.name` | Yes | Package name |
| `package.version` | Yes | SemVer |
| `package.created_at` | Yes | UTC timestamp |
| `package.publisher` | Yes | Publisher metadata |
| `package.minimum_core_version` | Yes | Minimum compatible Core version |
| `package.required_features` | Yes | Required registered features |
| `resources` | Yes | Resource inventory |
| `files` | Yes | Complete payload file inventory |
| `manifest_digest` | Yes | Digest calculated under the rule below |

### 10.2 File inventory requirements

The `files` array must contain every payload file in the archive other than:

- `manifest.json`
- `manifest.sig`

This includes every `resource.json` and every attachment or binary payload.

Each entry contains:

- Exact normalized archive path.
- SHA-256 digest of the file's exact bytes.
- Exact uncompressed byte size.
- Registered file role.

Initial file roles:

- `resource`
- `attachment`
- `payload`

Unknown mandatory file roles are rejected.

The importer must verify:

1. Every declared file exists.
2. Every declared digest matches.
3. Every declared size matches.
4. No undeclared payload file exists.
5. No duplicate normalized path exists.
6. Every resource inventory entry references a declared resource file.
7. Every resource file is represented in the resource inventory.
8. Every attachment reference resolves to an inventoried file.
9. No file is referenced outside the archive.

The package must be rejected if any of these checks fail.

### 10.3 Manifest digest calculation

The `manifest_digest` field must not be included in its own digest calculation.

Calculation:

1. Parse the manifest.
2. Remove the `manifest_digest` property.
3. Canonicalize the resulting JSON using RFC 8785.
4. Calculate SHA-256 over the canonical UTF-8 bytes.
5. Encode as 64 lowercase hexadecimal characters.

The resulting digest is inserted into `manifest_digest`.

The digest is a consistency identifier. It does not prove who created the package.

### 10.4 Signature calculation

When signing is used:

1. Parse the complete manifest including `manifest_digest`.
2. Canonicalize using RFC 8785.
3. Sign the canonical bytes using the declared signing algorithm.
4. Store the detached signature envelope in `manifest.sig`.

The signature therefore covers the manifest digest, resource inventory, file inventory, and package metadata.

The signature file is not included in the payload inventory.

## 11. Signature envelope

Initial signature profile: Ed25519.

Example `manifest.sig`:

```json
{
  "format": "synlibra.signature",
  "format_version": "1.0.0",
  "algorithm": "Ed25519",
  "key_id": "example.publisher.key.2026",
  "signed_object": "manifest.json",
  "manifest_digest": "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
  "signature": "BASE64_ENCODED_SIGNATURE"
}
```

Requirements:

- The algorithm must be explicitly declared.
- `key_id` identifies the signing key.
- `signed_object` must equal `manifest.json`.
- `manifest_digest` must match the manifest.
- Signature bytes must be valid for the declared algorithm.
- Unknown algorithms are rejected unless a supported cryptographic extension is installed.

A signature establishes that the holder of the corresponding private key signed the canonical manifest. It does not establish that the publisher is trustworthy, that the contents are safe, or that the receiving user is authorized to install the resources.

### 11.1 Trust evaluation

The importer evaluates signature trust separately from signature validity.

Initial trust outcomes:

| Outcome | Meaning |
|---|---|
| `unsigned` | No signature supplied |
| `valid_untrusted` | Signature valid, signer not trusted |
| `trusted` | Signature valid and signer trusted for applicable scope |
| `invalid` | Signature verification failed |
| `revoked` | Signing key revoked |
| `expired` | Signing key outside its validity period |

A package signed by an unknown key must not become trusted automatically.

Organizational trust may be established through verified Dashboard policy. Standalone trust may be established through an explicit local trust decision.

## 12. Import processing contract

Import is a staged operation. It must not partially activate resources.

### Phase 1: Archive inspection

- Enforce archive size and entry limits.
- Validate paths.
- Reject unsafe archive entry types.
- Reject duplicate paths.
- Identify required manifest.
- Reject unsupported package format versions.

### Phase 2: Manifest validation

- Validate manifest against the package schema.
- Validate package identifiers and versions.
- Validate file inventory.
- Verify manifest digest.
- Verify signature if present.

### Phase 3: Payload validation

- Extract into isolated temporary storage.
- Verify all file hashes and sizes.
- Validate every resource document.
- Validate type-specific payload schemas.
- Validate attachment references.
- Validate dependency declarations.
- Verify resource inventory consistency.

### Phase 4: Trust and authorization

- Evaluate signer trust.
- Determine importer's authority.
- Determine intended import operation.
- Check organizational scope and policy.
- Apply local trust and quarantine rules.
- Reject unauthorized permission or scope changes.

### Phase 5: Dependency resolution

- Resolve required dependencies.
- Check version constraints.
- Detect dependency cycles.
- Determine optional dependency behavior.
- Prepare identity remapping when copying resources.

### Phase 6: Activation

- Stage blobs.
- Begin a database transaction.
- Create or update resource records and immutable revisions.
- Record provenance and trust decisions.
- Create dependency relationships.
- Apply authorized lifecycle changes.
- Append audit events and change records.
- Commit atomically.

If activation fails, the previous valid state remains intact. Temporary files and unreferenced blobs are cleaned up through recoverable maintenance.

## 13. Import provenance

Core must retain the origin of imported resources.

The provenance record should include:

- Package ID and version.
- Publisher ID.
- Original resource ID.
- Original revision ID.
- Original revision sequence.
- Package digest.
- Manifest digest.
- Signature key ID, if signed.
- Signature verification result.
- Trust decision.
- Importing principal.
- Import timestamp.
- Import operation type.
- Local resource ID after any remapping.

Provenance is metadata about origin, not proof that the content remains unchanged after local modification.

Local revisions must preserve their own author, timestamp, and change reason.

## 14. Export requirements

Export must produce a self-contained package for all resources selected for export.

The exporter must:

1. Resolve the selected resource set.
2. Include required dependencies or explicitly declare them external.
3. Include required attachments.
4. Preserve original resource and revision identities for ordinary export.
5. Build a complete payload file inventory.
6. Calculate all SHA-256 hashes.
7. Construct and canonicalize the manifest.
8. Calculate the manifest digest.
9. Optionally sign the manifest.
10. Build the archive.
11. Reopen and validate the finished archive before reporting success.

An export must not silently omit a required dependency or attachment.

A copy operation is distinct from an ordinary export. Copy identity remapping occurs at import as defined in Section 4.4.

## 15. Compatibility and extensions

Three separate version concepts are used:

| Version | Purpose |
|---|---|
| Package `format_version` | Archive and manifest format |
| Resource `format_version` | Common resource document envelope |
| Resource `version` | Public resource compatibility version |

Internal Core revision sequences remain separate from all three.

### 15.1 Backward compatibility

A compatible format update may add optional fields or registered optional capabilities.

A breaking change requires a new major format version.

Receivers must:

- Reject unsupported major versions.
- Accept supported minor versions only when required features are understood.
- Ignore unknown optional metadata only where the schema explicitly permits it.
- Reject unknown mandatory features.
- Never infer missing security properties.

### 15.2 Extension namespaces

Extensions must use namespaced identifiers.

Example:

```json
{
  "extensions": {
    "com.example.publisher": {
      "display_mode": "compact"
    }
  }
}
```

Extension data is inert unless a compatible registered extension handler processes it.

Extensions cannot override Core security rules, trust decisions, or permission checks.

## 16. JSON validation rules

All JSON documents must:

- Be valid UTF-8.
- Contain no duplicate object keys.
- Contain no non-finite numbers.
- Use valid JSON types.
- Stay within configured size and nesting limits.
- Validate against the declared schema version.
- Reject unknown properties unless explicitly allowed by the schema.
- Use canonicalization only for the defined digest and signature operations.

Schema validation is necessary but not sufficient for safe import. Semantic validation, trust evaluation, and authorization remain mandatory.

## 17. Initial JSON Schema definitions

The following schemas are normative starting schemas. The implementation should store them as version-controlled schema files and test them with a Draft 2020-12 validator.

### 17.1 Common resource envelope schema

File: `schemas/resource/1.0.0/resource.schema.json`

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://schemas.synlibra.invalid/resource/1.0.0",
  "title": "Synlibra Resource",
  "type": "object",
  "additionalProperties": false,
  "required": [
    "format",
    "format_version",
    "resource",
    "dependencies",
    "attachments",
    "payload"
  ],
  "properties": {
    "format": {
      "const": "synlibra.resource"
    },
    "format_version": {
      "const": "1.0.0"
    },
    "resource": {
      "$ref": "#/$defs/resource"
    },
    "dependencies": {
      "type": "array",
      "items": {
        "$ref": "#/$defs/dependency"
      }
    },
    "attachments": {
      "type": "array",
      "items": {
        "$ref": "#/$defs/attachment"
      }
    },
    "payload": {
      "type": "object"
    }
  },
  "$defs": {
    "uuid": {
      "type": "string",
      "pattern": "^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
    },
    "sha256": {
      "type": "string",
      "pattern": "^[0-9a-f]{64}$"
    },
    "timestamp": {
      "type": "string",
      "format": "date-time"
    },
    "publisher": {
      "type": "object",
      "additionalProperties": false,
      "required": ["id", "name"],
      "properties": {
        "id": {
          "type": "string",
          "minLength": 1,
          "maxLength": 128
        },
        "name": {
          "type": "string",
          "minLength": 1,
          "maxLength": 256
        },
        "homepage": {
          "type": "string",
          "format": "uri",
          "pattern": "^https://"
        }
      }
    },
    "license": {
      "type": "object",
      "additionalProperties": false,
      "required": ["spdx", "url"],
      "properties": {
        "spdx": {
          "type": ["string", "null"],
          "maxLength": 128
        },
        "url": {
          "type": ["string", "null"],
          "format": "uri"
        }
      }
    },
    "compatibility": {
      "type": "object",
      "additionalProperties": false,
      "required": [
        "minimum_core_version",
        "maximum_core_version"
      ],
      "properties": {
        "minimum_core_version": {
          "type": "string",
          "maxLength": 64
        },
        "maximum_core_version": {
          "type": ["string", "null"],
          "maxLength": 64
        },
        "required_features": {
          "type": "array",
          "uniqueItems": true,
          "items": {
            "type": "string",
            "minLength": 1,
            "maxLength": 128
          }
        }
      }
    },
    "resource": {
      "type": "object",
      "additionalProperties": false,
      "required": [
        "id",
        "type",
        "name",
        "version",
        "revision_id",
        "revision_sequence",
        "created_at",
        "updated_at",
        "publisher",
        "tags",
        "license",
        "compatibility"
      ],
      "properties": {
        "id": {
          "$ref": "#/$defs/uuid"
        },
        "type": {
          "type": "string",
          "minLength": 1,
          "maxLength": 128
        },
        "name": {
          "type": "string",
          "minLength": 1,
          "maxLength": 256
        },
        "description": {
          "type": "string",
          "maxLength": 8192
        },
        "version": {
          "type": "string",
          "maxLength": 128
        },
        "revision_id": {
          "$ref": "#/$defs/uuid"
        },
        "revision_sequence": {
          "type": "integer",
          "minimum": 1
        },
        "created_at": {
          "$ref": "#/$defs/timestamp"
        },
        "updated_at": {
          "$ref": "#/$defs/timestamp"
        },
        "publisher": {
          "$ref": "#/$defs/publisher"
        },
        "tags": {
          "type": "array",
          "uniqueItems": true,
          "items": {
            "type": "string",
            "minLength": 1,
            "maxLength": 128
          }
        },
        "license": {
          "$ref": "#/$defs/license"
        },
        "compatibility": {
          "$ref": "#/$defs/compatibility"
        }
      }
    },
    "dependency": {
      "type": "object",
      "additionalProperties": false,
      "required": [
        "resource_id",
        "version_constraint",
        "required",
        "pinned_revision_id"
      ],
      "properties": {
        "resource_id": {
          "$ref": "#/$defs/uuid"
        },
        "publisher_id": {
          "type": "string",
          "maxLength": 128
        },
        "version_constraint": {
          "type": "string",
          "minLength": 1,
          "maxLength": 128
        },
        "required": {
          "type": "boolean"
        },
        "pinned_revision_id": {
          "oneOf": [
            {
              "$ref": "#/$defs/uuid"
            },
            {
              "type": "null"
            }
          ]
        }
      }
    },
    "attachment": {
      "type": "object",
      "additionalProperties": false,
      "required": [
        "name",
        "path",
        "sha256",
        "size",
        "media_type",
        "required"
      ],
      "properties": {
        "name": {
          "type": "string",
          "minLength": 1,
          "maxLength": 256
        },
        "path": {
          "type": "string",
          "pattern": "^blobs/sha256/[0-9a-f]{2}/[0-9a-f]{2}/[0-9a-f]{64}$"
        },
        "sha256": {
          "$ref": "#/$defs/sha256"
        },
        "size": {
          "type": "integer",
          "minimum": 0
        },
        "media_type": {
          "type": "string",
          "minLength": 1,
          "maxLength": 128
        },
        "required": {
          "type": "boolean"
        }
      }
    }
  }
}
```

Semantic validation must additionally verify that the resource `type` has a registered payload schema and that the payload matches that schema.

### 17.2 Package manifest schema

File: `schemas/package/1.0.0/manifest.schema.json`

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://schemas.synlibra.invalid/package/1.0.0",
  "title": "Synlibra Package Manifest",
  "type": "object",
  "additionalProperties": false,
  "required": [
    "format",
    "format_version",
    "package",
    "resources",
    "files",
    "manifest_digest"
  ],
  "properties": {
    "format": {
      "const": "synlibra.package"
    },
    "format_version": {
      "const": "1.0.0"
    },
    "package": {
      "type": "object",
      "additionalProperties": false,
      "required": [
        "id",
        "name",
        "version",
        "created_at",
        "publisher",
        "minimum_core_version",
        "required_features"
      ],
      "properties": {
        "id": {
          "type": "string",
          "pattern": "^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
        },
        "name": {
          "type": "string",
          "minLength": 1,
          "maxLength": 256
        },
        "version": {
          "type": "string",
          "maxLength": 128
        },
        "created_at": {
          "type": "string",
          "format": "date-time"
        },
        "publisher": {
          "type": "object",
          "additionalProperties": false,
          "required": ["id", "name"],
          "properties": {
            "id": {
              "type": "string",
              "minLength": 1,
              "maxLength": 128
            },
            "name": {
              "type": "string",
              "minLength": 1,
              "maxLength": 256
            }
          }
        },
        "minimum_core_version": {
          "type": "string",
          "maxLength": 64
        },
        "required_features": {
          "type": "array",
          "uniqueItems": true,
          "items": {
            "type": "string",
            "minLength": 1,
            "maxLength": 128
          }
        }
      }
    },
    "resources": {
      "type": "array",
      "minItems": 1,
      "items": {
        "type": "object",
        "additionalProperties": false,
        "required": [
          "resource_id",
          "revision_id",
          "path",
          "sha256"
        ],
        "properties": {
          "resource_id": {
            "type": "string",
            "pattern": "^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
          },
          "revision_id": {
            "type": "string",
            "pattern": "^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
          },
          "path": {
            "type": "string",
            "pattern": "^resources/[0-9a-f-]{36}/resource\\.json$"
          },
          "sha256": {
            "type": "string",
            "pattern": "^[0-9a-f]{64}$"
          }
        }
      }
    },
    "files": {
      "type": "array",
      "items": {
        "type": "object",
        "additionalProperties": false,
        "required": [
          "path",
          "sha256",
          "size",
          "role"
        ],
        "properties": {
          "path": {
            "type": "string",
            "minLength": 1,
            "maxLength": 512
          },
          "sha256": {
            "type": "string",
            "pattern": "^[0-9a-f]{64}$"
          },
          "size": {
            "type": "integer",
            "minimum": 0
          },
          "role": {
            "enum": [
              "resource",
              "attachment",
              "payload"
            ]
          }
        }
      }
    },
    "manifest_digest": {
      "type": "string",
      "pattern": "^[0-9a-f]{64}$"
    }
  }
}
```

The schema validates structure. The importer must separately enforce unique paths, complete inventory, digest correctness, resource-to-file correspondence, and archive path safety.

### 17.3 Signature envelope schema

File: `schemas/package/1.0.0/signature.schema.json`

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://schemas.synlibra.invalid/signature/1.0.0",
  "title": "Synlibra Signature Envelope",
  "type": "object",
  "additionalProperties": false,
  "required": [
    "format",
    "format_version",
    "algorithm",
    "key_id",
    "signed_object",
    "manifest_digest",
    "signature"
  ],
  "properties": {
    "format": {
      "const": "synlibra.signature"
    },
    "format_version": {
      "const": "1.0.0"
    },
    "algorithm": {
      "const": "Ed25519"
    },
    "key_id": {
      "type": "string",
      "minLength": 1,
      "maxLength": 256
    },
    "signed_object": {
      "const": "manifest.json"
    },
    "manifest_digest": {
      "type": "string",
      "pattern": "^[0-9a-f]{64}$"
    },
    "signature": {
      "type": "string",
      "contentEncoding": "base64"
    }
  }
}
```

## 18. Required validation test suite

### Resource validation

- Valid resource for every registered type.
- Missing required metadata.
- Invalid UUIDv7.
- Invalid timestamp.
- Invalid SemVer.
- Invalid publisher metadata.
- Invalid license declaration.
- Unknown resource type.
- Unknown mandatory feature.
- Invalid payload for declared type.
- Duplicate JSON object keys.
- Excessive JSON nesting.
- Oversized resource document.
- Invalid dependency constraint.
- Self-dependency.
- Missing required dependency.
- Dependency cycle.
- Attachment digest mismatch.
- Attachment size mismatch.

### Package validation

- Valid unsigned package.
- Valid signed package.
- Valid signature from trusted key.
- Valid signature from untrusted key.
- Invalid signature.
- Revoked signing key.
- Modified manifest.
- Modified resource document.
- Modified attachment.
- Missing inventoried file.
- Undeclared archive file.
- Duplicate normalized path.
- Duplicate case-insensitive path.
- Path traversal.
- Absolute archive path.
- Symbolic link entry.
- ZIP bomb attempt.
- Excessive file count.
- Oversized compressed and decompressed content.
- Incorrect manifest digest.
- Incorrect resource inventory.
- Missing resource file.
- Extra resource file.

### Import and export

- Ordinary export and reimport.
- Install/update operation.
- Copy operation with identity remapping.
- Internal dependency remapping.
- External dependency preservation.
- No permission inheritance during copy.
- Unknown publisher remains untrusted.
- Failed import leaves no active partial resources.
- Failed activation preserves prior valid revision.
- Export includes required dependencies.
- Export includes required attachments.
- Exported package validates independently.
- Exported package remains usable without Dashboard.

## 19. Reference implementation fixtures

The standard repository must contain:

```text
synlibra-resource-standard/
├── README.md
├── LICENSE
├── schemas/
│   ├── resource/
│   │   └── 1.0.0/
│   │       └── resource.schema.json
│   ├── package/
│   │   └── 1.0.0/
│   │       ├── manifest.schema.json
│   │       └── signature.schema.json
│   └── payloads/
│       ├── standing_rule/
│       ├── fact/
│       ├── skill/
│       ├── tool_definition/
│       ├── mcp_server/
│       ├── workflow/
│       ├── collection/
│       ├── document/
│       ├── template/
│       └── configuration/
├── examples/
│   ├── valid_unsigned_package/
│   ├── valid_signed_package/
│   ├── invalid_manifest/
│   ├── invalid_signature/
│   └── dependency_examples/
├── fixtures/
│   ├── valid/
│   └── invalid/
├── validator/
│   └── README.md
└── tests/
    ├── schema_validation/
    ├── package_integrity/
    ├── signature_verification/
    └── import_export/
```

The validator should be usable without running Synlibra Core. It validates structure, schema, inventory, and integrity. Trust and activation authorization remain receiver-side decisions.

## 20. Definition of done

The standard is ready for Core integration when:

1. All common resource envelope fields are defined.
2. Every initial resource type has a payload schema.
3. The package manifest schema validates.
4. The signature envelope schema validates.
5. File inventory rules are implemented.
6. Manifest digest calculation is deterministic.
7. Signature generation and verification pass known test vectors.
8. Archive path and size limits are enforced.
9. Import validates before activation.
10. Copy operations remap identities and internal dependencies correctly.
11. Provenance is retained.
12. Unsigned and unknown-signer packages remain untrusted.
13. Export produces independently valid packages.
14. Invalid packages cannot partially modify active Core state.
15. The reference fixtures and validator tests pass.

---

## Implementation boundary

This standard defines portable resource and package representation. It does not define:

- Core permission precedence.
- The complete matching-language grammar.
- Dashboard policy authoring.
- Agent-specific lifecycle interception.
- Tool execution security.
- Organizational signing-key enrollment.

Those remain separate specifications.

**Core implementation may now begin using this standard's resource envelope, manifest, package validation, and import/export contracts.** Type-specific behavior must remain behind registered handlers so additional resource types can be introduced without redesigning the package format.