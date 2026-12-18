# Synlibra Shared Resource Package Standard
## Package Format, Manifest, Validation and Exchange Specification

**Document type:** Shared technical standard  
**Version:** 1.0  
**Status:** Implementation baseline  
**Applies to:** Synlibra Core, Synlibra Agent Integrations, Synlibra Dashboard, compatible third-party tools  
**License:** MIT

---

# 1. Purpose

The Synlibra Shared Resource Package Standard defines a common, portable format for packaging, validating, importing, exporting, and exchanging Synlibra resources.

The standard ensures that independently developed tools and agent integrations can exchange resources without relying on undocumented internal database structures.

The package format is independent of:

- Operating system.
- AI agent.
- Synlibra installation location.
- Local database implementation.
- Dashboard deployment model.
- Resource ownership.

The standard defines package structure and interchange behavior. It does not replace Core's resource registry, permission system, trust model, or lifecycle engine.

# 2. Design principles

1. Packages are portable and self-describing.
2. Package validation occurs before activation.
3. Content integrity is independently verifiable.
4. Package authenticity is distinct from content integrity.
5. Resource identity and revision history are preserved.
6. Ownership and permissions are not implicitly transferred.
7. Imported content is not automatically trusted.
8. Dependencies are explicitly declared.
9. Unknown optional extensions may be preserved.
10. Unknown mandatory features cause a clear compatibility failure.
11. Packages must not require network access to inspect or validate.
12. A package must never execute its contents during validation.

# 3. File format

The standard package extension is:

`.synpkg`

A package is a ZIP-compatible archive using a documented, deterministic internal layout.

The archive must not contain:

- Absolute paths.
- Parent-directory traversal paths.
- Symbolic links.
- Device files.
- Executable archive extraction instructions.
- Duplicate normalized file paths.
- Ambiguous case-colliding paths.
- Undeclared files outside the package manifest.

Implementations must reject path traversal attempts, malformed archives, unsupported compression methods, excessive nesting, and resource exhaustion attempts.

The package must be readable without executing any embedded content.

# 4. Package directory structure

The standard package layout is:

```text
example.synpkg
├── manifest.json
├── signature/
│   ├── signature.json
│   └── signature.bin
├── resources/
│   ├── resource-001/
│   │   ├── resource.json
│   │   └── content/
│   │       └── content.json
│   └── resource-002/
│       ├── resource.json
│       └── content/
│           └── document.pdf
└── assets/
    └── shared/
        └── image.png
```

The signature directory is optional for unsigned packages.

Each resource directory contains exactly one resource descriptor and its declared content.

Assets may be shared where the manifest explicitly identifies their use.

A package may contain multiple resources, including their dependencies, provided the manifest declares the complete package contents.

# 5. Manifest

`manifest.json` is the authoritative description of the package.

It must use UTF-8 JSON.

The initial manifest schema is:

```json
{
  "format": "synlibra-package",
  "format_version": "1.0",
  "package_id": "01900000-0000-7000-8000-000000000001",
  "created_at": "2026-12-12T12:00:00Z",
  "producer": {
    "name": "Synlibra",
    "version": "2.0.0"
  },
  "package_version": "1.0.0",
  "minimum_core_version": "2.0.0",
  "resources": [
    {
      "resource_id": "01900000-0000-7000-8000-000000000002",
      "revision_id": "01900000-0000-7000-8000-000000000003",
      "path": "resources/resource-001/resource.json",
      "content": [
        {
          "path": "resources/resource-001/content/content.json",
          "media_type": "application/json",
          "size": 1024,
          "sha256": "REPLACE_WITH_64_HEX_CHARACTERS"
        }
      ]
    }
  ],
  "assets": [],
  "dependencies": [],
  "extensions": [],
  "integrity": {
    "algorithm": "sha256",
    "manifest_digest": "REPLACE_WITH_64_HEX_CHARACTERS"
  }
}
```

This is an illustrative structure. Production schemas must define field types, required fields, constraints, and permitted extensions formally.

## 5.1 Required fields

Every package must include:

- Format identifier.
- Format version.
- Package ID.
- Creation timestamp.
- Producer identity.
- Package version.
- Minimum supported Core version.
- Resource list.
- Content integrity declarations.

The manifest must not rely on filenames or directory ordering to identify resources.

## 5.2 Optional fields

Optional metadata may include:

- Description.
- Publisher.
- Source repository.
- License identifier.
- Homepage.
- Tags.
- Exporting organization.
- Exporting user.
- Export reason.
- Original package lineage.
- Build information.
- Extension declarations.

Optional metadata does not grant trust or authority.

# 6. Resource descriptor

Each resource has a `resource.json` descriptor.

Example:

```json
{
  "resource_id": "01900000-0000-7000-8000-000000000002",
  "revision_id": "01900000-0000-7000-8000-000000000003",
  "resource_type": "standing_rule",
  "type_schema_version": "1.0.0",
  "name": "Example Standing Rule",
  "description": "Example description.",
  "compatibility_version": "1.0.0",
  "lifecycle": "draft",
  "trust": {
    "status": "untrusted",
    "provenance": "imported"
  },
  "scope": {
    "type": "user"
  },
  "owner": {
    "type": "external"
  },
  "content": {
    "path": "resources/resource-001/content/content.json",
    "media_type": "application/json"
  },
  "dependencies": [],
  "tags": [
    "example"
  ],
  "created_at": "2026-12-12T12:00:00Z",
  "revision": {
    "parent_revision_id": null,
    "change_summary": "Initial revision"
  },
  "extensions": []
}
```

Implementations must validate the descriptor against the schema registered for its resource type and type-schema version.

## 6.1 Identity

Resource ID and revision ID are separate.

The resource ID identifies the logical resource. The revision ID identifies an immutable version.

An update must create a new revision ID.

A copied resource must receive a new resource ID and revision ID. Its source may be recorded as lineage metadata.

An importer must not silently replace an existing resource solely because the imported resource has the same name.

# 7. Resource content

Resource content is separate from its descriptor.

The descriptor declares the content path and media type.

Supported initial content types include:

- UTF-8 text.
- Markdown.
- JSON.
- YAML where explicitly supported by the resource type.
- PDF.
- Common image formats.
- Other registered binary types.

The resource type defines how content is interpreted.

Content must be treated as data during package validation. No scripts, executable hooks, or embedded instructions may run merely because a package is opened or imported.

A future resource type may define executable behavior, but execution must require explicit authorization, a registered execution mechanism, and the applicable Core security controls.

# 8. Dependencies

Dependencies are declared explicitly.

Example:

```json
{
  "resource_id": "01900000-0000-7000-8000-000000000010",
  "required": true,
  "version_constraint": ">=1.0.0 <2.0.0",
  "resource_type": "skill"
}
```

A dependency may refer to:

- Another resource included in the same package.
- A resource already registered in the target Core.
- An explicitly resolvable external package identity.

Dependencies must declare whether they are required or optional.

Required dependencies that are missing or incompatible prevent activation.

Optional dependencies may be missing, but the importer must report them.

Cycles and prohibited dependency graphs must be rejected.

The importer must never silently download dependencies from an arbitrary location. External retrieval requires an explicitly configured trusted source and separate authorization.

# 9. Content integrity

Every declared content file must have:

- Relative package path.
- Media type.
- Byte size.
- SHA-256 digest.

The importer verifies the actual bytes against the declared size and digest.

The manifest itself must also be integrity-protected.

The manifest digest is calculated using the canonicalization and digest procedure defined below.

A mismatch causes package validation failure.

Integrity verification does not prove who created a package. Authenticity is handled by digital signatures.

# 10. Canonicalization

Use RFC 8785 JSON Canonicalization Scheme (JCS) for JSON canonicalization.

The canonical manifest digest is SHA-256 over the canonicalized manifest with the `integrity.manifest_digest` field omitted.

The signature payload uses the same canonicalized manifest with the digest included and the signature files excluded.

The signature must therefore cover:

- Package identity.
- Format version.
- Producer.
- Resource descriptors.
- Resource identities and revisions.
- Content paths and hashes.
- Dependency declarations.
- Declared extensions.
- Minimum compatibility requirements.

The signature must not include itself.

Any content change that changes a declared content digest must invalidate the signature.

# 11. Digital signatures

Signing is optional for a general-purpose portable package, but required where policy demands authenticated provenance.

Use established digital signature algorithms through maintained cryptographic libraries.

Initial supported signature algorithm:

- Ed25519.

The signature descriptor contains:

```json
{
  "signature_format": "synlibra-signature",
  "signature_version": "1.0",
  "algorithm": "Ed25519",
  "key_id": "publisher-key-001",
  "signer": {
    "type": "publisher",
    "identity": "example-publisher"
  },
  "signed_at": "2026-12-12T12:00:00Z",
  "manifest_digest": "REPLACE_WITH_64_HEX_CHARACTERS"
}
```

The signature bytes are stored in `signature.bin`.

The key identifier is a reference, not proof of trust.

Importers must obtain trusted public keys through an independently trusted configuration or policy channel.

A self-signed package is not automatically trusted.

Signature verification failure must be reported distinctly from unsigned content.

# 12. Trust and ownership semantics

Package metadata cannot independently establish trusted ownership.

On import:

- Preserve source identity and provenance as metadata.
- Establish local ownership according to the importer's selected ownership policy.
- Do not transfer source permissions.
- Do not transfer organizational authority.
- Do not automatically grant execution trust.
- Preserve signature verification results.
- Preserve original resource and revision identities when importing as the same logical resource.
- Generate new identities when importing as a copy.

A package signed by a known publisher may qualify for a configured trust policy, but the trust decision remains with the receiving environment.

Organizational resources require authenticated organizational provenance and must comply with Core's verified policy state.

# 13. Package extensions

The manifest supports an `extensions` array.

An extension must include:

- Namespace.
- Extension identifier.
- Version.
- Whether it is required.
- Extension-specific metadata.

Unknown optional extensions may be preserved and ignored.

Unknown required extensions cause an unsupported-feature error.

An implementation must never silently ignore a required security, compatibility, or execution feature.

Extensions must not redefine core identity, signature, integrity, ownership, or trust semantics.

# 14. Package validation process

Import validation occurs in stages.

## Stage 1: Archive safety

- Check archive structure.
- Reject traversal paths.
- Reject absolute paths.
- Reject duplicate normalized paths.
- Reject unsupported archive entries.
- Apply archive-size and expansion limits.
- Reject malformed archive data.

## Stage 2: Manifest validation

- Parse UTF-8 JSON.
- Validate schema.
- Validate package format and version.
- Validate IDs and timestamps.
- Validate declared paths.
- Validate required fields.
- Validate extension declarations.

## Stage 3: Integrity

- Verify declared content sizes.
- Verify content hashes.
- Verify manifest digest.
- Detect undeclared files.
- Detect missing declared files.

## Stage 4: Signature

- Determine whether a signature exists.
- Validate signature structure.
- Resolve signer key through a trusted source.
- Verify cryptographic signature.
- Report unsigned, unknown signer, expired/revoked key where supported, and invalid signature distinctly.

## Stage 5: Resource validation

- Validate resource descriptors.
- Validate type schemas.
- Validate content formats.
- Validate compatibility.
- Validate resource identity and revision relationships.

## Stage 6: Dependency validation

- Resolve internal dependencies.
- Check locally available dependencies.
- Verify version constraints.
- Detect cycles.
- Report missing optional dependencies.

## Stage 7: Target environment validation

- Check Core compatibility.
- Check organizational restrictions.
- Check permissions.
- Check identity collisions.
- Check trust requirements.
- Check storage capacity.

## Stage 8: Import decision

Produce a complete validation report.

No resource is activated during validation.

Activation occurs only after an authorized import operation.

# 15. Validation report

Every import attempt returns a structured report.

It must include:

- Package ID.
- Format version.
- Validation timestamp.
- Overall result.
- Compatibility result.
- Integrity result.
- Signature result.
- Resource count.
- Valid resource count.
- Invalid resource count.
- Dependency results.
- Identity conflicts.
- Trust status.
- Warnings.
- Errors.
- Required remediation.

Possible overall results:

- Valid.
- Valid with warnings.
- Invalid.
- Unsupported.
- Requires authorization.
- Requires conflict resolution.

A valid package is not automatically approved for activation.

# 16. Import modes

The standard supports three import intentions.

**Import as existing resource**

Preserves the logical resource identity and imports a new revision where authorized and compatible. Requires explicit revision conflict handling.

**Import as copy**

Creates new resource and revision identities, assigns ownership according to local policy, and records source lineage.

**Import as organizational resource**

Permitted only through an authenticated organizational management workflow. Organizational authority is established through Dashboard policy and verified Core state, not package metadata alone.

The importer must explicitly identify the intended mode. There is no silent default that can overwrite existing resources.

# 17. Export behavior

Exporters must produce valid packages and include all declared required content.

Export must:

- Preserve revision identity.
- Preserve content hashes.
- Preserve dependency declarations.
- Preserve provenance metadata.
- Include required assets.
- Identify unsupported or omitted optional data.
- Avoid exporting secret material unless an explicitly authorized secret-export mechanism exists.

A normal package export must not include local credentials, encryption keys, agent authentication tokens, or private organizational signing keys.

Where resource content references a local-only path, the exporter must report that the referenced content is unavailable or nonportable.

# 18. Resource history

The package format may include multiple revisions.

When included, revision history must preserve:

- Revision ID.
- Parent revision.
- Creation timestamp.
- Author/principal provenance.
- Change summary.
- Content hash.
- Compatibility version.
- Dependency snapshot.

A package containing only the current revision must clearly identify itself as a current-state export rather than a complete history export.

Importing history must not overwrite existing local audit events.

# 19. Versioning and compatibility

The package format uses Semantic Versioning.

- Major: incompatible package structure or interpretation.
- Minor: backward-compatible additions.
- Patch: clarifications and nonbreaking corrections.

An importer must reject unsupported major versions.

An importer may accept a newer minor version only when all required features are understood and all unknown extensions are optional.

Package format compatibility is distinct from:

- Core API compatibility.
- Resource type schema compatibility.
- Resource compatibility version.
- Agent integration compatibility.

These versions must not be conflated.

# 20. Security and resource limits

Implementations must impose configurable safety limits.

Limits must cover:

- Maximum compressed archive size.
- Maximum expanded archive size.
- Maximum individual file size.
- Maximum number of files.
- Maximum path length.
- Maximum JSON nesting depth.
- Maximum resource count.
- Maximum dependency count.
- Maximum string and metadata lengths.

Limits must be configurable within safe implementation bounds.

The importer must defend against decompression bombs, malformed archives, parser exhaustion, path traversal, duplicate entries, hash substitution, and malicious content.

Do not trust MIME types based solely on file extensions.

No package content may execute during inspection, validation, or ordinary import.

# 21. Error codes

Implementations must provide stable machine-readable codes.

Initial codes:

| Code | Meaning |
|---|---|
| `PKG_INVALID_ARCHIVE` | Invalid or malformed archive |
| `PKG_PATH_TRAVERSAL` | Unsafe archive path |
| `PKG_DUPLICATE_PATH` | Duplicate normalized path |
| `PKG_SIZE_LIMIT` | Configured size limit exceeded |
| `PKG_MANIFEST_MISSING` | Manifest missing |
| `PKG_MANIFEST_INVALID` | Manifest schema invalid |
| `PKG_FORMAT_UNSUPPORTED` | Unsupported package format |
| `PKG_EXTENSION_REQUIRED` | Unsupported required extension |
| `PKG_CONTENT_MISSING` | Declared content missing |
| `PKG_CONTENT_HASH_MISMATCH` | Content integrity failure |
| `PKG_MANIFEST_HASH_MISMATCH` | Manifest digest failure |
| `PKG_SIGNATURE_INVALID` | Invalid digital signature |
| `PKG_SIGNATURE_UNKNOWN_KEY` | Signer key not trusted or unavailable |
| `PKG_SIGNATURE_REQUIRED` | Signature required by policy |
| `PKG_RESOURCE_INVALID` | Resource descriptor or content invalid |
| `PKG_DEPENDENCY_MISSING` | Required dependency missing |
| `PKG_DEPENDENCY_INCOMPATIBLE` | Dependency version incompatible |
| `PKG_DEPENDENCY_CYCLE` | Prohibited dependency cycle |
| `PKG_IDENTITY_CONFLICT` | Resource identity conflict |
| `PKG_CORE_INCOMPATIBLE` | Target Core version incompatible |
| `PKG_PERMISSION_DENIED` | Import operation unauthorized |
| `PKG_POLICY_REJECTED` | Organizational policy prohibits import |
| `PKG_TRUST_REQUIRED` | Trust requirement not satisfied |

Error messages may contain additional detail but must not replace the stable error code.

# 22. Reference implementation requirements

A conforming implementation must provide:

- Manifest parser.
- JSON schema validation.
- Archive safety validation.
- Path normalization.
- Content hash verification.
- Manifest digest verification.
- Signature verification.
- Resource schema validation.
- Dependency validation.
- Compatibility checks.
- Validation report generation.
- Safe export.
- Import without automatic activation.
- Identity conflict handling.

Core is the reference authority for activation and local permission enforcement.

Other tools may inspect or validate packages but cannot independently claim that a package is activated or trusted in a target Core installation.

# 23. Conformance tests

Every implementation must pass tests for:

- Valid unsigned package.
- Valid signed package.
- Invalid signature.
- Unknown signer.
- Tampered content.
- Tampered manifest.
- Missing content.
- Undeclared content.
- Duplicate paths.
- Path traversal.
- Absolute paths.
- Malformed archive.
- Decompression limit.
- Unsupported format version.
- Unknown optional extension.
- Unknown required extension.
- Missing dependency.
- Incompatible dependency.
- Dependency cycle.
- Identity collision.
- Copy import.
- Existing-resource import.
- Untrusted resource import.
- Organizational policy rejection.
- Export and re-import integrity.
- Revision history preservation.

Test fixtures must include both valid and deliberately malicious packages.

# 24. Future compatibility

The format must allow future additions without invalidating existing packages.

Possible future extensions include:

- Additional signature algorithms.
- Multiple signatures.
- Publisher certificates.
- External package catalogs.
- Richer resource type schemas.
- Optional semantic indexing metadata.
- Encrypted resource content.
- Delta packages.
- Provenance attestations.

These are not requirements for version 1.0.

They must not be introduced in a way that weakens the core integrity, trust, or validation rules.

# 25. Non-negotiable requirements

- Packages are self-describing.
- Content is hash-verified.
- Signatures are separate from trust decisions.
- Imports never automatically establish trust.
- Package inspection never executes content.
- Resource identity and revision identity remain distinct.
- Ownership and permissions are not silently transferred.
- Required dependencies must be satisfied before activation.
- Unknown mandatory features are rejected.
- Archive extraction is safe.
- Organizational authority comes from verified policy, not package metadata.
- Package format compatibility is independent of Core API compatibility.

**End of specification.**