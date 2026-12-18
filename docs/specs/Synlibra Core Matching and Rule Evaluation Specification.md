# Synlibra Core Matching and Rule Evaluation Specification

**Document type:** Implementation specification  
**Product:** Synlibra Core  
**Status:** Implementation baseline  
**Applies to:** Standalone and organizational installations  
**Related specifications:** Synlibra Core 2.0, Core Database Specification, Core Authorization Specification, Core API Specification, Agent Integration Specification, Synlibra Resource/Package Standard

---

## 1. Purpose

This specification defines how Synlibra Core discovers, selects, orders, evaluates, and delivers resources to authorized agent integrations.

It establishes:

- A deterministic resource-matching system.
- A typed, versioned matching language.
- Resource classification and applicability.
- Tier 1 mandatory and Tier 2 conditional retrieval.
- Rule evaluation and conflict handling.
- Authority and precedence.
- Dependency resolution during retrieval.
- Context and token-budget handling.
- Cache behavior and invalidation.
- Evaluation result contracts.
- Failure and degraded-operation behavior.
- Required tests and acceptance criteria.

The purpose is to make relevant shared resources available to agents without requiring the agent to repeatedly load every available resource into its context.

The Core must make matching decisions consistently across supported integrations.

## 2. Fundamental design principles

### 2.1 Deterministic by default

Given the same:

- Resource database state.
- Authenticated principal and agent identity.
- Request context.
- Active organizational policy.
- Matching-language version.
- Evaluation configuration.

Core must produce the same matching and evaluation result.

Matching must not depend on random selection, database row order, timing, or whichever agent happens to request the resources.

### 2.2 No embeddings required

The initial implementation must not require:

- Vector databases.
- Embedding models.
- External AI services.
- Semantic search APIs.
- Local inference hardware.

Ordinary matching must work using structured metadata, explicit conditions, resource types, tags, scope, and other defined deterministic criteria.

Semantic discovery may be introduced as an optional later capability. It cannot replace deterministic mandatory-rule evaluation.

### 2.3 Mandatory rules are not optional suggestions

Tier 1 rules are mandatory within their applicable scope.

They must be included in the evaluation result whenever applicable.

Core must not silently omit, truncate, downgrade, or replace them because of a context limit or performance preference.

### 2.4 Conditional resources remain conditional

Tier 2 resources are selected when their defined applicability conditions match the request context.

A Tier 2 resource must not become mandatory merely because it is relevant, popular, frequently used, or semantically similar.

### 2.5 Separate retrieval from enforcement

Retrieving a resource does not establish that the host agent received it, followed it, or enforced it.

Core reports what it determined and delivered. The adapter reports what it actually did. Verified host enforcement is a separate fact.

### 2.6 Facts are not behavioral rules

Facts, reference information, and behavioral instructions are distinct resource categories.

A fact may inform an answer, but it must not silently become an instruction governing agent behavior.

### 2.7 No silent failure

If Core cannot determine which mandatory rules apply, cannot validate a required dependency, detects an unresolved conflict, or cannot provide the required content, it must return an explicit result.

It must not return an apparently complete successful evaluation.

---

## 3. Resource evaluation model

### 3.1 Resource categories

The matching engine must recognize at least these resource categories:

| Category | Purpose |
|---|---|
| `standing_rule` | Persistent behavioral instruction |
| `fact` | Reference information or factual context |
| `skill` | Reusable task capability or instruction set |
| `tool` | Definition of an available tool |
| `mcp_server` | MCP server configuration or definition |
| `workflow` | Ordered reusable process |
| `collection` | Grouping of related resources |
| `document` | Reference documentation |
| `template` | Reusable structured content |
| `configuration` | Configuration information |
| `other` | Valid registered extension type |

The matching engine must use the registered resource type and its declared schema.

It must not infer that a document is a behavioral rule simply because its text contains imperative language.

### 3.2 Rule priority tiers

Behavioral rules use two initial retrieval tiers.

<text weight="semibold">Tier 1 — Mandatory rules</text>

Tier 1 rules must be loaded and evaluated whenever their applicability conditions match the request.

They are not ordinary relevance-ranked results.

Examples include:

- Rules that always apply to the installation.
- User standing instructions.
- Verified organizational requirements.
- Mandatory task or scope restrictions.
- Security and integrity requirements.

Tier 1 applicability is established through deterministic conditions and authority, not relevance scores.

<text weight="semibold">Tier 2 — Conditional rules and resources</text>

Tier 2 resources are retrieved when their matching conditions apply.

Examples include:

- Project-specific instructions.
- Language or framework conventions.
- Task-specific workflows.
- Conditional skills.
- Relevant reference material.
- Context-specific facts.

Tier 2 selection must be deterministic and explainable.

### 3.3 Additional resource classifications

The Core may support additional classifications in future versions, but the initial implementation must not create a complicated hierarchy of overlapping priority tiers.

The two-tier rule model is sufficient for the initial implementation.

Resource category, trust level, authority, lifecycle, and retrieval tier are separate properties. They must not be collapsed into one field.

### 3.4 Facts

Facts may be retrieved by matching conditions.

They must retain their factual classification and provenance.

A fact must not be interpreted as an instruction unless an explicitly defined resource or rule references it as part of an instruction.

The Core should preserve:

- Fact identity.
- Revision identity.
- Source or provenance.
- Scope.
- Validity information, where applicable.
- Trust classification.

The Core must not silently promote untrusted imported facts into verified facts.

---

## 4. Request context

### 4.1 Purpose

The matching engine evaluates a structured request context supplied by the authenticated Core API request and verified installation state.

The context describes the current task and its known environment.

It is not an unrestricted copy of the user's conversation.

### 4.2 Context fields

The initial context model supports the following fields:

| Field | Type | Description |
|---|---|---|
| `request_type` | String | Type of operation or request |
| `task_categories` | Array of strings | Declared task categories |
| `task_tags` | Array of strings | Structured task tags |
| `project_id` | String or null | Known project identity |
| `project_tags` | Array of strings | Known project classifications |
| `agent_application` | String | Registered agent application |
| `agent_capabilities` | Array | Verified integration capabilities |
| `machine_id` | String | Authenticated machine identity |
| `principal_id` | String | Authenticated human or agent principal |
| `team_ids` | Array of strings | Verified organizational team membership |
| `organization_id` | String or null | Verified organization identity |
| `language` | String or null | Known task language |
| `frameworks` | Array of strings | Known frameworks or platforms |
| `file_types` | Array of strings | Relevant file or artifact types |
| `environment_tags` | Array of strings | Structured environment classifications |
| `explicit_resource_ids` | Array of strings | Resources explicitly requested |
| `exclusions` | Array of strings | Explicitly excluded optional categories or resources |

Fields may be omitted when unknown.

An omitted field is not equivalent to an empty value unless the matching operator explicitly defines that behavior.

### 4.3 Context provenance

Every context value must have a known source classification:

- Core verified.
- Organizationally verified.
- Authenticated principal supplied.
- Registered agent supplied.
- User-provided task metadata.
- Derived by a deterministic Core process.

The Core must not treat an agent-supplied value as verified organizational identity.

### 4.4 Context size

The context sent to the matching engine must be bounded.

The Core must reject malformed or excessively large context rather than allowing arbitrary input to consume unbounded resources.

### 4.5 Conversation contents

Core does not require unrestricted access to agent conversations.

An integration may provide structured task metadata and selected context needed for matching.

The integration must not represent inferred or guessed context as verified fact.

### 4.6 Unknown context

If a matching condition depends on a value that is unknown, the condition evaluates to `unknown`, not automatically `true`.

The rule's declared unknown-value behavior determines whether the rule:

- Remains applicable conservatively.
- Is excluded from optional retrieval.
- Requires clarification.
- Causes an evaluation failure.

Mandatory security restrictions must never become inapplicable merely because the agent omitted a context field.

---

## 5. Matching language

### 5.1 Requirements

The initial matching language must be:

- Typed.
- Versioned.
- Deterministic.
- Serializable as JSON.
- Validatable without executing arbitrary code.
- Safe to evaluate against untrusted input.
- Independent of a particular agent application.

The language must not permit:

- Arbitrary SQL.
- Shell commands.
- Embedded scripts.
- Dynamic code execution.
- Arbitrary filesystem access.
- Network requests.
- Unbounded recursion.
- Unbounded regular expressions.
- Runtime evaluation of arbitrary expressions.

### 5.2 Matching document

A matching definition uses a versioned structure.

Example:

```json
{
  "language": "synlibra.match",
  "version": "1.0",
  "mode": "all",
  "conditions": [
    {
      "field": "task_categories",
      "operator": "contains",
      "value": "software_development"
    },
    {
      "field": "frameworks",
      "operator": "contains_any",
      "value": ["go", "python"]
    }
  ]
}
```

The example is illustrative of the initial grammar.

The Resource/Package Standard must define the exact JSON Schema used to validate this document.

### 5.3 Logical operators

The initial language supports:

| Operator | Meaning |
|---|---|
| `all` | Every child condition must match |
| `any` | At least one child condition must match |
| `not` | Negates one supported condition |

Nesting is permitted within a defined maximum depth.

The implementation must enforce the depth and node-count limits before evaluation.

### 5.4 Field operators

The initial operator set is:

| Operator | Supported value type | Meaning |
|---|---|---|
| `equals` | String, number, boolean | Exact typed equality |
| `not_equals` | String, number, boolean | Exact typed inequality |
| `contains` | Array or string | Contains an exact member or substring as defined by field type |
| `contains_any` | Array | At least one listed value is present |
| `contains_all` | Array | Every listed value is present |
| `in` | Scalar | Value is in a declared set |
| `exists` | Boolean | Field is present and known |
| `starts_with` | String | String begins with specified value |
| `ends_with` | String | String ends with specified value |
| `greater_than` | Number | Numeric comparison |
| `less_than` | Number | Numeric comparison |
| `version_satisfies` | Version string | Version meets a declared constraint |

An operator must only be used with compatible field and value types.

The validator must reject incompatible combinations.

### 5.5 Field registry

Fields are not arbitrary object paths.

The matching language uses a registered field catalog.

Each field definition must specify:

- Stable field identifier.
- Data type.
- Permitted operators.
- Source classification.
- Whether the field may be absent.
- Normalization rules.
- Whether it can be used in mandatory-rule matching.
- Schema version introduced.

A resource cannot introduce a new trusted field merely by referencing it in a matching definition.

New fields require a registered schema extension.

### 5.6 Normalization

String normalization must be deterministic.

The initial implementation should use:

- UTF-8 validation.
- Unicode normalization using NFC.
- Case-insensitive matching only for fields explicitly defined as case-insensitive.
- Exact identifier matching for IDs.
- No implicit stemming.
- No fuzzy spelling correction.
- No locale-dependent comparisons.

Case normalization must not be applied to identifiers or values whose case is semantically significant.

### 5.7 Unknown fields

An unknown field causes validation failure.

It must not be ignored.

This prevents a resource from appearing valid while silently losing a condition that its author believed was enforced.

### 5.8 Version constraints

Version matching must use a documented version comparison scheme.

For SemVer fields, use semantic version comparison rather than lexicographic string comparison.

The matching-language version and resource version are separate.

### 5.9 Deterministic evaluation

Every supported operator must produce a defined result for:

- Valid input.
- Missing field.
- Null value.
- Wrong type.
- Empty array.
- Empty string.
- Invalid version.
- Unsupported operator.

No operator may rely on implementation-specific truthiness.

---

## 6. Three-valued matching results

### 6.1 Result values

Every condition evaluates to one of:

- `true`
- `false`
- `unknown`

`unknown` means the Core cannot establish whether the condition matches using the available valid context.

### 6.2 Missing values

A missing value produces `unknown` unless the operator explicitly defines missing-field behavior.

A missing value must not be treated as an empty string, zero, false, or empty array without an explicit rule.

### 6.3 Logical behavior

Use deterministic three-valued logic.

For `all`:

| Conditions | Result |
|---|---|
| All true | true |
| Any false | false |
| No false and at least one unknown | unknown |

For `any`:

| Conditions | Result |
|---|---|
| Any true | true |
| All false | false |
| No true and at least one unknown | unknown |

For `not`:

| Input | Result |
|---|---|
| true | false |
| false | true |
| unknown | unknown |

### 6.4 Unknown handling by tier

Tier 1 and Tier 2 must not interpret unknown results identically in every situation.

**Tier 1:**

- If the rule is unconditionally applicable, it is included regardless of optional context fields.
- If a mandatory applicability condition evaluates to unknown, Core must apply the rule's declared conservative behavior.
- If no safe behavior is defined, return `mandatory_context_incomplete`.
- A mandatory rule cannot be silently excluded because context is incomplete.

**Tier 2:**

- A rule whose conditions evaluate to `true` is eligible for selection.
- A rule whose conditions evaluate to `false` is excluded.
- A rule whose conditions evaluate to `unknown` is normally not selected.
- An integration may request clarification or provide additional context and repeat evaluation.

Unknown Tier 2 conditions must not automatically become mandatory.

---

## 7. Rule matching and applicability

### 7.1 Applicability dimensions

A resource may define applicability using:

- Retrieval tier.
- Resource type.
- Scope.
- Principal.
- Agent.
- Machine.
- Organization.
- Project.
- Task category.
- Task tags.
- Framework.
- Language.
- File type.
- Environment.
- Explicit resource reference.
- Validity period.
- Lifecycle state.
- Trust classification.
- Organizational policy.

These dimensions are evaluated independently according to their definitions.

### 7.2 Explicit resource requests

An explicit resource request is a request to retrieve a particular resource or revision.

It does not bypass:

- Authentication.
- Authorization.
- Lifecycle checks.
- Trust restrictions.
- Organizational policy.
- Dependency validation.
- Integrity verification.

Explicitly requesting a resource does not make it applicable if mandatory restrictions prohibit its use.

### 7.3 Scope filtering

Core must filter resources by authenticated and verified scope.

Resources outside the caller's authorized scope must not appear in ordinary discovery results.

The Core must not disclose the existence of protected resources through match counts, error messages, or ranking metadata.

### 7.4 Lifecycle filtering

Only resources in an eligible lifecycle state may be selected for normal use.

Default behavior:

| Lifecycle state | Normal retrieval |
|---|---|
| `draft` | No |
| `pending_validation` | No |
| `active` | Yes, subject to other checks |
| `inactive` | No |
| `archived` | No |
| `quarantined` | No |
| `deprecated` | Only where policy and compatibility permit |
| `deleted` | No |

Administrative inspection and recovery operations may access otherwise unavailable resources when separately authorized.

### 7.5 Trust filtering

Trust is evaluated separately from lifecycle.

A resource's trust level determines whether it may be used for a particular purpose.

For example:

- Untrusted content may be available for isolated inspection.
- Reviewed resources may be available under defined restrictions.
- Trusted resources may be used within their approved scope.
- Organization-verified resources may satisfy organizational trust requirements.
- System resources are protected by Core integrity controls.

An untrusted imported resource must never override a trusted mandatory rule.

### 7.6 Validity periods

If a resource has an effective start or expiration time, Core must evaluate it against trusted system time.

Expired resources must not be selected for normal use.

An unknown or invalid time value must not silently make a resource permanently valid.

---

## 8. Tier 1 mandatory-rule evaluation

### 8.1 Selection

Tier 1 selection must include every applicable mandatory rule that:

- Is within the authenticated scope.
- Is active and valid.
- Has an acceptable trust state.
- Is not superseded by a valid higher-authority revision or policy.
- Passes required integrity validation.

The Core must not select only the highest-scoring Tier 1 rules.

### 8.2 Mandatory completeness

The Core must calculate whether the complete mandatory set can be supplied to the integration.

This includes:

- Mandatory rule content.
- Required dependency content.
- Required policy metadata.
- Required evaluation instructions.
- Required acknowledgment restrictions.

If the complete mandatory set cannot be delivered, Core must report an incomplete result.

### 8.3 No truncation

Tier 1 content must never be silently truncated to satisfy a context budget.

The Core must not:

- Remove the oldest rule.
- Remove the least frequently used rule.
- Keep only the highest-ranked rules.
- Replace a long rule with an unverified summary.
- Omit a rule because another agent has already retrieved it.
- Assume that a previous request means the agent still has the rule.

### 8.4 Rule compression

The initial implementation must not automatically summarize, rewrite, or compress mandatory rules.

Any future compression mechanism must preserve the exact authoritative meaning and be separately validated.

The safe initial behavior is to deliver the authoritative content or report that it cannot be delivered.

### 8.5 Mandatory content unavailable

If a required rule is missing, corrupt, unauthorized, invalid, or has an unsatisfied required dependency:

- Do not claim successful evaluation.
- Return the appropriate blocking or incomplete result.
- Identify the affected resource where disclosure is authorized.
- Record the relevant integrity or availability event.
- Apply the adapter's supported enforcement behavior.

### 8.6 Mandatory rule applicability changes

When policy, scope, or resource state changes, the mandatory set must be recalculated.

A cached previous result cannot establish that the current request has the same mandatory rules.

---

## 9. Tier 2 conditional retrieval

### 9.1 Selection

Tier 2 resources are selected when:

1. The resource is authorized and within scope.
2. Its lifecycle state permits use.
3. Its trust level permits the intended use.
4. Its applicability conditions evaluate to true.
5. Required dependencies can be satisfied.
6. It is compatible with the requesting integration.

### 9.2 Deterministic selection

The initial selection order must use explicit, stable fields.

Recommended ordering:

1. Explicitly requested resource IDs.
2. Exact project match.
3. Exact task-category match.
4. Exact framework or language match.
5. Exact file-type or environment match.
6. Declared resource priority.
7. Stable resource ID as final tie-breaker.

The ordering determines presentation and optional budget selection. It does not change authority.

The Core must not use an undocumented numerical relevance score.

### 9.3 Resource priority

A resource may declare a bounded priority value for deterministic ordering among otherwise eligible Tier 2 resources.

The priority:

- Is not an authority level.
- Cannot elevate a resource above mandatory rules.
- Cannot override trust.
- Cannot override authorization.
- Cannot make a false match true.
- Cannot suppress another mandatory resource.

The permitted range and default value must be defined by the Resource/Package Standard.

### 9.4 Optional budget

When optional retrieval exceeds the available context budget, Core may omit eligible Tier 2 resources according to the deterministic selection order.

The result must identify omitted resources or provide a count and reason appropriate to the caller's authorization.

Tier 2 omission is not a mandatory-rule failure.

### 9.5 Repeated retrieval

Core may avoid retransmitting unchanged content when the integration has a verified content cache and supplies the correct revision and digest.

However, Core must still establish that:

- The resource remains authorized.
- The resource remains applicable.
- The revision remains valid.
- No newer mandatory policy invalidates it.
- The receiving integration's cache is trustworthy.

A previous retrieval is not proof of current authorization.

---

## 10. Authority and rule conflicts

### 10.1 Authority order

Rule evaluation uses the established authority hierarchy:

1. Core security and integrity protections.
2. Verified mandatory organizational policies.
3. Authorized local user rules.
4. Ordinary imported and third-party resources.
5. Untrusted content.

A lower-authority resource cannot override a higher-authority instruction.

### 10.2 Conflict detection

The Core must detect conflicts where it can establish them from structured metadata and declared rule relationships.

The initial implementation must support explicit conflict declarations and conflict groups.

It must not claim to solve every semantic contradiction in arbitrary natural-language content.

### 10.3 Explicit conflict declarations

Resources may declare:

- Conflict group.
- Conflicting resource IDs.
- Supersedes resource or revision.
- Required replacement relationship.
- Mutually exclusive applicability.

These declarations must be validated against resource identity, authority, ownership, and revision history.

A resource cannot claim to supersede a higher-authority resource merely by including a `supersedes` field.

### 10.4 Higher-authority resolution

When a conflict is established between resources of different authority levels, the higher-authority rule prevails.

The lower-authority rule must not be presented as an instruction to follow.

The Core may return the lower-authority resource as contextual information only when doing so is safe and authorized.

### 10.5 Equal-authority conflict

If two applicable rules of equal authority explicitly conflict and there is no valid supersession or resolution relationship, Core must return an unresolved conflict.

It must not arbitrarily select the newer rule, the longer rule, or the resource with the higher optional priority.

### 10.6 Conflict result

A conflict result must include:

- Conflict identifier.
- Affected resource IDs and revisions.
- Authority level.
- Conflict type.
- Applicable scope.
- Resolution status.
- Required next action.

The Core may return only information the caller is authorized to see.

### 10.7 Natural-language contradictions

The initial engine does not promise perfect semantic contradiction detection.

Adapters and agents may identify apparent natural-language contradictions and report them to Core.

Such reports are advisory unless a trusted, deterministic validation process confirms the conflict.

A model-generated assertion that two rules conflict must not automatically change rule authority or deactivate either resource.

### 10.8 No automatic rewriting

Core must not rewrite one rule to reconcile a conflict.

Rule changes must be made through the ordinary revision and authorization processes.

---

## 11. Dependencies during evaluation

### 11.1 Dependency inclusion

A selected resource may require other resources.

Required dependencies must be included or the parent resource must be reported unavailable.

Optional dependencies may be omitted where policy permits.

### 11.2 Dependency resolution

Use the dependency declarations stored against immutable resource revisions.

The resolver must:

1. Identify the exact selected revision.
2. Load its declared dependencies.
3. Verify dependency authorization.
4. Verify lifecycle and trust.
5. Resolve pinned revisions or permitted version constraints.
6. Detect cycles.
7. Build a deterministic dependency order.
8. Check mandatory and optional dependency behavior.
9. Return the resolved graph.

### 11.3 Authority inheritance

A dependency does not inherit the authority of the resource that references it.

Each dependency retains its own:

- Authority.
- Trust.
- Scope.
- Authorization.
- Lifecycle.
- Revision identity.

A high-authority resource cannot use a low-authority dependency to introduce an instruction that overrides a different higher-authority rule.

### 11.4 Dependency failure

A missing required dependency prevents successful delivery of the parent resource.

A missing optional dependency may be reported as an omission without blocking the entire evaluation.

If an optional dependency is designated mandatory by a separate verified policy, that policy requirement takes precedence.

### 11.5 No arbitrary downloads

The Core must not automatically download arbitrary external dependencies during matching.

Dependencies must already be available locally or be delivered through an authenticated and validated package or synchronization process.

---

## 12. Acknowledgment requirements

### 12.1 Evaluation integration

Acknowledgment requirements are evaluated alongside applicable organizational policy.

If an acknowledgment is required before a managed operation, Core must return a distinct blocking outcome until the requirement is satisfied.

### 12.2 Identity

Acknowledgment must be associated with the authenticated human principal.

An agent principal cannot acknowledge on behalf of a human.

### 12.3 Verification

The Core must distinguish:

- Requirement exists.
- Requirement was presented.
- User acknowledged.
- Acknowledgment was verified.
- Requirement expired.
- Requirement was rescinded.
- Authorized exception applies.

### 12.4 Non-overridable requirements

A local resource or agent cannot bypass a verified non-overridable acknowledgment requirement.

### 12.5 Enforcement capability

If the integration cannot block the managed operation until acknowledgment is complete, Core must report the limitation.

It must not report successful enforcement merely because it returned an acknowledgment message.

The detailed acknowledgment authorization and administration rules remain governed by the Dashboard and Agent Integration specifications.

---

## 13. Context budgets and delivery completeness

### 13.1 Separate mandatory and optional budgets

The matching engine must distinguish:

- Mandatory content requirements.
- Optional content budget.

The optional budget must never reduce the mandatory content requirement.

### 13.2 Budget input

The integration may provide a declared delivery budget.

The budget must specify a known unit and a documented measurement method.

If token estimates are used, the tokenizer or estimation method must be identified.

A token estimate is not a guarantee that a particular host model will accept the content.

### 13.3 Mandatory overflow

If mandatory content exceeds the declared delivery budget:

- Return `mandatory_context_overflow`.
- Include the complete mandatory resource inventory where authorized.
- Include estimated required capacity where available.
- Do not truncate mandatory content.
- Do not report complete delivery.

The adapter must apply its documented enforcement capability.

For a host that can block lifecycle processing, mandatory overflow must block the managed operation.

For an advisory-only host, Core must report that enforcement cannot be guaranteed.

### 13.4 Optional overflow

If only Tier 2 content exceeds the optional budget:

- Include eligible resources in deterministic order until the budget is reached.
- Report omitted optional resources or an authorized omission summary.
- Preserve the complete Tier 1 result.
- Return a successful mandatory evaluation with optional omissions.

### 13.5 No hidden truncation

No layer may silently truncate mandatory content.

This includes:

- Core.
- API serialization.
- MCP response generation.
- CLI output.
- Adapter rendering.
- Host context injection.

If a transport limit prevents complete mandatory delivery, return an explicit failure.

### 13.6 Content transfer

Large content must use the authenticated chunked content-transfer mechanism defined by the Core API.

The final content digest must be verified.

The adapter must not treat an incomplete transfer as successful retrieval.

### 13.7 Summaries

A resource may contain an author-provided summary.

The summary is supplemental and cannot replace mandatory content unless the resource schema explicitly defines it as the authoritative content representation.

Automatically generated summaries are not authoritative.

---

## 14. Evaluation pipeline

Every evaluation request follows the same logical sequence.

### Stage 1 — Authenticate

Verify the requesting principal, agent instance, machine, and organizational identity as applicable.

### Stage 2 — Authorize

Check whether the principal may perform the requested evaluation and access the relevant scope.

### Stage 3 — Validate context

Validate context schema, field types, size, provenance, and version.

### Stage 4 — Load authoritative state

Read:

- Current resource state.
- Active policy generation.
- Applicable grants.
- Relevant resource revisions.
- Trusted resource metadata.

### Stage 5 — Select mandatory rules

Find every applicable Tier 1 rule.

Do not apply optional relevance ranking to mandatory selection.

### Stage 6 — Select conditional resources

Evaluate Tier 2 matching definitions using the deterministic matching language.

### Stage 7 — Resolve dependencies

Resolve required and optional dependencies for selected resources.

### Stage 8 — Evaluate authority and conflicts

Apply authority precedence and detect declared conflicts.

### Stage 9 — Evaluate acknowledgments and restrictions

Identify any blocking acknowledgment, policy, or capability requirement.

### Stage 10 — Calculate delivery completeness

Determine whether the complete mandatory set can be delivered.

Apply optional budget rules separately.

### Stage 11 — Construct result

Return resource identities, revisions, content references, decisions, conflicts, omissions, and completeness information.

### Stage 12 — Record required events

Record relevant audit and change information.

The evaluation pipeline must not hold a database write transaction open while delivering large content or waiting for an agent response.

---

## 15. Evaluation result contract

### 15.1 Required response fields

Every evaluation response must contain the following logical fields:

| Field | Description |
|---|---|
| `evaluation_id` | Unique evaluation identifier |
| `result_version` | Evaluation response schema version |
| `status` | Overall evaluation outcome |
| `principal_id` | Authenticated principal |
| `agent_instance_id` | Requesting agent instance, if applicable |
| `machine_id` | Authenticated machine |
| `policy_generation` | Active organizational policy generation |
| `change_sequence` | Core change sequence used for evaluation |
| `mandatory_complete` | Whether all applicable mandatory resources are available for delivery |
| `mandatory_resources` | Selected mandatory resource references |
| `conditional_resources` | Selected Tier 2 resource references |
| `omissions` | Optional resources omitted and reasons |
| `conflicts` | Detected unresolved conflicts |
| `blocking_requirements` | Mandatory acknowledgment or policy requirements |
| `dependencies` | Resolved dependency information |
| `delivery` | Content delivery status and integrity information |
| `errors` | Structured evaluation errors |

### 15.2 Resource reference fields

Each selected resource reference must identify:

- Resource ID.
- Revision ID.
- Resource type.
- Retrieval tier.
- Authority classification.
- Trust classification.
- Scope.
- Content digest.
- Delivery status.
- Required dependency references, where applicable.

The Core must not return a resource reference that implies successful content delivery when the content was not delivered and verified.

### 15.3 Overall statuses

The initial status registry is:

| Status | Meaning |
|---|---|
| `complete` | Mandatory evaluation completed and all mandatory content is available for delivery |
| `complete_with_optional_omissions` | Mandatory evaluation completed; some optional resources were omitted |
| `blocked` | A mandatory policy, acknowledgment, integrity, or authorization requirement prohibits continuation |
| `mandatory_context_overflow` | Mandatory content exceeds the declared delivery capacity |
| `mandatory_context_incomplete` | Core cannot establish a complete mandatory resource set |
| `conflict` | An unresolved authoritative rule conflict exists |
| `degraded` | Evaluation completed with an explicitly permitted non-mandatory degradation |
| `failed` | Evaluation could not be completed safely |

### 15.4 Distinct decision and delivery status

The Core must distinguish:

1. Evaluation completed.
2. Mandatory content selected.
3. Content transferred.
4. Content hash verified.
5. Adapter acknowledged receipt.
6. Host integration reported successful handling.
7. Host enforcement verified, if supported.

These are separate states.

A `complete` evaluation does not establish that a host agent obeyed the returned rules.

### 15.5 API mapping

The Core API specification must map these logical results to its versioned response schema and stable error registry.

A transport-level success must not disguise a policy-level block or incomplete evaluation.

---

## 16. Cache and invalidation

### 16.1 Permitted caches

Core may cache:

- Parsed matching definitions.
- Validated resource metadata.
- Dependency graph fragments.
- Static collection membership.
- Matching results for identical verified contexts.
- Resource content already verified by digest.

### 16.2 Cache keys

A matching-result cache must account for at least:

- Context digest.
- Authenticated principal.
- Agent instance.
- Machine.
- Relevant scope.
- Policy generation.
- Resource change sequence.
- Matching-language version.
- Evaluation configuration.
- Resource revision state.

### 16.3 Invalidation

Invalidate affected entries when:

- A resource is created or revised.
- A resource changes lifecycle state.
- A resource changes trust.
- A resource is quarantined or released.
- A dependency changes.
- A collection changes.
- A permission changes.
- A principal or machine is revoked.
- Organizational policy changes.
- Acknowledgment state changes.
- Matching-language compatibility changes.

### 16.4 Security-sensitive checks

A cached match must never bypass current authorization, policy, lifecycle, trust, or integrity checks.

### 16.5 Cross-agent consistency

When one agent changes a resource, the next agent evaluation must see the committed change.

The change sequence provides the authoritative invalidation mechanism.

A cache held by another agent cannot override a newer Core change sequence.

---

## 17. Failure behavior

### 17.1 Core database unavailable

If the database is unavailable, Core cannot establish a reliable current resource and permission state.

It must not report a successful fresh evaluation based only on an unverified in-memory cache.

### 17.2 Mandatory resource unavailable

If an applicable mandatory resource is unavailable or corrupt:

- Return an incomplete or blocked result.
- Identify the affected resource where permitted.
- Record the incident where possible.
- Do not substitute an optional resource.

### 17.3 Invalid matching definition

An invalid matching definition must not be partially evaluated.

The affected resource must be rejected from normal use and placed into the appropriate validation or quarantine process.

A mandatory resource with an invalid definition produces an explicit mandatory evaluation failure.

### 17.4 Unknown operator

Unknown operators are validation failures.

The Core must not silently skip unsupported conditions.

### 17.5 Unsupported language version

If Core does not support the matching-language version, it must reject the definition unless a documented, verified compatibility rule permits it.

It must not guess at the intended semantics.

### 17.6 Agent timeout

If evaluation cannot complete within the configured time limit, return a timeout or evaluation failure.

An adapter must not interpret a timeout as permission to proceed.

The actual enforcement consequence depends on its verified capability.

### 17.7 Optional resource failure

If a Tier 2 resource is unavailable, Core may omit it and report the omission.

This does not invalidate an otherwise complete mandatory evaluation unless another policy explicitly makes that resource mandatory.

### 17.8 Dashboard unavailable

Dashboard connectivity is not required for ordinary local matching.

Core continues to use its last verified organizational policy, subject to its freshness rules.

It must not invent policy updates or infer that the organization has relaxed a restriction because the Dashboard is unreachable.

---

## 18. Security requirements

The matching and evaluation engine must defend against:

- Malicious matching definitions.
- Resource scope spoofing.
- Imported-resource authority escalation.
- Matching-language injection.
- Unbounded nested expressions.
- Excessively large context payloads.
- Pathological dependency graphs.
- Cyclic dependencies.
- Unknown operators.
- Invalid version comparisons.
- Unicode normalization inconsistencies.
- Cache poisoning.
- Stale authorization results.
- Mandatory-rule omission.
- Silent content truncation.
- False claims of enforcement.
- Conflicting resource metadata.

The implementation must enforce bounded limits for:

- Matching expression depth.
- Expression node count.
- Context size.
- Number of candidate resources.
- Dependency graph size.
- Dependency traversal depth.
- Number of returned resources.
- Content transfer size.
- Evaluation duration.

Limits must be configurable only within safe implementation-defined bounds.

Exceeding a limit must produce an explicit result, not an incomplete success.

---

## 19. Observability and audit

### 19.1 Evaluation events

The Core should record security-relevant events such as:

- Mandatory evaluation failure.
- Mandatory resource unavailable.
- Mandatory context overflow.
- Unresolved rule conflict.
- Invalid matching definition.
- Dependency resolution failure.
- Policy block.
- Acknowledgment block.
- Integrity failure.
- Agent capability mismatch.
- Repeated evaluation timeout.

### 19.2 Event content

Evaluation events should contain:

- Evaluation ID.
- Timestamp.
- Authenticated principal.
- Agent instance.
- Machine.
- Policy generation.
- Change sequence.
- Result status.
- Relevant resource identifiers.
- Stable reason code.

### 19.3 Privacy

Do not record full conversation contents or prompts merely to explain why a resource matched.

Record structured context classifications and relevant identifiers instead.

Where context values could expose sensitive user data, retain only the minimum information necessary for diagnosis and audit.

### 19.4 Metrics

Useful metrics include:

- Evaluation duration.
- Candidate count.
- Mandatory resource count.
- Tier 2 selected count.
- Optional omission count.
- Dependency resolution duration.
- Cache hit rate.
- Mandatory completeness failures.
- Matching validation failures.
- Conflict count.

Metrics must not become an alternate authorization or policy authority.

---

## 20. Implementation interfaces

The matching engine should expose internal operations equivalent to:

| Operation | Responsibility |
|---|---|
| `ValidateMatchDefinition` | Validate language version, schema, fields, operators, and limits |
| `BuildEvaluationContext` | Construct context from authenticated and verified sources |
| `EvaluateCondition` | Evaluate a typed condition using three-valued logic |
| `SelectMandatoryResources` | Select all applicable Tier 1 rules |
| `SelectConditionalResources` | Select matching Tier 2 resources |
| `ResolveDependencies` | Validate and order required and optional dependencies |
| `EvaluateAuthority` | Apply authority hierarchy |
| `DetectDeclaredConflicts` | Detect explicit conflicts and invalid supersession |
| `EvaluateAcknowledgments` | Identify applicable blocking requirements |
| `CalculateDeliveryCompleteness` | Determine whether mandatory content can be delivered |
| `ApplyOptionalBudget` | Select Tier 2 content within optional budget |
| `BuildEvaluationResult` | Construct the versioned response |
| `InvalidateEvaluationCache` | Invalidate affected cached state |

These are conceptual internal interfaces.

The external API request and response schemas are defined by the Core API specification.

The authorization engine remains authoritative for access decisions. The matching engine must call it rather than implementing a duplicate permission system.

---

## 21. Required test coverage

### 21.1 Matching-language validation

- Valid matching document.
- Unsupported language version.
- Unknown field.
- Unknown operator.
- Invalid field/operator combination.
- Wrong value type.
- Invalid nested expression.
- Excessive expression depth.
- Excessive expression node count.
- Invalid Unicode.
- Invalid version constraint.

### 21.2 Three-valued logic

- All conditions true.
- One condition false.
- Missing field.
- Null field.
- Unknown field value.
- Empty array.
- Empty string.
- `all` with unknown.
- `any` with unknown.
- `not` with unknown.

### 21.3 Tier 1 behavior

- Unconditional mandatory rule.
- Conditional mandatory rule.
- Mandatory rule with unknown context.
- Multiple applicable mandatory rules.
- Mandatory resource unavailable.
- Mandatory resource corrupt.
- Mandatory dependency missing.
- Mandatory context overflow.
- No silent truncation.
- No automatic summarization.
- Mandatory rule unaffected by Tier 2 priority.

### 21.4 Tier 2 behavior

- Exact task match.
- Exact project match.
- Framework match.
- Language match.
- File-type match.
- Unknown condition.
- False condition.
- Deterministic ordering.
- Optional budget overflow.
- Optional resource omission reporting.
- Explicit resource request.

### 21.5 Authority and conflict

- Organization policy overrides local rule.
- Local rule overrides ordinary imported rule.
- Trusted rule outranks untrusted content.
- Equal-authority explicit conflict.
- Valid supersession.
- Invalid supersession attempt.
- Imported resource cannot elevate authority.
- Semantic conflict report remains advisory until validated.

### 21.6 Dependencies

- Required dependency.
- Optional dependency.
- Missing required dependency.
- Missing optional dependency.
- Unauthorized dependency.
- Inactive dependency.
- Quarantined dependency.
- Version constraint success.
- Version constraint failure.
- Pinned revision mismatch.
- Cyclic dependency.
- Deterministic dependency ordering.

### 21.7 Acknowledgments and capability

- Required acknowledgment incomplete.
- Verified acknowledgment complete.
- Expired acknowledgment.
- Rescinded requirement.
- Non-overridable requirement.
- Advisory-only adapter.
- Lifecycle enforcement adapter.
- Execution enforcement adapter.
- No false enforcement success.

### 21.8 Budgets and transfer

- Mandatory set within budget.
- Mandatory set exceeds budget.
- Tier 2 exceeds optional budget.
- Large content uses chunked transfer.
- Transfer interrupted.
- Incorrect content digest.
- Adapter fails to acknowledge receipt.
- Host cannot accept complete mandatory content.

### 21.9 Cache and consistency

- Identical context yields identical result.
- Resource update invalidates cache.
- Permission revocation invalidates cache.
- Policy activation invalidates cache.
- Acknowledgment change invalidates cache.
- Different agent sees another agent's committed update.
- Stale change sequence triggers refresh.
- Cache cannot bypass current authorization.

### 21.10 Failure behavior

- Database unavailable.
- Corrupt resource.
- Invalid definition.
- Unsupported language.
- Evaluation timeout.
- Dependency resolution failure.
- Mandatory evaluation failure.
- Optional resource failure.
- Dashboard unavailable.
- Audit write failure.

---

## 22. Acceptance criteria

The matching and evaluation implementation is complete when:

1. Matching definitions are typed, versioned, and validated.
2. Matching uses no arbitrary executable expressions.
3. Matching is deterministic for identical verified inputs.
4. Unknown context is represented explicitly.
5. Tier 1 rules are selected independently of optional relevance ranking.
6. Every applicable Tier 1 rule is accounted for.
7. Mandatory content is never silently truncated or replaced.
8. Tier 2 retrieval is conditional and deterministic.
9. Optional budget limits cannot reduce mandatory completeness.
10. Authority precedence is enforced consistently.
11. Equal-authority conflicts are not arbitrarily resolved.
12. Dependencies are validated and resolved deterministically.
13. Facts remain distinct from behavioral rules.
14. Authorization is checked through the Core authorization engine.
15. Acknowledgment requirements are reflected in evaluation results.
16. Agent capability limitations are represented accurately.
17. Evaluation and delivery status are distinct.
18. Cache invalidation responds to relevant changes.
19. Dashboard connectivity is not required for ordinary local matching.
20. Evaluation failures produce explicit results.
21. The implementation does not require embeddings or external semantic search.
22. All matching, conflict, completeness, and failure tests pass.

---

## 23. Implementation sequence

### Phase 1 — Matching language

- Define matching JSON Schema.
- Implement field registry.
- Implement operator registry.
- Implement normalization.
- Implement three-valued logic.
- Implement validation limits.
- Add language conformance tests.

### Phase 2 — Context construction

- Build authenticated evaluation context.
- Establish context provenance.
- Validate context schema.
- Enforce size limits.
- Handle missing values.

### Phase 3 — Tier 1 selection

- Select mandatory rules.
- Apply scope and lifecycle filters.
- Apply trust and policy checks.
- Establish mandatory completeness.
- Handle missing mandatory resources.

### Phase 4 — Tier 2 selection

- Evaluate conditional matching.
- Implement deterministic ordering.
- Implement optional budget.
- Report omissions.

### Phase 5 — Authority and dependencies

- Apply authority hierarchy.
- Implement explicit conflict declarations.
- Validate supersession.
- Resolve dependency graphs.
- Detect cycles and missing dependencies.

### Phase 6 — Delivery and enforcement results

- Integrate acknowledgment evaluation.
- Integrate capability checks.
- Calculate delivery completeness.
- Build versioned evaluation responses.
- Implement chunked content delivery integration.

### Phase 7 — Reliability and performance

- Cache matching definitions and safe results.
- Implement invalidation.
- Add concurrency tests.
- Benchmark realistic resource collections.
- Test failure and recovery behavior.

---

## 24. Explicit exclusions

This specification does not define:

- Dashboard policy authoring interfaces.
- Dashboard organizational administration.
- Natural-language semantic contradiction detection.
- Embedding generation or vector search.
- Agent-specific prompt injection formats.
- Host-specific lifecycle interception.
- Automatic rule rewriting.
- Automatic mandatory-rule summarization.
- Arbitrary executable workflows.
- External dependency downloads.
- The complete Resource/Package JSON schemas.

Those subjects belong in their respective specifications.

---

## 25. Implementation instruction

Implement one authoritative deterministic matching and evaluation engine inside Synlibra Core.

The engine must be shared by all agent integrations and Core API entry points.

Do not let individual adapters invent their own mandatory-rule selection, authority precedence, dependency resolution, or conflict behavior.

The implementation must prioritize:

1. Correct mandatory-rule selection.
2. Explicit completeness and failure reporting.
3. Deterministic matching.
4. Authority preservation.
5. Reliable dependency resolution.
6. Low overhead and efficient resource retrieval.

Do not add semantic search, embeddings, elaborate scoring systems, or automatic rule rewriting to the initial implementation.

The fundamental promise is simple: **when a rule applies, Synlibra must identify it, preserve its authority, and either deliver it completely or explicitly report why it could not.**