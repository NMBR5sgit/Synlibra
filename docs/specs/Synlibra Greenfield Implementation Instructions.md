# Synlibra — Greenfield Implementation Instructions

Implement Synlibra from scratch using all supplied authoritative specifications, the Consolidated Implementation Handoff, and the revised Phase 0 specification.

There is currently no Synlibra source code. This is a greenfield project.

## 1. The fundamental purpose of Synlibra

Synlibra exists to make resources reusable across AI agents and applications while ensuring that each agent call receives only the resources needed for that call.

The central principle is:

**Store resources once, share them across compatible agents, and inject only the appropriate resources into each call.**

The goal is to reduce duplicated resources, unnecessary context consumption, repeated instructions, and avoidable token costs.

The Standing Rules Database project demonstrates the basic operating model that Synlibra must generalize to all supported resource types.

## 2. Mandatory two-tier resource retrieval system

Synlibra must use the same fundamental two-tier retrieval model as the Standing Rules Database.

Do not replace it with a more complicated tier system.

**Tier 1 — Always injected**

- Tier 1 resources are automatically included in every applicable agent call.
- They are not searched for relevance on each call.
- They contain resources that must always be available to the agent.
- They must not be silently omitted to satisfy context limits.

**Tier 2 — Search and match**

- Tier 2 resources are stored in the shared repository but are not automatically injected.
- Synlibra searches and evaluates them against the current request.
- Resources that match are retrieved and injected into that call.
- Resources that do not match remain stored and available for future calls.
- Dependencies of selected resources must be handled correctly.
- Authorization and organizational restrictions must be enforced.

These two tiers apply across all supported resource types, including standing rules, instructions, skills, knowledge, reference material, workflows, templates, tool metadata, and future resource types.

Resource type and category must remain separate from tier assignment.

Do not introduce additional retrieval tiers.

## 3. Standing Rules Database as an architectural reference

The existing Standing Rules Database repository is a separate project.

Use it as an informational and technical reference for its proven two-tier approach, retrieval behavior, selective context injection, and resource-sharing concepts.

You may inspect its implementation and reuse useful ideas or algorithms where technically justified.

However:

- Do not build Synlibra on top of the Standing Rules codebase.
- Do not merge the projects.
- Do not introduce unnecessary dependencies on Standing Rules.
- Do not assume its architecture is sufficient for Synlibra.
- Build an independent Synlibra implementation that generalizes the underlying principles.

Synlibra must have its own architecture, codebase, specifications, and development history.

## 4. Shared resource architecture

Synlibra must provide a shared authoritative resource system that multiple compatible agents can access.

Resources should be stored and maintained independently of the agents consuming them.

An authorized update by one agent or user must become available to other authorized agents on their next applicable retrieval, subject to the established consistency rules.

Avoid duplicating resource content across agents when a shared resource can be referenced and retrieved instead.

Core owns resource storage, identity, versioning, authorization, matching, dependencies, and retrieval.

Agent Integration supplies the appropriate resources to each host application using that application's actual capabilities.

## 5. Context efficiency

Context efficiency is a primary architectural objective, not a later optimization.

The implementation should minimize:
- Unnecessary resource retrieval.
- Duplicate content.
- Unnecessary context injection.
- Repeated instructions.
- Avoidable token consumption.

Measure resource retrieval, injection where observable, matching completeness, latency, and estimated token costs.

Never sacrifice mandatory Tier 1 resources, authorization, or required supporting resources merely to reduce token usage.

## 6. Implementation instructions

Follow the supplied Consolidated Implementation Handoff and revised Phase 0.

Start with Phase 0:
- Review all authoritative specifications.
- Establish the greenfield architecture.
- Select and document the technology stack.
- Create the new repository structure.
- Establish module boundaries.
- Establish security and test infrastructure.
- Create and run initial smoke tests.

Then proceed through the implementation phases in the handoff.

The specifications define detailed technical requirements. The handoff defines implementation order, cross-component requirements, testing, and autonomous progression.

Do not rewrite existing specifications unnecessarily or silently change approved architectural decisions.

## 7. Autonomous development and testing

Work autonomously through the implementation phases.

For every phase:

1. Implement the required functionality.
2. Run the phase's tests.
3. Diagnose failures.
4. Fix root causes.
5. Retest until required tests pass.
6. Run the complete phase regression suite.
7. Regression-test previously completed phases.
8. Run cross-phase integration tests.
9. Record results and completion.
10. Automatically proceed to the next phase when its prerequisites and acceptance criteria are met.

Do not weaken or remove valid tests to obtain passing results.

Use completed components to test components currently under development. Prefer real integration testing over mocks wherever the actual components are available.

Do not stop after producing an assessment or implementation plan. Begin implementation and continue working.

Ask me only when a genuine material decision, required external credential, destructive action, or unavoidable blocker requires my input.

Maintain implementation status, test results, known limitations, and remaining work in the repository.

## 8. Final objective

Deliver a complete, independently functioning Synlibra implementation that fulfills its specifications and its central purpose:

**A universal shared-resource engine that makes resources available across agents while automatically injecting Tier 1 resources and selectively searching, matching, and injecting Tier 2 resources for each individual call.**

Do not lose sight of this objective while implementing individual components. Every major architectural and engineering decision should support it.