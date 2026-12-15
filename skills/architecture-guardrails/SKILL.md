---
name: architecture-guardrails
description: Turn a confirmed module, layer or dependency rule into a repeatable project check with positive and negative fixtures.
---

# Architecture guardrails

Identify the protected module, prohibited reachability, applicable build variants and the owner of exceptions. Confirm the constraint in a requirement or owner decision. A directory name alone is weak evidence.

- Prefer a package boundary, type or build target that makes invalid dependencies unrepresentable. Otherwise use the compiler's resolved import graph or package manager's dependency data. Record which edges are production, generated, test-only or platform-specific.
- Decide whether the rule forbids a direct edge or any path. For the latter traverse with a visited set and print the shortest offending path. Missing graph data must produce an explicit incomplete result.
- Start with fixtures for a valid direction, a direct violation and an indirect violation through shared code. Include an allowed test edge if relevant. Demonstrate that the failing fixture triggers the intended rule.
- Baseline existing debt by explicit edges with owners. Block new violations while proposing how to remove old ones. Wire the check through the [gate](../verification-gate/SKILL.md). State blind spots such as runtime loading.

See the [synthetic example](../../examples/boundary.md) before choosing an implementation. For Python codebases, adapt the stdlib-only static AST boundary checker [check_boundary_ast.py](../../templates/check_boundary_ast.py) and [boundary-rules.schema.json](../../schemas/boundary-rules.schema.json) to enforce direct/transitive module reachability and explicit owner-attributed baseline debt edges.
