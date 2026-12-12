# AgentHarnessKit

When using this kit on a project, keep the kit root and the target root distinct. Read the target's own instructions and respect the user's scope. Select the smallest relevant workflow below. Follow links relative to their source files. A tool that cannot discover skills automatically can read these Markdown files directly.

| Request | Start here |
| --- | --- |
| Add a harness to a new or existing project | [Bootstrap](skills/harness-bootstrap/SKILL.md) |
| Inspect an unfamiliar project without changing it | [Assessment](skills/project-assessment/SKILL.md) |
| Establish dependency or layer constraints | [Architecture](skills/architecture-guardrails/SKILL.md) |
| Configure checks and produce evidence | [Gate](skills/verification-gate/SKILL.md) |
| Plan and deliver an issue (next, `#N`, resume, plan-only) via `tools/ticket_flow.py` | [Delivery](skills/issue-driven-development/SKILL.md) |
| Triage findings, wire dependencies, and sync Kanban | [Triage](skills/issue-triage/SKILL.md) |
| Review an implementation or design | [Review](skills/independent-review/SKILL.md) |
| Check whether tests catch faults | [Test effectiveness](skills/test-effectiveness/SKILL.md) |
| Analyze a consequential state machine | [Formal verification](skills/formal-verification/SKILL.md) |
| Audit an existing harness | [Audit](skills/harness-audit/SKILL.md) |
| Prevent a repeated mistake | [Improvement](skills/harness-improvement/SKILL.md) |

For kit development, run `python tools/verify_kit.py --mode full` (or `python -m unittest discover -s tests -v`). Keep the CLI and generated gate standard-library only. Use synthetic fixtures. Add failure cases for changes to verification semantics. Never run a discovered target command during inventory or installation.
