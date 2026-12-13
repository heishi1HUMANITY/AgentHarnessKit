---
name: harness-bootstrap
description: Set up an AI development harness for a new or existing project, including staged adoption and verification. Use for onboarding or installation.
---

# Bootstrap

Resolve KIT as the repository containing this skill and TARGET as the user's project. If the operating context leaves multiple plausible targets, obtain the missing location before writing. Work inside the user-authorized scope.

1. Follow [assessment](../project-assessment/SKILL.md) and [choose controls](../../principles/decisions.md). If asked for analysis or a plan, deliver that result without changing the target.
2. For a new project identify the first behavior and its stack. Generate only requested project code. With no executable behavior yet, offer an unconfigured gate and explain the missing check. For an existing project, prefer extending a working native gate to adding a competing one. Preserve local conventions, CI and pre-existing failures.
3. For an authorized standalone installation use [verification-gate](../verification-gate/SKILL.md). Preview the exact target, selected checks and added files before applying. If Python is unsuitable, implement the same outcomes with the target's native runner. Reconcile guidance manually when a guide already exists.
4. Choose further controls only for evidenced gaps. Use the [kit index](../../AGENTS.md) for individual workflows. Avoid system-wide installs and provider-specific settings unless requested.
5. Verify the changed paths in a trusted workspace. Return the command to use next, observed results, uncovered behavior, proposed human decisions and rollback paths. If only the scaffold was possible, say what remains unverified.
6. Derive readiness from observed evidence via `python "<KIT>/tools/kit.py" status "<TARGET>"` (and [lifecycle.py](../../tools/lifecycle.py)): `UNINITIALIZED` → `ASSESSED` → `PLANNED` → `APPLIED` → `VERIFIED` → `READY`. Empty scaffolds (`checks: []`) remain `APPLIED`, incomplete installs downgrade below `APPLIED`, and `status` never writes to `<target>` or executes target scripts.
