---
name: harness-audit
description: Audit an existing AI development harness for missing enforcement, misleading verification evidence and redundant instructions without changing it.
---

# Harness audit

Start with a [read-only inventory](../project-assessment/SKILL.md). Follow one real change from documented requirement through executable rule, test, CI invocation and final report. Inspect the current code and archived evidence separately.

For each critical claim ask what happens when no tests are discovered, old outputs exist, a prerequisite is absent, one required check fails, or report generation fails. Compare the expected inventory against the latest receipt. Check whether a change can alter a rule and its acceptance criteria together. Identify which decisions require a human owner.

When permitted, exercise negative cases only in isolated synthetic fixtures. Never disable the live gate. Return a prioritized table of claim, observed evidence, gap, effect, suggested check and owner. Mark unsupported inferences. Flag checklist duplication for removal only after confirming equivalent enforcement. Do not edit files or publish findings as part of the audit.

For an installed `.agent-harness`, run read-only `python "<KIT>/tools/kit.py" diagnose "<TARGET>"` from an external AgentHarnessKit checkout (and `python "<KIT>/tools/kit.py" upgrade-plan "<TARGET>" --plan-out "<OUTSIDE/upgrade-plan.json>"` followed by `python "<KIT>/tools/kit.py" upgrade "<TARGET>" --plan "<OUTSIDE/upgrade-plan.json>" --apply` via [maintenance.py](../../tools/maintenance.py)) to detect template drift, invalid configs, missing policy checks, or manual edit conflicts without overwriting project-specific commands. In Python-free target sessions, audit `.agent-harness/checks.json`, `.agent-harness/verify.py`, and latest receipts directly against [patterns/gate.md](../../patterns/gate.md).
