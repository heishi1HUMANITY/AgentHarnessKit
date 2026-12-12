---
name: harness-improvement
description: Apply Promote Downward after a recurring agent error, escaped defect or review finding to prevent the failure class.
---

# Harness improvement

Describe the failure as an observable condition, including a nearby valid control. Identify the earliest point with enough information to reject it. Confirm whether the issue is an ambiguous business rule, an implementation error or a verification gap.

Use the [control selection guide](../../principles/decisions.md). For an invalid state choose a type or API. For prohibited dependencies use [architecture guardrails](../architecture-guardrails/SKILL.md). For observable behavior add a regression. For stale evidence fix the producer and consumer together.

Demonstrate that the new detector rejects the original problem for the intended reason, accepts the control and runs in the normal workflow. Check runtime and false positives. Preserve exceptions explicitly. Remove redundant prose only when covered.

Return the original symptom, durable control, before/after evidence and remaining failure modes. If asked only for recommendations, provide the minimal proposed patch scope without changing files.
