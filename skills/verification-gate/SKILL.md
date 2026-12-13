---
name: verification-gate
description: Create or adapt a project verification entry point, select reviewed checks and interpret run evidence.
---

# Verification gate

Prefer the current native entry point when it already exists. Preserve required jobs, platforms, prerequisites, failure behavior and branch policy. Keep a focused inner loop separate from full verification.

For a portable Python 3.10+ gate, run the CLI from an external AgentHarnessKit checkout (`<KIT>`) with real paths and reviewed candidate IDs (project-local `.agent-harness/kit/` skill bundles are Markdown/schema-only and do not ship Python executables). See the [contract](../../patterns/gate.md) and [receipt schema](../../schemas/verify-receipt.schema.json).

```text
python "<KIT>/tools/kit.py" assess "<TARGET>"
python "<KIT>/tools/kit.py" plan "<TARGET>" --check ID1 --check ID2 --plan-out "<OUTSIDE/plan.json>"
python "<KIT>/tools/kit.py" apply "<TARGET>" --plan "<OUTSIDE/plan.json>"
```

Select only commands supported by the project's CI and local environment, and keep `<OUTSIDE/plan.json>` outside `<TARGET>`. For an intentionally empty scaffold, run `python "<KIT>/tools/kit.py" plan "<TARGET>" --scaffold-only --plan-out "<OUTSIDE/plan.json>"` followed by `python "<KIT>/tools/kit.py" apply "<TARGET>" --plan "<OUTSIDE/plan.json>"`. The CLI never runs the selected checks. Reassess if the root or manifests change. Preserve existing guidance and inspect any pre-existing gate instead of replacing it. In Python-free target sessions, implement the same check execution and receipt contract from [patterns/gate.md](../../patterns/gate.md) using the target project's native build or test runner.

For a custom command, adapt the generated configuration within the requested scope. Inspect the executable, scripts, lifecycle hooks and expected effects before running trusted checks. From the project root run `python .agent-harness/verify.py --policy <policy.json>` (or without `--policy` when no separate policy file is used). Verify process exit, individual results, expected scope, `missing_mandatory_ids`, fresh JUnit XML test discovery (`tests_executed > 0`), and skipped work. Treat missing, stale, or invalid evidence as incomplete. For gate changes prove success, genuine failure and unavailable prerequisites using an isolated fixture.
