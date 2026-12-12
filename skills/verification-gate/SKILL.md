---
name: verification-gate
description: Create or adapt a project verification entry point, select reviewed checks and interpret run evidence.
---

# Verification gate

Prefer the current native entry point when it already exists. Preserve required jobs, platforms, prerequisites, failure behavior and branch policy. Keep a focused inner loop separate from full verification.

For a portable Python 3.10+ gate, substitute real paths and reviewed candidate IDs in these commands. See the [contract](../../patterns/gate.md).

```text
python "<KIT>/tools/kit.py" assess "<TARGET>"
python "<KIT>/tools/kit.py" plan "<TARGET>" --check ID1 --check ID2
python "<KIT>/tools/kit.py" apply "<TARGET>" --check ID1 --check ID2
```

Select only commands supported by the project's CI and local environment. Omit both flags for an intentionally empty scaffold. The CLI never runs the selected checks. Reassess if the root or manifests change. Preserve existing guidance and inspect any pre-existing gate instead of replacing it.

For a custom command, adapt the generated configuration within the requested scope. Inspect the executable, scripts, lifecycle hooks and expected effects before running trusted checks. From the project root run `python .agent-harness/verify.py`. Verify process exit, individual results, expected scope, test discovery and skipped work. Treat missing or invalid evidence as incomplete. For gate changes prove success, genuine failure and unavailable prerequisites using an isolated fixture.
