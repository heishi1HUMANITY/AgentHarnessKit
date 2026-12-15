# Team policy example

Store a reviewed policy in the organization's own workspace (see synthetic JSON sample [team-policy.json](team-policy.json) and [team-policy.schema.json](../schemas/team-policy.schema.json)). Link it from the target's existing guidance and tell the onboarding agent where to find it. Replace this fictional example with actual team decisions. The CLI does not import policies automatically unless `--policy` is passed.

## Precedence, exceptions, and human ownership

- **Precedence**: `kit_defaults -> org_baseline -> project_overlay`. A project cannot delete an organization mandatory check or weaken `junit` / `forbid` without an active, non-expired exception approved by the baseline owner.
- **Exception expiry**: Every exception requires `expires_on` (`YYYY-MM-DD`); expired exceptions fail verification immediately.
- **Changing requirements**: Update the policy via independent review; pass `--org-policy` (optionally with `--require-org-policy`) and/or `--policy` to `kit.py` (`plan`, `apply`, `status`, `diagnose`, `upgrade-plan`, `upgrade`) and `.agent-harness/verify.py`, binding `effective_policy_digest` across the plan, installed `checks.json`, receipt, and readiness evaluation. Installed standalone gates migrating from the deprecated [verify-policy.schema.json](../schemas/verify-policy.schema.json) format (`mandatory_ids`) can convert to `mandatory_checks` and bind their existing gate via `upgrade-plan --policy` and `upgrade --policy --apply`.

## Checkout service

- The checkout team owns pricing behavior. Finance owns rounding and settlement rules. Route changes to expected totals to Finance for review.
- The browser-facing package must not import the accounting adapter, even indirectly. The [boundary example](boundary.md) demonstrates a negative control.
- Use synthetic orders only in examples. Reports can contain test identifiers and outcome codes. Keep raw logs inside the approved environment.
- The existing build entry point is authoritative. A local run covers unit tests. The staging integration job is separate. Report it as pending until the matching CI result is available.
- A local delivery may change code and tests. Repository permissions, release publication and changes to mandatory CI checks require the designated owner.

## Example request

> Read our project guide and this policy before selecting a workflow from AgentHarnessKit. Map the required checks to available build tasks and identify gaps. Keep the policy and any internal examples in this workspace.
