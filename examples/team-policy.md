# Team policy example

Store a reviewed policy in the organization's own workspace. Link it from the target's existing guidance and tell the onboarding agent where to find it. Replace this fictional example with actual team decisions. The CLI does not import policies automatically.

## Checkout service

- The checkout team owns pricing behavior. Finance owns rounding and settlement rules. Route changes to expected totals to Finance for review.
- The browser-facing package must not import the accounting adapter, even indirectly. The [boundary example](boundary.md) demonstrates a negative control.
- Use synthetic orders only in examples. Reports can contain test identifiers and outcome codes. Keep raw logs inside the approved environment.
- The existing build entry point is authoritative. A local run covers unit tests. The staging integration job is separate. Report it as pending until the matching CI result is available.
- A local delivery may change code and tests. Repository permissions, release publication and changes to mandatory CI checks require the designated owner.

## Example request

> Read our project guide and this policy before selecting a workflow from AgentHarnessKit. Map the required checks to available build tasks and identify gaps. Keep the policy and any internal examples in this workspace.
