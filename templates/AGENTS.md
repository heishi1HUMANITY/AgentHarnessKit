# Project agent guide

Respect the project's existing contribution rules, ownership and CI requirements.
Use the smallest relevant check while editing. Before handing off a change,
inspect the commands in `.agent-harness/checks.json` and run
`python .agent-harness/verify.py` from the project root in a trusted environment.

Report the checks run for this change, their actual outcomes and remaining gaps.
An empty configuration or missing tool leaves the gate incomplete. A passing command
covers only its configured scope. Check the test counts and any skips in its own output.

When a defect repeats, prefer a type, boundary check or regression test that catches
the class of failure. Preserve the original acceptance criteria. Flag changes to
expected results, skipped checks or the verification mechanism for independent review.
