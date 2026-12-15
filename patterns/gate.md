# Portable gate contract

`assess` reports known root files, matching first-level modules and candidate IDs. It reads no project code beyond package.json metadata. `plan` prints additions as a unified diff and writes a versioned plan artifact (see [install-plan.schema.json](../schemas/install-plan.schema.json)) outside the target via `--plan-out` (or `--scaffold-only` for an empty gate). `apply --plan <path>` re-verifies the target root, templates, input snapshot, checks, and outputs before writing. Plan integrity confirms inputs match the reviewed preview and is distinct from human authorization. Migrating from v0.1.0: run `plan --plan-out` before `apply --plan`. Writes are confined to the chosen target root (excluding kit copies, home, filesystem root, and symlinks/reparse escapes). Exclusive creation avoids overwriting files. A write error reports added/preserved/incomplete paths; run `python tools/kit.py recover <target> --plan <plan.json> --apply` to remove only proven kit-owned artifacts before retrying.

Configure `.agent-harness/checks.json` as an ordered list of required commands. See the [JSON schema](../schemas/checks.schema.json). The runner additionally rejects duplicate fields and duplicate IDs. Example for a Python project with pytest already available in the active environment:

```json
{
  "version": 1,
  "checks": [{"id": "unit", "argv": ["{python}", "-m", "pytest", "tests"]}]
}
```

Use one argument per element, with the project root as working directory. Use a reviewed wrapper for multi-step jobs. The first element `{python}` selects the running interpreter. Never insert untrusted strings, shell fragments or credentials. Executing checks runs project code with the current user's privileges. Inspect CI, the configuration and scripts first, including changes in incoming branches.

`python .agent-harness/verify.py` (or `python .agent-harness/verify.py --policy policy.json`) emits JSON on stdout (see [verify-receipt.schema.json](../schemas/verify-receipt.schema.json)). Child output goes to stderr and may be sensitive. No report file is written. Use the exit code and JSON from the same invocation. Check the run ID, optional Git HEAD and dirty flag, input snapshot, configuration/policy digests, `missing_mandatory_ids`, `scope_mismatch`, and expected check IDs. HEAD alone cannot identify uncommitted inputs.

### v1 to v2 checks and JUnit XML evidence

- **v1 (`version: 1`)**: command-only checks (`{id, argv}`) remain supported for build/lint commands that pass on exit 0 without a test count.
- **v2 (`version: 2`)**: adds optional `scope`, `kind: "junit"` with `report_path`, `require_executed_tests: true` for test-bearing command checks, and `skip_policy` (`"forbid"` default, or `"allow_partial"`).
- A `junit` check fails if the command exits nonzero (even if XML says passed), if the report is stale or malformed, if test cases are duplicated, if 0 tests are discovered, if all tests are skipped, or if skips occur under `"forbid"`.
- A `require_executed_tests: true` command check captures structured test counts across supported reporters (including Node `spec` and TAP summary blocks, whichever reporter the Node version defaults to or `--test-reporter` selects, Python `unittest`, `pytest`, `cargo test`, `go test`, Jest/Vitest, Mocha, Maven Surefire, and `dotnet test`) without accepting individual passing lines as a full run. It distinguishes `zero_tests_discovered`, `all_tests_skipped`, `zero_tests_executed`, `skipped_tests_forbidden`, `test_failures`, `unknown_test_output`, `nonzero_exit`, and `NOT_RUN` (missing tool), records `partial_skips`, preserves build-only checks (`require_executed_tests` omitted or `false`), and never overrides a nonzero exit code with passing text.
- `--policy <path>` accepts the canonical team policy format ([team-policy.schema.json](../schemas/team-policy.schema.json)) across `plan`, `apply`, `verify.py`, `status`, `diagnose`, `upgrade-plan`, and `upgrade`, enforcing `mandatory_checks` (IDs, `min_evidence`, `skip_policy`), `scope`, `review_required`, and non-expired `exceptions`, and binding `policy_digest` across the plan, installed `checks.json`, receipt, and readiness status (omitting or substituting a required policy fails closed). Installed standalone gates using the deprecated legacy [verify-policy.schema.json](../schemas/verify-policy.schema.json) (`mandatory_ids`) remain accepted with a `stderr` deprecation notice when `checks.json` has no `policy_digest`; migrate by converting `mandatory_ids` to `mandatory_checks` and running `upgrade-plan --policy` / `upgrade --policy --apply`.

| Exit | Status | Meaning |
| --- | --- | --- |
| 0 | PASS | Every configured command exited successfully |
| 1 | FAIL | At least one command returned nonzero |
| 2 | NOT_RUN or PARTIAL | Configuration missing, empty, invalid, changed during execution or a command could not start |

If the process is interrupted, never use a previous receipt. A command may silently skip tests or read stale build products. Use native test counts, fresh artifacts and an independently maintained expected inventory when that matters. This gate is not a sandbox or a source of independent approval.

## Derived adoption lifecycle

`python tools/kit.py status <target>` derives readiness strictly from observed evidence (see [adoption-lifecycle.schema.json](../schemas/adoption-lifecycle.schema.json) and [lifecycle.py](../tools/lifecycle.py)):

- `UNINITIALIZED` → `ASSESSED` → `PLANNED` → `APPLIED` → `VERIFIED` → `READY`.
- An empty scaffold (`checks: []`) stays `APPLIED` (`explicit_scaffold: true`) and cannot become `VERIFIED` or `READY`.
- A valid skill-bundle-only install (`.agent-harness/kit/` without gate files) reports `adoption_mode: "bundle_only"`, `bundle_only: true`, `skill_bundle_installed: true`, `bundle_status: "valid"`, and `incomplete_install: false`, while keeping `READY` unreachable until verification checks are installed, configured, and executed.
- Missing `verify.py`, malformed `checks.json`, an invalid `.agent-harness/kit/` without a gate, or unexpected `.agent-harness/` entries set `incomplete_install: true` and downgrade below `APPLIED`.
- Stale plans, changed mandatory checks, absent/non-`PASS` receipts, invalid coexisting skill bundles (`adoption_mode: "gate_with_invalid_bundle"`), or missing policy approvals (when required) downgrade readiness with explicit `invalidation_reasons`.
- `explore_lifecycle_invariants` checks this finite synthetic state space; it complements, and does not replace, real project verification.

## Diagnostics and non-destructive upgrades

Run `python tools/kit.py diagnose <target>` (read-only) to inspect installed `.agent-harness` assets, distinguish valid bundle-only partial adoption (`BUNDLE_ONLY`) from `INCOMPLETE` installs, detect outdated templates vs manually edited files or broken bundles (`CONFLICT`), and surface missing policy checks. Use `upgrade-plan --plan-out <plan.json>` and `upgrade --plan <plan.json> --apply` ([maintenance.py](../tools/maintenance.py)) to upgrade safely while retaining custom project checks and `.agent-harness/kit/`; `plan` and `apply` permit installing `checks.json` and `verify.py` alongside a valid `.agent-harness/kit/` skill bundle while continuing to refuse existing `checks.json`, `verify.py`, invalid bundles, or unknown `.agent-harness/` entries.

## Existing CI integration and protected changes

Use `python tools/kit.py ci-propose <target>` (read-only) to inspect existing CI workflows and generate an opt-in proposal that preserves all existing jobs, or a minimal workflow example ([examples/ci-integration](../examples/ci-integration/README.md)) when no CI exists. Target onboarding never couples to `.github/workflows/kit-ci.yml`. Use `ci-verify` ([ci_integration.py](../tools/ci_integration.py), [ci-policy.schema.json](../schemas/ci-policy.schema.json)) to bind protected surface changes (`runner`, `policy`, `fixtures`, `test_skips`, `model_bounds`, `expected_ids`) to an external owner approval and exact revision/diff digests.

See [adoption-guide.md](../docs/adoption-guide.md) for the end-to-end adoption walkthrough, local conformance procedure, and model assumptions.
