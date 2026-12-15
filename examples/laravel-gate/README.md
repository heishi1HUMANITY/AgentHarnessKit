# Laravel & PHP Verification Gate Example

Copyable reference configuration for Laravel + Vite projects using [checks.json](checks.json) and the reconciled team policy [policy.json](policy.json) ([team-policy.schema.json](../../schemas/team-policy.schema.json)).

## Unified Policy & Migration from Legacy Standalone Gates

- Pass the **same** team policy JSON (`mandatory_checks`, `scope`, `owner`, `review_required`, optional expiring `exceptions`) to `plan --policy`, `apply --policy`, `.agent-harness/verify.py --policy`, and `status --policy`. The effective `policy_digest` is bound into the plan, `.agent-harness/checks.json`, verification receipt, and readiness evaluation.
- **Migrating installed standalone gates**: Older gates that passed a legacy [verify-policy.schema.json](../../schemas/verify-policy.schema.json) file (`mandatory_ids`, `expected_scope`, `default_skip_policy`) continue to run with a deprecation warning on `stderr` until upgraded. To migrate:
  1. Convert `mandatory_ids` / `expected_scope` / `default_skip_policy` to `mandatory_checks` / `scope` / `owner` / `review_required` matching [team-policy.schema.json](../../schemas/team-policy.schema.json).
  2. Run `python "<KIT>/tools/kit.py" upgrade-plan "<TARGET>" --policy "<POLICY>" --plan-out "<OUTSIDE/upgrade-plan.json>"` and `python "<KIT>/tools/kit.py" upgrade "<TARGET>" --policy "<POLICY>" --plan "<OUTSIDE/upgrade-plan.json>" --apply` to update `verify.py` and bind `scope` and `policy_digest` in v2 `checks.json` while retaining custom project checks.
  3. Re-run `python .agent-harness/verify.py --policy "<POLICY>"` and verify readiness with `python "<KIT>/tools/kit.py" status "<TARGET>" --policy "<POLICY>" --receipt "<RECEIPT>"`.

## Compatibility and Launcher Notes

- **Windows & Linux**: `templates/verify.py` resolves `composer` to `composer.bat` on Windows and resolves `vendor/bin/*` to `vendor/bin/*.bat` when present on Windows or `ROOT/vendor/bin/*` on POSIX.
- **Composer PHAR**: If `composer` is installed as a PHAR, use `["php", "composer.phar", "test"]`.
- **Sail / Docker**: Never start containers or run migrations during `assess` or `plan`. Only invoke `vendor/bin/sail` or `docker compose exec` inside an explicitly reviewed, authorized verification run.
- **Disposable Test Isolation**: Keep test `.env.testing`, SQLite `:memory:` / disposable DB, array cache, and sync queue isolated from development/production services.
- **No-Python Fallback**: Run `composer test` with PHPUnit `--fail-on-skipped` (or Pest `--bail`) and require JUnit XML output (`--log-junit`) in CI so all-skipped or zero-test runs fail.

> [!CAUTION]
> Never commit `vendor/`, `.env`, credentials, or generated `build/junit.xml` reports.
