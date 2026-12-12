# Laravel & PHP Verification Gate Example

Copyable reference configuration for Laravel + Vite projects using [checks.json](checks.json) and [policy.json](policy.json).

## Compatibility and Launcher Notes

- **Windows & Linux**: `templates/verify.py` resolves `composer` to `composer.bat` on Windows and resolves `vendor/bin/*` to `vendor/bin/*.bat` when present on Windows or `ROOT/vendor/bin/*` on POSIX.
- **Composer PHAR**: If `composer` is installed as a PHAR, use `["php", "composer.phar", "test"]`.
- **Sail / Docker**: Never start containers or run migrations during `assess` or `plan`. Only invoke `vendor/bin/sail` or `docker compose exec` inside an explicitly reviewed, authorized verification run.
- **Disposable Test Isolation**: Keep test `.env.testing`, SQLite `:memory:` / disposable DB, array cache, and sync queue isolated from development/production services.
- **No-Python Fallback**: Run `composer test` with PHPUnit `--fail-on-skipped` (or Pest `--bail`) and require JUnit XML output (`--log-junit`) in CI so all-skipped or zero-test runs fail.

> [!CAUTION]
> Never commit `vendor/`, `.env`, credentials, or generated `build/junit.xml` reports.
