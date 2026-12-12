# Stack adapters

These adapters map a repository's native build and test tools into `.agent-harness/checks.json` without modifying the project's toolchain or implicitly installing dependencies. See [stack_discovery.py](../tools/stack_discovery.py) and [php_discovery.py](../tools/php_discovery.py).

## Support tiers

- **`ci_verified`**: Exercised end-to-end across Linux and Windows in kit CI (Python `unittest`, Node zero-test/build separation, synthetic PHP/Laravel gate).
- **`locally_exercised`**: Verified via synthetic workspace fixtures, wrapper/lockfile resolution, and fail-closed missing-tool checks (Rust, JVM Maven/Gradle, .NET, Go).
- **`detected_only`**: Root or nested workspace markers detected; requires local tool availability before running live commands.

## Per-ecosystem discovery and empty-test detection

| Stack | Detection & Lockfiles | Wrapper / Workspace | Empty-Test Detector (`require_executed_tests: true`) |
| --- | --- | --- | --- |
| **Node** | `package.json`; `pnpm-lock.yaml`, `yarn.lock`, `package-lock.json`, `bun.lock*` | `workspaces` reported explicitly | Fails on `0 passing`, `# tests 0`, `NO TESTS RAN`, or missing positive count (`node-build` omits flag) |
| **Python** | `pyproject.toml`, `requirements.txt`, `setup.cfg`, `pytest.ini`; `uv.lock`, `poetry.lock` | `tests/` + `unittest` or `pytest` | Fails on `Ran 0 tests`, `NO TESTS RAN`, `collected 0 items`, `0 passed` |
| **Rust** | `Cargo.toml`, `Cargo.lock` (`--locked`) | `[workspace]` (`--workspace`) | Fails on `running 0 tests` |
| **JVM (Maven/Gradle)** | `pom.xml`, `settings.gradle*`, `build.gradle*` | Prefers `mvnw`/`mvnw.cmd` and `gradlew`/`gradlew.bat` | JUnit XML (`kind: "junit"`) or `Tests run: 0` |
| **.NET** | `*.sln`, `*.slnx`, `*.csproj`, `*.fsproj` | Single solution or explicit ambiguity | Fails on `Total tests: 0` |
| **Go** | `go.mod`, `go.sum` | `./...` packages | Fails on `[no test files]` |
| **PHP / Laravel** | `composer.json`, `phpunit.xml*`, `pest.php` | `vendor/bin/pest`, `vendor/bin/phpunit`, `artisan test` | JUnit XML (`kind: "junit"`) |

## Mixed-stack monorepos and no-Python runtimes

- **Mixed-stack monorepos**: `discover_stacks` inspects root and first-level nested workspaces (`monorepo_workspaces`) without collapsing stacks, preserving existing CI jobs (`existing_ci_jobs`) and surfacing `missing_prerequisites` explicitly (missing tools never drop required checks silently).
- **Projects without Python in target runtime**: When Python cannot run in the target environment, a native runner must emit JSON matching [verify-receipt.schema.json](../schemas/verify-receipt.schema.json) on stdout (`run`, `status`, `config_sha256`, `input_snapshot_sha256`, `results`) with exit code `0` (`PASS`), `1` (`FAIL`), or `2` (`NOT_RUN`/`PARTIAL`).
