# Stack selection notes

These are discovery hints. Prefer the pinned tools and documented CI invocations. If a prerequisite is unavailable, report the specific gap.

| Stack | Evidence before choosing checks | False confidence to avoid |
| --- | --- | --- |
| Node / TypeScript | Compare packageManager, lockfile, scripts, workspace boundaries and required generated types. Inspect pre/post hooks. | A successful bundle alone misses type errors or tests. Check that the test script actually runs a suite. |
| PHP / Laravel | Inspect composer.json, composer.lock, artisan, phpunit.xml(.dist), pest.php, static tools (Pint, PHPStan, Psalm, Deptrac) and Sail/Docker context without assuming vendor/ exists or running commands. See [laravel-gate](../examples/laravel-gate/README.md). | A passing Vite/Node build never covers PHP or Laravel backend tests. Distinguish stack detection, installed prerequisites, and actual test execution. |
| Python | Locate the environment, test runner, source roots and discovery configuration. Use the intended interpreter. | An empty unittest discovery can exit successfully. Verify the expected test count. |
| Rust | Inspect workspace members, lockfile, target triples and feature combinations. | Default features can omit the deployed module. Verify resolved edges for relevant variants. |
| Java / Kotlin | Check Maven or Gradle wrappers, JDK, modules, product flavors and CI task paths. | Separate JVM tests, device tests and compilation. Inspect fresh test result inventories. |
| .NET | Read global.json, the intended solution and test projects, configuration and target frameworks. | A successful build does not establish that any test project ran. |
| Go | Resolve go.work, module boundaries, tags and platform-specific files. | Root package selection can omit nested modules. Verify the intended package list. |

If multiple applications share a root, prefer an existing orchestrator. Otherwise give each reviewed check a unique ID and an explicit scope, with a project-native wrapper when it needs a different working directory.
