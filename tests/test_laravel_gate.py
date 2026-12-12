import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import mkdtemp
import unittest

KIT = Path(__file__).resolve().parents[1]


def invoke_kit(*args, code=0):
    proc = subprocess.run(
        [sys.executable, "-X", "utf8", str(KIT / "tools/kit.py"), *map(str, args)],
        capture_output=True,
        encoding="utf-8",
        errors="replace",
    )
    if proc.returncode != code:
        raise AssertionError((proc.returncode, proc.stdout, proc.stderr))
    return proc


class LaravelGateTests(unittest.TestCase):
    def _make_laravel_project(self):
        root = Path(mkdtemp(prefix="kit-laravel-"))
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        (root / "AGENTS.md").write_text("existing laravel rules\n", encoding="utf-8")
        (root / "package.json").write_text(json.dumps({"scripts": {"build": "echo VITE_RUN > vite.ran"}}), encoding="utf-8")
        (root / "package-lock.json").write_text("{}", encoding="utf-8")
        (root / "composer.json").write_text(
            json.dumps({
                "require": {"php": "^8.4", "laravel/framework": "^13.0"},
                "require-dev": {"pestphp/pest": "^3.0", "phpunit/phpunit": "^12.0"},
                "scripts": {"test": "echo COMPOSER_RUN > comp.ran"},
            }),
            encoding="utf-8",
        )
        (root / "artisan").write_text("#!/usr/bin/env php\n", encoding="utf-8")
        (root / "app.php").write_text("<?php\necho 'ok';\n", encoding="utf-8")
        # Synthetic PHP/Composer/Artisan stub script in Python for cross-platform CI
        (root / "php_stub.py").write_text(
            "from pathlib import Path\n"
            "import sys\n"
            "mode = sys.argv[1]\n"
            "if mode == 'lint':\n"
            "    text = Path('app.php').read_text(encoding='utf-8')\n"
            "    raise SystemExit(0 if 'SYNTAX_ERROR' not in text else 1)\n"
            "if mode == 'junit':\n"
            "    xml = Path('stub_junit.txt').read_text(encoding='utf-8')\n"
            "    if xml != 'STALE':\n"
            "        Path('build').mkdir(exist_ok=True)\n"
            "        Path('build/junit.xml').write_text(xml, encoding='utf-8')\n"
            "    raise SystemExit(int(sys.argv[2]))\n",
            encoding="utf-8",
        )
        (root / "stub_junit.txt").write_text('<testsuite><testcase classname="Tests\\Unit\\ExampleTest" name="test_ok"/></testsuite>', encoding="utf-8")
        return root

    def _run_verify(self, root, policy_path, code=0):
        proc = subprocess.run(
            [sys.executable, "-X", "utf8", str(root / ".agent-harness/verify.py"), "--policy", str(policy_path)],
            cwd=str(root),
            capture_output=True,
            encoding="utf-8",
            errors="replace",
        )
        if proc.returncode != code:
            raise AssertionError((proc.returncode, proc.stdout, proc.stderr))
        return json.loads(proc.stdout)

    def test_laravel_pass_injected_failure_recovery_and_policy_enforcement(self):
        root = self._make_laravel_project()
        plan_dir = Path(mkdtemp(prefix="kit-lar-plan-"))
        self.addCleanup(shutil.rmtree, plan_dir, ignore_errors=True)
        plan_path = plan_dir / "plan.json"
        policy_path = plan_dir / "policy.json"
        policy_path.write_text(
            json.dumps({
                "version": 1,
                "mandatory_ids": ["php-lint", "node-build", "laravel-phpunit"],
                "expected_scope": "laravel-fullstack",
                "default_skip_policy": "forbid",
            }),
            encoding="utf-8",
        )

        # assess -> plan -> apply preserves AGENTS.md and never executes project scripts
        invoke_kit("assess", root)
        invoke_kit("plan", root, "--check", "composer-test", "--plan-out", plan_path)
        invoke_kit("apply", root, "--plan", plan_path)
        self.assertEqual((root / "AGENTS.md").read_text(encoding="utf-8"), "existing laravel rules\n")
        self.assertFalse((root / "vite.ran").exists())
        self.assertFalse((root / "comp.ran").exists())

        # Configure enforced v2 gate with php-lint, node-build, and laravel-phpunit (JUnit)
        cfg = {
            "version": 2,
            "scope": "laravel-fullstack",
            "checks": [
                {"id": "php-lint", "argv": ["{python}", "php_stub.py", "lint"], "kind": "command"},
                {"id": "node-build", "argv": ["{python}", "-c", "print('vite ok')"], "kind": "command"},
                {"id": "laravel-phpunit", "argv": ["{python}", "php_stub.py", "junit", "0"], "kind": "junit", "report_path": "build/junit.xml", "skip_policy": "forbid"},
            ],
        }
        (root / ".agent-harness/checks.json").write_text(json.dumps(cfg), encoding="utf-8")

        # 1. PASS
        ok = self._run_verify(root, policy_path, code=0)
        self.assertEqual(ok["status"], "PASS")
        self.assertEqual(ok["results"][2]["tests_executed"], 1)

        # 2. Injected php -l failure -> FAIL, then recovery -> PASS
        (root / "app.php").write_text("<?php\nSYNTAX_ERROR\n", encoding="utf-8")
        self.assertEqual(self._run_verify(root, policy_path, code=1)["status"], "FAIL")
        (root / "app.php").write_text("<?php\necho 'fixed';\n", encoding="utf-8")
        self.assertEqual(self._run_verify(root, policy_path, code=0)["status"], "PASS")

        # 3. All-skipped, zero-test, and stale JUnit report -> FAIL
        (root / "stub_junit.txt").write_text('<testsuite><testcase classname="U" name="t1"><skipped/></testcase></testsuite>', encoding="utf-8")
        self.assertEqual(self._run_verify(root, policy_path, code=1)["results"][2]["reason"], "all_tests_skipped")
        (root / "stub_junit.txt").write_text("<testsuite/>", encoding="utf-8")
        self.assertEqual(self._run_verify(root, policy_path, code=1)["results"][2]["reason"], "zero_tests_discovered")
        (root / "stub_junit.txt").write_text("STALE", encoding="utf-8")
        self.assertEqual(self._run_verify(root, policy_path, code=1)["results"][2]["reason"], "stale_report")

        # 4. Omitting PHP when Vite succeeds fails policy (PARTIAL exit 2)
        cfg_node_only = {
            "version": 2,
            "scope": "laravel-fullstack",
            "checks": [{"id": "node-build", "argv": ["{python}", "-c", "print('vite ok')"], "kind": "command"}],
        }
        (root / ".agent-harness/checks.json").write_text(json.dumps(cfg_node_only), encoding="utf-8")
        omitted = self._run_verify(root, policy_path, code=2)
        self.assertEqual(omitted["status"], "PARTIAL")
        self.assertIn("laravel-phpunit", omitted["missing_mandatory_ids"])

        # 5. Missing PHP executable -> NOT_RUN / PARTIAL
        cfg_missing_php = {
            "version": 2,
            "scope": "laravel-fullstack",
            "checks": [
                {"id": "php-lint", "argv": ["missing-php-binary-xyz", "-l"], "kind": "command"},
                {"id": "node-build", "argv": ["{python}", "-c", "print('vite ok')"], "kind": "command"},
                {"id": "laravel-phpunit", "argv": ["{python}", "php_stub.py", "junit", "0"], "kind": "junit", "report_path": "build/junit.xml"},
            ],
        }
        (root / "stub_junit.txt").write_text('<testsuite><testcase classname="Pest" name="it_works"/></testsuite>', encoding="utf-8")
        (root / ".agent-harness/checks.json").write_text(json.dumps(cfg_missing_php), encoding="utf-8")
        missing_php = self._run_verify(root, policy_path, code=2)
        self.assertEqual(missing_php["results"][0]["status"], "NOT_RUN")

    def test_windows_linux_composer_and_vendor_bin_resolution(self):
        # Verify templates/verify.py resolves composer and vendor/bin/* cleanly
        root = self._make_laravel_project()
        (root / "vendor/bin").mkdir(parents=True)
        if os.name == "nt":
            (root / "vendor/bin/phpunit.bat").write_text("@echo off\n", encoding="utf-8")
        else:
            (root / "vendor/bin/phpunit").write_text("#!/bin/sh\n", encoding="utf-8")
        sys.path.insert(0, str(KIT / "templates"))
        try:
            import importlib
            vmod = importlib.import_module("verify")
            importlib.reload(vmod)
            vmod.ROOT = root
            comp = vmod._resolve_argv(["composer", "test"])
            unit = vmod._resolve_argv(["vendor/bin/phpunit"])
            if os.name == "nt":
                self.assertEqual(comp[0], "composer.bat")
                self.assertTrue(unit[0].endswith("vendor\\bin\\phpunit.bat") or unit[0].endswith("vendor/bin/phpunit.bat"))
            else:
                self.assertEqual(comp[0], "composer")
                self.assertTrue(unit[0].endswith("vendor/bin/phpunit"))
        finally:
            sys.path.remove(str(KIT / "templates"))
