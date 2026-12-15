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

    def _make_tool_shims(self, *, include_composer=True, include_npm=True):
        shim_dir = Path(mkdtemp(prefix="kit-lar-shims-"))
        self.addCleanup(shutil.rmtree, shim_dir, ignore_errors=True)
        helper = shim_dir / "fake_tools.py"
        helper.write_text(
            "from pathlib import Path\n"
            "import sys\n"
            "tool = sys.argv[1]\n"
            "if tool == 'composer':\n"
            "    mode = Path('composer_mode.txt').read_text(encoding='utf-8').strip() if Path('composer_mode.txt').exists() else 'junit'\n"
            "    if mode == 'junit':\n"
            "        Path('build').mkdir(exist_ok=True)\n"
            "        Path('build/junit-composer-test.xml').write_text(\n"
            "            '<testsuite><testcase classname=\"Tests\\\\Feature\\\\AppTest\" name=\"test_ok\"/></testsuite>',\n"
            "            encoding='utf-8',\n"
            "        )\n"
            "    raise SystemExit(0)\n"
            "if tool == 'npm':\n"
            "    print('vite build ok')\n"
            "    raise SystemExit(0)\n"
            "raise SystemExit(1)\n",
            encoding="utf-8",
        )
        if os.name == "nt":
            if include_composer:
                (shim_dir / "composer.bat").write_text(
                    f'@echo off\r\n"{sys.executable}" "{helper}" composer %*\r\n',
                    encoding="utf-8",
                )
            if include_npm:
                (shim_dir / "npm.cmd").write_text(
                    f'@echo off\r\n"{sys.executable}" "{helper}" npm %*\r\n',
                    encoding="utf-8",
                )
        else:
            if include_composer:
                p = shim_dir / "composer"
                p.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{helper}" composer "$@"\n', encoding="utf-8")
                p.chmod(0o755)
            if include_npm:
                p = shim_dir / "npm"
                p.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{helper}" npm "$@"\n', encoding="utf-8")
                p.chmod(0o755)
        return shim_dir

    def _run_verify_with_env(self, root, *extra_args, code=0, path_dir=None):
        env = dict(os.environ)
        if path_dir is not None:
            env["PATH"] = str(path_dir)
        proc = subprocess.run(
            [sys.executable, "-X", "utf8", str(root / ".agent-harness/verify.py"), *map(str, extra_args)],
            cwd=str(root),
            env=env,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
        )
        if proc.returncode != code:
            raise AssertionError((proc.returncode, proc.stdout, proc.stderr))
        return json.loads(proc.stdout)

    def test_laravel_node_unified_policy_end_to_end_and_ordinary_project_without_overlay(self):
        root = self._make_laravel_project()
        out = Path(mkdtemp(prefix="kit-lar-e2e-"))
        self.addCleanup(shutil.rmtree, out, ignore_errors=True)
        shims_both = self._make_tool_shims(include_composer=True, include_npm=True)
        shims_npm_only = self._make_tool_shims(include_composer=False, include_npm=True)

        policy_path = out / "team-policy.json"
        policy_obj = {
            "version": 1,
            "scope": "laravel-fullstack",
            "owner": "platform-security",
            "review_required": True,
            "mandatory_checks": [
                {"id": "composer-test", "min_evidence": "junit", "skip_policy": "forbid"},
                {"id": "node-build", "min_evidence": "command", "skip_policy": "forbid"},
            ],
        }
        policy_path.write_text(json.dumps(policy_obj, indent=2), encoding="utf-8")

        # 1. Incomplete selection (node-build only) fails closed before writing any plan or installation
        bad_plan = out / "incomplete-plan.json"
        inc_proc = invoke_kit("plan", root, "--check", "node-build", "--policy", policy_path, "--plan-out", bad_plan, code=1)
        self.assertIn("missing_mandatory_check:composer-test", inc_proc.stderr)
        self.assertFalse(bad_plan.exists())
        self.assertFalse((root / ".agent-harness").exists())

        # 2. Compliant public-command sequence using the SAME policy file reaches READY
        plan_path = out / "plan.json"
        invoke_kit("assess", root)
        invoke_kit("plan", root, "--check", "composer-test", "--check", "node-build", "--policy", policy_path, "--plan-out", plan_path)
        invoke_kit("apply", root, "--plan", plan_path, "--policy", policy_path)
        self.assertEqual((root / "AGENTS.md").read_text(encoding="utf-8"), "existing laravel rules\n")
        self.assertFalse((root / "vite.ran").exists())
        self.assertFalse((root / "comp.ran").exists())

        plan_data = json.loads(plan_path.read_text(encoding="utf-8"))
        checks_data = json.loads((root / ".agent-harness/checks.json").read_text(encoding="utf-8"))
        self.assertEqual(checks_data["version"], 2)
        self.assertEqual(checks_data["scope"], "laravel-fullstack")
        self.assertEqual(checks_data["policy_digest"], plan_data["policy_digest"])

        rec_ok = self._run_verify_with_env(root, "--policy", policy_path, code=0, path_dir=shims_both)
        self.assertEqual(rec_ok["status"], "PASS")
        self.assertEqual(rec_ok["policy_digest"], plan_data["policy_digest"])
        rec_ok_path = out / "rec-ok.json"
        rec_ok_path.write_text(json.dumps(rec_ok, indent=2), encoding="utf-8")

        app_path = out / "approval.json"
        app_path.write_text(
            json.dumps({
                "approved": True,
                "plan_digest": plan_data["plan_digest"],
                "receipt_run_id": rec_ok["run"],
                "policy_digest": plan_data["policy_digest"],
            }),
            encoding="utf-8",
        )
        # Note: review_required=true in policy is enforced even without --require-approval CLI flag
        st_no_app = json.loads(invoke_kit("status", root, "--plan", plan_path, "--policy", policy_path, "--receipt", rec_ok_path).stdout)
        self.assertEqual(st_no_app["state"], "VERIFIED")
        self.assertIn("missing_policy_approval", st_no_app["invalidation_reasons"])

        st_ready = json.loads(
            invoke_kit("status", root, "--plan", plan_path, "--policy", policy_path, "--receipt", rec_ok_path, "--approval", app_path).stdout
        )
        self.assertEqual(st_ready["state"], "READY")
        self.assertEqual(st_ready["invalidation_reasons"], [])

        # 3. Omitting --policy at verify.py or status fails closed
        rec_omit_pol = self._run_verify_with_env(root, code=2, path_dir=shims_both)
        self.assertEqual(rec_omit_pol["status"], "NOT_RUN")
        st_omit_pol = json.loads(invoke_kit("status", root, "--plan", plan_path, "--receipt", rec_ok_path, "--approval", app_path).stdout)
        self.assertNotEqual(st_omit_pol["state"], "READY")
        self.assertIn("missing_required_policy", st_omit_pol["invalidation_reasons"])

        # 4. Missing PHP / composer binary -> PARTIAL / NOT_RUN -> cannot reach READY
        rec_no_php = self._run_verify_with_env(root, "--policy", policy_path, code=2, path_dir=shims_npm_only)
        self.assertEqual(rec_no_php["status"], "PARTIAL")
        self.assertIn("composer-test", rec_no_php["missing_mandatory_ids"])
        rec_no_php_path = out / "rec-no-php.json"
        rec_no_php_path.write_text(json.dumps(rec_no_php, indent=2), encoding="utf-8")
        st_no_php = json.loads(
            invoke_kit("status", root, "--plan", plan_path, "--policy", policy_path, "--receipt", rec_no_php_path, "--approval", app_path).stdout
        )
        self.assertEqual(st_no_php["state"], "APPLIED")

        # 5. Command-only substitution for JUnit (in checks.json AND in fabricated receipt with or without kind) cannot reach READY
        orig_checks_bytes = (root / ".agent-harness/checks.json").read_bytes()
        downgraded_cfg = json.loads(orig_checks_bytes.decode("utf-8"))
        downgraded_cfg["checks"][0] = {"id": "composer-test", "argv": ["composer", "test"], "kind": "command", "skip_policy": "forbid"}
        (root / ".agent-harness/checks.json").write_text(json.dumps(downgraded_cfg, indent=2) + "\n", encoding="utf-8")
        rec_sub = self._run_verify_with_env(root, "--policy", policy_path, code=1, path_dir=shims_both)
        self.assertEqual(rec_sub["status"], "FAIL")
        self.assertTrue(any(v.startswith("weak_evidence:composer-test") for v in rec_sub["policy_violations"]))
        self.assertIn("composer-test", rec_sub["missing_mandatory_ids"])
        rec_sub_path = out / "rec-sub.json"
        rec_sub_path.write_text(json.dumps(rec_sub, indent=2), encoding="utf-8")
        st_sub = json.loads(invoke_kit("status", root, "--policy", policy_path, "--receipt", rec_sub_path, "--approval", app_path).stdout)
        self.assertNotEqual(st_sub["state"], "READY")
        self.assertTrue(any(r.startswith("weak_evidence:composer-test") for r in st_sub["invalidation_reasons"]))

        # Restore intact checks.json and verify fabricated command-only / omitted-kind PASS receipt is rejected by status
        (root / ".agent-harness/checks.json").write_bytes(orig_checks_bytes)
        for bad_row in (
            {"id": "composer-test", "kind": "command", "status": "PASS"},
            {"id": "composer-test", "status": "PASS"},
        ):
            fab_rec = dict(rec_ok, results=[bad_row, {"id": "node-build", "kind": "command", "status": "PASS"}])
            fab_path = out / "rec-fab.json"
            fab_path.write_text(json.dumps(fab_rec, indent=2), encoding="utf-8")
            st_fab = json.loads(
                invoke_kit("status", root, "--plan", plan_path, "--policy", policy_path, "--receipt", fab_path, "--approval", app_path).stdout
            )
            self.assertEqual(st_fab["state"], "APPLIED", bad_row)
            self.assertTrue(any(r.startswith("weak_evidence:composer-test") for r in st_fab["invalidation_reasons"]), bad_row)

        # 6. Changed policy cannot reach READY (fails at verify.py and status)
        changed_policy = out / "changed-policy.json"
        changed_obj = json.loads(json.dumps(policy_obj))
        changed_obj["scope"] = "laravel-strict"
        changed_policy.write_text(json.dumps(changed_obj, indent=2), encoding="utf-8")
        rec_chg = self._run_verify_with_env(root, "--policy", changed_policy, code=2, path_dir=shims_both)
        self.assertEqual(rec_chg["status"], "NOT_RUN")
        st_chg = json.loads(
            invoke_kit("status", root, "--plan", plan_path, "--policy", changed_policy, "--receipt", rec_ok_path, "--approval", app_path).stdout
        )
        self.assertNotEqual(st_chg["state"], "READY")
        self.assertIn("plan_policy_mismatch", st_chg["invalidation_reasons"])
        self.assertIn("applied_policy_digest_mismatch", st_chg["invalidation_reasons"])

        # 7. Expired exception fails closed across plan, apply, verify.py, and status
        expired_policy = out / "expired-policy.json"
        exp_obj = json.loads(json.dumps(policy_obj))
        exp_obj["exceptions"] = [{
            "id": "EXC-OLD",
            "check_id": "composer-test",
            "reason": "legacy migration",
            "approved_by": "platform-security",
            "expires_on": "2020-01-01",
            "allow_min_evidence": "command",
        }]
        expired_policy.write_text(json.dumps(exp_obj, indent=2), encoding="utf-8")
        invoke_kit("plan", self._make_laravel_project(), "--check", "composer-test", "--check", "node-build", "--policy", expired_policy, code=1)
        invoke_kit("apply", root, "--plan", plan_path, "--policy", expired_policy, code=1)
        rec_exp = self._run_verify_with_env(root, "--policy", expired_policy, code=2, path_dir=shims_both)
        self.assertEqual(rec_exp["status"], "NOT_RUN")
        invoke_kit("status", root, "--plan", plan_path, "--policy", expired_policy, "--receipt", rec_ok_path, "--approval", app_path, code=1)

        # 8. Active non-expired exception allows command-only composer-test through public commands -> READY
        exc_root = self._make_laravel_project()
        (exc_root / "composer_mode.txt").write_text("command-only\n", encoding="utf-8")
        active_exc_policy = out / "active-exc-policy.json"
        act_obj = json.loads(json.dumps(policy_obj))
        act_obj["exceptions"] = [{
            "id": "EXC-LIVE",
            "check_id": "composer-test",
            "reason": "temporary command fallback",
            "approved_by": "platform-security",
            "expires_on": "2099-12-31",
            "allow_min_evidence": "command",
        }]
        active_exc_policy.write_text(json.dumps(act_obj, indent=2), encoding="utf-8")
        exc_plan = out / "exc-plan.json"
        invoke_kit("plan", exc_root, "--check", "composer-test", "--check", "node-build", "--policy", active_exc_policy, "--plan-out", exc_plan)
        invoke_kit("apply", exc_root, "--plan", exc_plan, "--policy", active_exc_policy)
        rec_exc = self._run_verify_with_env(exc_root, "--policy", active_exc_policy, code=0, path_dir=shims_both)
        self.assertEqual(rec_exc["status"], "PASS")
        rec_exc_path = out / "rec-exc.json"
        rec_exc_path.write_text(json.dumps(rec_exc, indent=2), encoding="utf-8")
        exc_plan_data = json.loads(exc_plan.read_text(encoding="utf-8"))
        exc_app_path = out / "exc-app.json"
        exc_app_path.write_text(
            json.dumps({
                "approved": True,
                "plan_digest": exc_plan_data["plan_digest"],
                "receipt_run_id": rec_exc["run"],
                "policy_digest": exc_plan_data["policy_digest"],
            }),
            encoding="utf-8",
        )
        st_exc = json.loads(
            invoke_kit("status", exc_root, "--plan", exc_plan, "--policy", active_exc_policy, "--receipt", rec_exc_path, "--approval", exc_app_path).stdout
        )
        self.assertEqual(st_exc["state"], "READY")

        # 9. Ordinary project without any policy overlay reaches READY cleanly
        ord_root = Path(mkdtemp(prefix="kit-ordinary-"))
        self.addCleanup(shutil.rmtree, ord_root, ignore_errors=True)
        (ord_root / "package.json").write_text(json.dumps({"scripts": {"build": "vite build"}}), encoding="utf-8")
        (ord_root / "package-lock.json").write_text("{}", encoding="utf-8")
        ord_plan = out / "ord-plan.json"
        invoke_kit("plan", ord_root, "--check", "node-build", "--plan-out", ord_plan)
        invoke_kit("apply", ord_root, "--plan", ord_plan)
        ord_cfg = json.loads((ord_root / ".agent-harness/checks.json").read_text(encoding="utf-8"))
        self.assertEqual(ord_cfg["version"], 2)
        self.assertNotIn("policy_digest", ord_cfg)
        self.assertEqual(ord_cfg["checks"][0]["kind"], "command")
        self.assertIs(ord_cfg["checks"][0]["require_executed_tests"], False)
        rec_ord = self._run_verify_with_env(ord_root, code=0, path_dir=shims_npm_only)
        self.assertEqual(rec_ord["status"], "PASS")
        self.assertIsNone(rec_ord["policy_digest"])
        rec_ord_path = out / "rec-ord.json"
        rec_ord_path.write_text(json.dumps(rec_ord, indent=2), encoding="utf-8")
        st_ord = json.loads(invoke_kit("status", ord_root, "--plan", ord_plan, "--receipt", rec_ord_path).stdout)
        self.assertEqual(st_ord["state"], "READY")
        self.assertEqual(st_ord["invalidation_reasons"], [])

    def _make_php_npm_shims(self):
        shim_dir = Path(mkdtemp(prefix="kit-lar-php-shims-"))
        self.addCleanup(shutil.rmtree, shim_dir, ignore_errors=True)
        helper = shim_dir / "fake_php_npm.py"
        helper.write_text(
            "from pathlib import Path\n"
            "import sys\n"
            "tool = sys.argv[1]\n"
            "args = sys.argv[2:]\n"
            "if tool == 'php':\n"
            "    mode = Path('php_mode.txt').read_text(encoding='utf-8').strip() if Path('php_mode.txt').exists() else 'fresh'\n"
            "    report = None\n"
            "    if '--log-junit' in args:\n"
            "        idx = args.index('--log-junit')\n"
            "        if idx + 1 < len(args):\n"
            "            report = Path(args[idx + 1])\n"
            "    if mode == 'fresh' and report is not None:\n"
            "        report.parent.mkdir(parents=True, exist_ok=True)\n"
            "        report.write_text(\n"
            "            '<testsuite><testcase classname=\"Tests\\\\Feature\\\\ViteTest\" name=\"test_api\"/></testsuite>\\n',\n"
            "            encoding='utf-8',\n"
            "        )\n"
            "    raise SystemExit(0)\n"
            "if tool == 'npm':\n"
            "    print('vite production build ok')\n"
            "    raise SystemExit(0)\n"
            "raise SystemExit(1)\n",
            encoding="utf-8",
        )
        if os.name == "nt":
            (shim_dir / "php.bat").write_text(
                f'@echo off\r\n"{sys.executable}" "{helper}" php %*\r\n',
                encoding="utf-8",
            )
            (shim_dir / "npm.cmd").write_text(
                f'@echo off\r\n"{sys.executable}" "{helper}" npm %*\r\n',
                encoding="utf-8",
            )
        else:
            for name in ("php", "npm"):
                p = shim_dir / name
                p.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{helper}" {name} "$@"\n', encoding="utf-8")
                p.chmod(0o755)
        return shim_dir

    def test_laravel_vite_unchanged_installer_requires_fresh_php_junit_and_rejects_build_only(self):
        root = Path(mkdtemp(prefix="kit-lar-vite-"))
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        out = Path(mkdtemp(prefix="kit-lar-vite-out-"))
        self.addCleanup(shutil.rmtree, out, ignore_errors=True)

        # Laravel + Vite project without composer scripts.test -> primary PHP runner is laravel-test
        (root / "composer.json").write_text(
            json.dumps({"name": "demo/laravel-vite", "require": {"laravel/framework": "^11.0"}}),
            encoding="utf-8",
        )
        (root / "artisan").write_text("#!/usr/bin/env php\n", encoding="utf-8")
        (root / "bootstrap").mkdir()
        (root / "bootstrap/app.php").write_text("<?php\n", encoding="utf-8")
        (root / "vendor").mkdir()
        (root / "package.json").write_text(
            json.dumps({"name": "demo-vite", "scripts": {"build": "vite build"}}),
            encoding="utf-8",
        )
        (root / "package-lock.json").write_text("{}", encoding="utf-8")
        (root / "vite.config.js").write_text("export default {};\n", encoding="utf-8")

        policy_path = out / "laravel-vite-policy.json"
        policy_path.write_text(
            json.dumps({
                "version": 1,
                "scope": "laravel-vite",
                "owner": "platform-security",
                "review_required": False,
                "mandatory_checks": [
                    {"id": "laravel-test", "min_evidence": "junit", "skip_policy": "forbid"},
                    {"id": "node-build", "min_evidence": "command", "skip_policy": "forbid"},
                ],
            }, indent=2),
            encoding="utf-8",
        )

        # 1. Frontend build alone cannot satisfy the mixed policy
        bad_plan = out / "build-only.json"
        bad_proc = invoke_kit("plan", root, "--check", "node-build", "--policy", policy_path, "--plan-out", bad_plan, code=1)
        self.assertIn("missing_mandatory_check:laravel-test", bad_proc.stderr)
        self.assertFalse(bad_plan.exists())

        # 2. Plan & apply laravel-test + node-build -> installed files remain 100% UNCHANGED
        plan_path = out / "plan.json"
        plan_out = invoke_kit(
            "plan", root, "--check", "laravel-test", "--check", "node-build",
            "--policy", policy_path, "--plan-out", plan_path,
        ).stdout
        self.assertIn("Scope: laravel-vite", plan_out)
        self.assertIn("--log-junit build/junit-laravel-test.xml", plan_out)
        plan_data = json.loads(plan_path.read_text(encoding="utf-8"))
        self.assertEqual(plan_data["scope"], "laravel-vite")
        pchecks = {c["id"]: c for c in plan_data["checks"]}
        self.assertEqual(
            pchecks["laravel-test"]["argv"],
            ["php", "artisan", "test", "--log-junit", "build/junit-laravel-test.xml"],
        )
        self.assertEqual(pchecks["laravel-test"]["kind"], "junit")
        self.assertEqual(pchecks["laravel-test"]["report_path"], "build/junit-laravel-test.xml")
        self.assertIs(pchecks["node-build"]["require_executed_tests"], False)
        self.assertEqual(plan_data["runner_settings"]["laravel-test"]["junit_flag"], "--log-junit")
        self.assertEqual(plan_data["setup_requirements"], [])

        invoke_kit("apply", root, "--plan", plan_path, "--policy", policy_path)
        shims = self._make_php_npm_shims()

        # 3. Successful frontend build + missing PHP JUnit report -> PARTIAL (NOT_RUN/missing_report), cannot reach READY
        (root / "php_mode.txt").write_text("missing\n", encoding="utf-8")
        rec_missing = self._run_verify_with_env(root, "--policy", policy_path, code=2, path_dir=shims)
        self.assertEqual(rec_missing["status"], "PARTIAL")
        self.assertIn("laravel-test", rec_missing["missing_mandatory_ids"])
        by_id = {r["id"]: r for r in rec_missing["results"]}
        self.assertEqual(by_id["node-build"]["status"], "PASS")
        self.assertEqual(by_id["laravel-test"]["status"], "NOT_RUN")
        self.assertEqual(by_id["laravel-test"]["reason"], "missing_report")
        rec_missing_path = out / "rec-missing.json"
        rec_missing_path.write_text(json.dumps(rec_missing, indent=2), encoding="utf-8")
        st_missing = json.loads(
            invoke_kit("status", root, "--plan", plan_path, "--policy", policy_path, "--receipt", rec_missing_path).stdout
        )
        self.assertEqual(st_missing["state"], "APPLIED")

        # 4. Successful frontend build + STALE PHP JUnit report -> FAIL (stale_report), cannot reach READY
        (root / "build").mkdir(exist_ok=True)
        (root / "build/junit-laravel-test.xml").write_text(
            '<testsuite><testcase classname="Tests\\Feature\\OldTest" name="test_old"/></testsuite>\n',
            encoding="utf-8",
        )
        (root / "php_mode.txt").write_text("stale\n", encoding="utf-8")
        rec_stale = self._run_verify_with_env(root, "--policy", policy_path, code=1, path_dir=shims)
        self.assertEqual(rec_stale["status"], "FAIL")
        stale_by_id = {r["id"]: r for r in rec_stale["results"]}
        self.assertEqual(stale_by_id["node-build"]["status"], "PASS")
        self.assertEqual(stale_by_id["laravel-test"]["status"], "FAIL")
        self.assertEqual(stale_by_id["laravel-test"]["reason"], "stale_report")
        rec_stale_path = out / "rec-stale.json"
        rec_stale_path.write_text(json.dumps(rec_stale, indent=2), encoding="utf-8")
        st_stale = json.loads(
            invoke_kit("status", root, "--plan", plan_path, "--policy", policy_path, "--receipt", rec_stale_path).stdout
        )
        self.assertEqual(st_stale["state"], "APPLIED")

        # 5. Successful frontend build + FRESH PHP JUnit report -> PASS & READY (installed files unchanged)
        (root / "php_mode.txt").write_text("fresh\n", encoding="utf-8")
        rec_fresh = self._run_verify_with_env(root, "--policy", policy_path, code=0, path_dir=shims)
        self.assertEqual(rec_fresh["status"], "PASS")
        fresh_by_id = {r["id"]: r for r in rec_fresh["results"]}
        self.assertEqual(fresh_by_id["node-build"]["status"], "PASS")
        self.assertEqual(fresh_by_id["laravel-test"]["status"], "PASS")
        self.assertEqual(fresh_by_id["laravel-test"]["tests_executed"], 1)
        rec_fresh_path = out / "rec-fresh.json"
        rec_fresh_path.write_text(json.dumps(rec_fresh, indent=2), encoding="utf-8")
        st_fresh = json.loads(
            invoke_kit("status", root, "--plan", plan_path, "--policy", policy_path, "--receipt", rec_fresh_path).stdout
        )
        self.assertEqual(st_fresh["state"], "READY")
        self.assertEqual(st_fresh["invalidation_reasons"], [])
