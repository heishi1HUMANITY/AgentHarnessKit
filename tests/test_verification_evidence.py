import importlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
from tempfile import mkdtemp
import unittest

from tools.lifecycle import compute_workspace_evidence, derive_adoption_state
from tools.review_gate import evaluate_command_test_result, parse_command_test_output

KIT = Path(__file__).resolve().parents[1]


def _rmtree_readonly(path):
    def handle(func, target, _exc):
        os.chmod(target, stat.S_IWRITE)
        func(target)

    if Path(path).exists():
        shutil.rmtree(path, onerror=handle)


class VerificationEvidenceTests(unittest.TestCase):
    def _make_target(self):
        root = Path(mkdtemp(prefix="kit-ver-"))
        self.addCleanup(_rmtree_readonly, root)
        gate = root / ".agent-harness"
        gate.mkdir()
        shutil.copyfile(KIT / "templates/verify.py", gate / "verify.py")
        return root, gate

    def _run_verify(self, root, code=0, policy_path=None):
        cmd = [sys.executable, "-X", "utf8", str(root / ".agent-harness/verify.py")]
        if policy_path:
            cmd.extend(["--policy", str(policy_path)])
        proc = subprocess.run(cmd, cwd=str(root), capture_output=True, encoding="utf-8", errors="replace")
        if proc.returncode != code:
            raise AssertionError((proc.returncode, proc.stdout, proc.stderr))
        return json.loads(proc.stdout)

    def _write_junit_runner(self, root, xml_body, exit_code=0, write_report=True):
        script = root / "run_tests.py"
        script.write_text(
            f"from pathlib import Path\n"
            f"if {write_report!r}:\n"
            f"    Path('junit.xml').write_text({xml_body!r}, encoding='utf-8')\n"
            f"raise SystemExit({exit_code})\n",
            encoding="utf-8",
        )

    def test_junit_valid_zero_all_skipped_optional_skips_duplicate_stale_invalid_and_failed_cmd(self):
        root, gate = self._make_target()
        cfg = {
            "version": 2,
            "scope": "backend",
            "checks": [
                {"id": "unit", "argv": ["{python}", "run_tests.py"], "kind": "junit", "report_path": "junit.xml", "skip_policy": "forbid"},
                {"id": "build", "argv": ["{python}", "-c", "print('ok')"], "kind": "command"},
            ],
        }
        (gate / "checks.json").write_text(json.dumps(cfg), encoding="utf-8")

        # 1. Valid JUnit + valid build-only command on non-Git target
        self._write_junit_runner(root, '<testsuite><testcase classname="A" name="t1"/></testsuite>')
        ok = self._run_verify(root, code=0)
        self.assertEqual(ok["status"], "PASS")
        self.assertIsNone(ok["head"])
        self.assertIsNone(ok["dirty"])
        self.assertEqual(ok["results"][0]["tests_executed"], 1)

        # 2. Stale pre-existing JUnit XML (command exits 0 without rewriting junit.xml)
        self._write_junit_runner(root, "", exit_code=0, write_report=False)
        stale = self._run_verify(root, code=1)
        self.assertEqual(stale["status"], "FAIL")
        self.assertEqual(stale["results"][0]["reason"], "stale_report")

        # 3. Failed command with passing XML remains FAIL
        self._write_junit_runner(root, '<testsuite><testcase classname="A" name="t1"/></testsuite>', exit_code=3)
        cmd_fail = self._run_verify(root, code=1)
        self.assertEqual(cmd_fail["status"], "FAIL")

        # 4. Zero tests discovered
        self._write_junit_runner(root, "<testsuite/>")
        self.assertEqual(self._run_verify(root, code=1)["results"][0]["reason"], "zero_tests_discovered")

        # 5. All tests skipped
        self._write_junit_runner(root, '<testsuite><testcase classname="A" name="t1"><skipped/></testcase></testsuite>')
        self.assertEqual(self._run_verify(root, code=1)["results"][0]["reason"], "all_tests_skipped")

        # 6. Duplicate test cases
        self._write_junit_runner(root, '<testsuite><testcase classname="A" name="t1"/><testcase classname="A" name="t1"/></testsuite>')
        self.assertEqual(self._run_verify(root, code=1)["results"][0]["reason"], "duplicate_test_cases")

        # 7. Malformed XML
        self._write_junit_runner(root, "<testsuite><unclosed>")
        self.assertEqual(self._run_verify(root, code=1)["results"][0]["reason"], "malformed_xml")

        # 8. Optional skips: forbid fails, allow_partial passes (both record partial_skips=True)
        self._write_junit_runner(root, '<testsuite><testcase classname="A" name="t1"/><testcase classname="A" name="t2"><skipped/></testcase></testsuite>')
        forbid_res = self._run_verify(root, code=1)["results"][0]
        self.assertEqual(forbid_res["reason"], "skipped_tests_forbidden")
        self.assertTrue(forbid_res["partial_skips"])
        cfg["checks"][0]["skip_policy"] = "allow_partial"
        (gate / "checks.json").write_text(json.dumps(cfg), encoding="utf-8")
        allow_res = self._run_verify(root, code=0)
        self.assertEqual(allow_res["status"], "PASS")
        self.assertTrue(allow_res["results"][0]["partial_skips"])

    def test_policy_mandatory_scope_midrun_change_git_dirty_and_lifecycle(self):
        root, gate = self._make_target()
        subprocess.run(["git", "init", "-b", "main"], cwd=str(root), capture_output=True, check=True)
        subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=str(root), capture_output=True, check=True)
        subprocess.run(["git", "config", "user.name", "Tester"], cwd=str(root), capture_output=True, check=True)
        (root / "a.txt").write_text("1", encoding="utf-8")
        subprocess.run(["git", "add", "a.txt"], cwd=str(root), capture_output=True, check=True)
        subprocess.run(["git", "commit", "-m", "init"], cwd=str(root), capture_output=True, check=True)

        cfg = {
            "version": 2,
            "scope": "frontend",
            "checks": [{"id": "build", "argv": ["{python}", "-c", "print('ok')"], "kind": "command"}],
        }
        (gate / "checks.json").write_text(json.dumps(cfg), encoding="utf-8")

        policy_dir = Path(mkdtemp(prefix="kit-pol-"))
        self.addCleanup(shutil.rmtree, policy_dir, ignore_errors=True)
        pol_path = policy_dir / "policy.json"

        # Mismatched scope -> FAIL
        pol_path.write_text(json.dumps({"version": 1, "mandatory_ids": ["build"], "expected_scope": "backend"}), encoding="utf-8")
        res_scope = self._run_verify(root, code=1, policy_path=pol_path)
        self.assertTrue(res_scope["scope_mismatch"])
        self.assertTrue(res_scope["dirty"])
        self.assertIsNotNone(res_scope["head"])

        # Missing mandatory ID -> PARTIAL (exit 2), and lifecycle refuses READY
        pol_path.write_text(json.dumps({"version": 1, "mandatory_ids": ["build", "unit"], "expected_scope": "frontend"}), encoding="utf-8")
        res_missing = self._run_verify(root, code=2, policy_path=pol_path)
        self.assertEqual(res_missing["status"], "PARTIAL")
        self.assertEqual(res_missing["missing_mandatory_ids"], ["unit"])
        self.assertEqual(derive_adoption_state(root, receipt=res_missing)["state"], "APPLIED")

        # Policy changed mid-run -> PARTIAL (exit 2)
        cfg["checks"] = [{"id": "build", "argv": ["{python}", "-c", f"open({str(pol_path)!r}, 'w').write('{{}}')"], "kind": "command"}]
        (gate / "checks.json").write_text(json.dumps(cfg), encoding="utf-8")
        pol_path.write_text(json.dumps({"version": 1, "mandatory_ids": ["build"], "expected_scope": "frontend"}), encoding="utf-8")
        self.assertEqual(self._run_verify(root, code=2, policy_path=pol_path)["status"], "PARTIAL")

        # Missing executable -> PARTIAL / NOT_RUN
        cfg["checks"] = [{"id": "missing", "argv": ["definitely-missing-bin-xyz"], "kind": "command"}]
        (gate / "checks.json").write_text(json.dumps(cfg), encoding="utf-8")
        self.assertEqual(self._run_verify(root, code=2)["results"][0]["status"], "NOT_RUN")

    def test_command_evidence_counts_policy_skip_and_stream_separation(self):
        root, gate = self._make_target()
        policy_dir = Path(mkdtemp(prefix="kit-cmdpol-"))
        self.addCleanup(shutil.rmtree, policy_dir, ignore_errors=True)
        pol_path = policy_dir / "policy.json"

        (root / "tests").mkdir()
        (root / "tests" / "__init__.py").write_text("", encoding="utf-8")
        (root / "tests" / "test_mix.py").write_text(
            "import sys, unittest\n"
            "class Mix(unittest.TestCase):\n"
            "    def test_ok(self):\n"
            "        sys.stdout.write('chunk-without-newline')\n"
            "        sys.stdout.flush()\n"
            "        self.assertEqual(1, 1)\n"
            "    @unittest.skip('optional')\n"
            "    def test_sk(self):\n"
            "        pass\n",
            encoding="utf-8",
        )
        cfg = {
            "version": 2,
            "scope": "core",
            "checks": [
                {
                    "id": "unit",
                    "argv": ["{python}", "-m", "unittest", "discover", "-s", "tests", "-v"],
                    "kind": "command",
                    "require_executed_tests": True,
                }
            ],
        }
        (gate / "checks.json").write_text(json.dumps(cfg), encoding="utf-8")

        # Default policy forbid rejects partial skips while capturing full counts and stream separation
        pol_path.write_text(
            json.dumps({"version": 1, "mandatory_ids": ["unit"], "default_skip_policy": "forbid"}),
            encoding="utf-8",
        )
        forbid_rec = self._run_verify(root, code=1, policy_path=pol_path)
        row_forbid = forbid_rec["results"][0]
        self.assertEqual(row_forbid["status"], "FAIL")
        self.assertEqual(row_forbid["reason"], "skipped_tests_forbidden")
        self.assertEqual(row_forbid["reporter"], "python_unittest")
        self.assertEqual(row_forbid["tests_discovered"], 2)
        self.assertEqual(row_forbid["tests_executed"], 1)
        self.assertEqual(row_forbid["tests_skipped"], 1)
        self.assertTrue(row_forbid["partial_skips"])

        # Policy default_skip_policy="allow_partial" allows partial skips on require_executed_tests command checks
        pol_path.write_text(
            json.dumps({"version": 1, "mandatory_ids": ["unit"], "default_skip_policy": "allow_partial"}),
            encoding="utf-8",
        )
        allow_rec = self._run_verify(root, code=0, policy_path=pol_path)
        row_allow = allow_rec["results"][0]
        self.assertEqual(row_allow["status"], "PASS")
        self.assertTrue(row_allow["partial_skips"])
        self.assertEqual(row_allow["tests_executed"], 1)
        self.assertEqual(row_allow["tests_skipped"], 1)

        # Unknown output vs nonzero exit with passing text
        cfg["checks"] = [
            {"id": "unknown", "argv": ["{python}", "-c", "print('unrecognized')"], "require_executed_tests": True},
            {
                "id": "nonzero-pass",
                # Write UTF-8 bytes directly so the child behaves the same under any console code page (e.g. cp1252).
                "argv": [
                    "{python}", "-c",
                    "import sys; sys.stdout.buffer.write('\\u2139 tests 1\\n\\u2139 pass 1\\n'.encode('utf-8')); "
                    "sys.stdout.flush(); raise SystemExit(1)",
                ],
                "require_executed_tests": True,
            },
        ]
        (gate / "checks.json").write_text(json.dumps(cfg), encoding="utf-8")
        neg = self._run_verify(root, code=1)
        by_id = {r["id"]: r for r in neg["results"]}
        self.assertEqual(by_id["unknown"]["reason"], "unknown_test_output")
        self.assertNotIn("tests_discovered", by_id["unknown"])
        self.assertEqual(by_id["nonzero-pass"]["reason"], "nonzero_exit")
        self.assertEqual(by_id["nonzero-pass"]["tests_executed"], 1)

        # Explicit null skip_policy / require_executed_tests / default_skip_policy rejected (exit 2, NOT_RUN)
        forbid_pol = policy_dir / "forbid_policy.json"
        forbid_pol.write_text(
            json.dumps({"version": 1, "mandatory_ids": ["unit"], "default_skip_policy": "forbid"}),
            encoding="utf-8",
        )
        for bad_check in (
            {
                "id": "unit",
                "argv": ["{python}", "-m", "unittest", "discover", "-s", "tests", "-v"],
                "kind": "command",
                "require_executed_tests": True,
                "skip_policy": None,
            },
            {
                "id": "unit",
                "argv": ["{python}", "-c", "print('ok')"],
                "kind": "junit",
                "report_path": "junit.xml",
                "skip_policy": None,
            },
            {
                "id": "unit",
                "argv": ["{python}", "-c", "print('ok')"],
                "kind": "command",
                "require_executed_tests": None,
            },
        ):
            (gate / "checks.json").write_text(
                json.dumps({"version": 2, "scope": "core", "checks": [bad_check]}),
                encoding="utf-8",
            )
            bad_rec = self._run_verify(root, code=2, policy_path=forbid_pol)
            self.assertEqual(bad_rec["status"], "NOT_RUN", bad_check)
            self.assertIn("invalid checks.json or policy", bad_rec["reason"])

        (gate / "checks.json").write_text(
            json.dumps({
                "version": 2,
                "scope": "core",
                "checks": [{"id": "unit", "argv": ["{python}", "-c", "print('ok')"], "kind": "command"}],
            }),
            encoding="utf-8",
        )
        null_pol = policy_dir / "null_policy.json"
        null_pol.write_text(
            json.dumps({"version": 1, "mandatory_ids": ["unit"], "default_skip_policy": None}),
            encoding="utf-8",
        )
        bad_pol_rec = self._run_verify(root, code=2, policy_path=null_pol)
        self.assertEqual(bad_pol_rec["status"], "NOT_RUN")

    def test_verify_template_and_review_gate_parser_parity(self):
        spec = importlib.util.spec_from_file_location("kit_verify_template", KIT / "templates/verify.py")
        tpl_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tpl_mod)

        corpus = [
            "",
            "just some text\n",
            "✔ individual pass (1ms)\n",
            "ok 1 - individual tap\n",
            "ok 1 - sk # SKIP\n",
            "ℹ pass 1\n",
            "# pass 1\n",
            "ℹ tests 1\n# pass 1\n",
            "ℹ tests 2\nℹ pass 1\n",
            "ℹ tests 2\nℹ pass 0\n",
            "ℹ tests 2\nℹ pass 0\nℹ fail 1\n",
            "ℹ tests 0\nℹ pass 1\n",
            "ℹ tests 0\nℹ suites 1\nℹ pass 0\nℹ fail 0\nℹ cancelled 0\nℹ skipped 0\nℹ todo 0\n",
            "\x1b[34mℹ tests 2\x1b[39m\n\x1b[34mℹ pass 1\x1b[39m\n\x1b[34mℹ skipped 1\x1b[39m\n",
            "ℹ tests 1\nℹ pass 0\nℹ todo 1\n",
            "# tests 1\n# suites 0\n# pass 0\n# fail 0\n# cancelled 0\n# skipped 1\n# todo 0\n",
            "# tests 2\n# pass 1\n# fail 1\n",
            "----------------------------------------------------------------------\nRan 0 tests in 0.000s\n\nNO TESTS RAN\n",
            "----------------------------------------------------------------------\nRan 0 tests in 0.000s\n\nOK (skipped=1)\n",
            "----------------------------------------------------------------------\nRan 0 tests in 0.001s\n\nFAILED (errors=1)\n",
            "----------------------------------------------------------------------\nRan 2 tests in 0.002s\n\nOK (skipped=1)\n",
            "----------------------------------------------------------------------\nRan 1 test in 0.001s\n\nOK (expected failures=1)\n",
            "----------------------------------------------------------------------\nRan 1 test in 0.001s\n\nFAILED (unexpected successes=1)\n",
            "test_ok (tests.test_x.T) ... ok\n",
            "=== 2 passed, 1 warning in 0.12s ===\n",
            "=== 1 passed, 1 skipped in 0.05s ===\n",
            "=== 2 skipped in 0.02s ===\n",
            "=== 3 deselected in 0.02s ===\n",
            "=== 1 xfailed, 1 xpassed in 0.03s ===\n",
            "=== 1 error in 0.05s ===\n",
            "collected 0 items\n",
            "ok example.com/pkg 0.002s [no tests to run]\n",
            "?   example.com/pkg [no test files]\n",
            "ok  example.com/pkg 0.005s coverage: 80.0% of statements\n",
            "FAIL example.com/pkg 0.004s\n",
            "running 0 tests\n",
            "test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;\n"
            "test result: ok. 3 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out;\n",
            "  2 passing (10ms)\n  1 pending\n",
            "  0 passing (2ms)\n",
            "Tests: 1 skipped, 2 passed, 3 total\n",
            "Tests run: 3, Failures: 0, Errors: 0, Skipped: 1\n",
            "Passed! - Failed: 0, Passed: 2, Skipped: 1, Total: 3\n",
            "Total tests: 0\n",
            "Total tests: 2\n     Passed: 2\n",
            "ℹ tests 1\nℹ pass 1\n----------------------------------------------------------------------\nRan 1 test in 0.001s\n\nOK\n",
        ]

        for sample in corpus:
            self.assertEqual(
                tpl_mod._parse_command_test_output(sample),
                parse_command_test_output(sample),
                sample,
            )
            for rc in (0, 1):
                for sp in ("forbid", "allow_partial"):
                    self.assertEqual(
                        tpl_mod._evaluate_command_test_result(rc, sample, skip_policy=sp),
                        evaluate_command_test_result(rc, sample, skip_policy=sp),
                        (rc, sp, sample),
                    )

        # Validation parity: invalid skip_policy and non-bool require_executed_tests raise ValueError in both modules
        for bad_sp in (None, "", "ignore", True):
            with self.assertRaises(ValueError):
                tpl_mod._evaluate_command_test_result(0, "ℹ tests 1\nℹ pass 1\n", skip_policy=bad_sp)
            with self.assertRaises(ValueError):
                evaluate_command_test_result(0, "ℹ tests 1\nℹ pass 1\n", skip_policy=bad_sp)
        for bad_req in (None, "true", 1):
            with self.assertRaises(ValueError):
                tpl_mod._evaluate_command_test_result(0, "ℹ tests 1\nℹ pass 1\n", require_executed_tests=bad_req)
            with self.assertRaises(ValueError):
                evaluate_command_test_result(0, "ℹ tests 1\nℹ pass 1\n", require_executed_tests=bad_req)

        tmp_junit_dir = Path(mkdtemp(prefix="kit-junit-sp-"))
        self.addCleanup(shutil.rmtree, tmp_junit_dir, ignore_errors=True)
        jpath = tmp_junit_dir / "junit.xml"
        jpath.write_text('<testsuite><testcase classname="A" name="t1"/></testsuite>', encoding="utf-8")
        for bad_sp in (None, "", "ignore"):
            with self.assertRaises(ValueError):
                tpl_mod._inspect_junit(jpath, None, bad_sp)

    def test_gate_sources_stay_ascii_and_plan_prints_under_legacy_code_page(self):
        # kit.py plan prints templates/verify.py as a diff; non-ASCII source breaks cp1252 consoles (Windows CI).
        for rel in ("templates/verify.py", "tools/review_gate.py"):
            data = (KIT / rel).read_bytes()
            try:
                data.decode("ascii")
            except UnicodeDecodeError as exc:
                self.fail(f"{rel} must stay ASCII-only: {exc}")

        target = Path(mkdtemp(prefix="kit-cp1252-"))
        self.addCleanup(_rmtree_readonly, target)
        plan_path = target.parent / f"{target.name}-plan.json"
        self.addCleanup(lambda: plan_path.unlink() if plan_path.exists() else None)
        env = dict(os.environ, PYTHONIOENCODING="cp1252", PYTHONUTF8="0")
        proc = subprocess.run(
            [sys.executable, str(KIT / "tools/kit.py"), "plan", str(target), "--scaffold-only", "--plan-out", str(plan_path)],
            capture_output=True,
            env=env,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr.decode("cp1252", errors="replace"))
        self.assertIn(b"+++ .agent-harness/verify.py", proc.stdout)

    def test_snapshot_parity_nested_untracked_gitlink_junit_and_midrun_workspace_drift(self):
        # Load templates/verify.py helper directly to verify byte-for-byte snapshot parity with tools/lifecycle.py
        sys.path.insert(0, str(KIT / "templates"))
        try:
            vmod = importlib.import_module("verify")
            importlib.reload(vmod)

            # 1. Non-Git target: nested files, transient caches, declared JUnit report_path vs non-JUnit command report_path
            ng_root, ng_gate = self._make_target()
            (ng_root / "src/nested").mkdir(parents=True)
            (ng_root / "src/nested/app.js").write_text("export const x = 1;\n", encoding="utf-8")
            (ng_root / "build").mkdir()
            (ng_root / "build/junit.xml").write_text("<testsuite/>", encoding="utf-8")
            (ng_root / "notes.xml").write_text("important input\n", encoding="utf-8")
            (ng_root / "src/__pycache__").mkdir()
            (ng_root / "src/__pycache__/app.cpython-312.pyc").write_bytes(b"\x00pyc")
            try:
                os.symlink("app.js", ng_root / "src/nested/link.js")
            except OSError:
                pass

            ng_cfg = {
                "version": 2,
                "checks": [
                    {
                        "id": "unit",
                        "kind": "junit",
                        "report_path": "build/junit.xml",
                        "argv": ["{python}", "run_junit.py"],
                    },
                    {
                        "id": "cmd-with-rp",
                        "kind": "command",
                        "report_path": "notes.xml",
                        "argv": ["{python}", "-c", "print('ok')"],
                    },
                ],
            }
            ng_raw = json.dumps(ng_cfg).encode("utf-8")
            (ng_gate / "checks.json").write_bytes(ng_raw)
            (ng_root / "run_junit.py").write_text(
                "from pathlib import Path\n"
                "Path('build/junit.xml').write_text('<testsuite><testcase classname=\"A\" name=\"t1\"/></testsuite>', encoding='utf-8')\n",
                encoding="utf-8",
            )

            v_reports = vmod._declared_junit_reports(ng_root, ng_cfg["checks"])
            self.assertEqual(v_reports, {"build/junit.xml"})
            self.assertNotIn("notes.xml", v_reports)

            v_ev = vmod._collect_workspace_evidence(ng_root, ng_raw, declared_reports=v_reports)
            l_ev = compute_workspace_evidence(ng_root, ng_raw, checks=ng_cfg["checks"])
            self.assertEqual(v_ev, l_ev)

            # Updating declared build/junit.xml does NOT change snapshot; updating notes.xml (command check) DOES
            (ng_root / "build/junit.xml").write_text("<testsuite><testcase classname='B' name='t2'/></testsuite>", encoding="utf-8")
            self.assertEqual(compute_workspace_evidence(ng_root, ng_raw, checks=ng_cfg["checks"]), l_ev)
            (ng_root / "notes.xml").write_text("changed input\n", encoding="utf-8")
            self.assertNotEqual(compute_workspace_evidence(ng_root, ng_raw, checks=ng_cfg["checks"])[2], l_ev[2])

            # Running real verify.py passes cleanly despite rewriting declared build/junit.xml
            ng_rec = self._run_verify(ng_root, code=0)
            self.assertEqual(ng_rec["status"], "PASS")
            self.assertEqual(derive_adoption_state(ng_root, receipt=ng_rec)["state"], "READY")

            # Check mutating an undeclared workspace file mid-run MUST downgrade to PARTIAL (exit 2)
            drift_cfg = {
                "version": 2,
                "checks": [
                    {
                        "id": "mutator",
                        "kind": "command",
                        "argv": ["{python}", "-c", "from pathlib import Path; Path('src/nested/app.js').write_text('mutated\\n', encoding='utf-8')"],
                    }
                ],
            }
            (ng_gate / "checks.json").write_text(json.dumps(drift_cfg), encoding="utf-8")
            drift_rec = self._run_verify(ng_root, code=2)
            self.assertEqual(drift_rec["status"], "PARTIAL")
            self.assertIn("changed", drift_rec.get("reason", ""))

            # 2. Git target parity: clean, ignored .agent-harness still hashed, nested gitlink/submodule dir, JUnit stays clean
            g_root, g_gate = self._make_target()
            (g_root / ".gitignore").write_text(".agent-harness/\nignored.log\n", encoding="utf-8")
            (g_root / "test").mkdir()
            (g_root / "test/app.test.js").write_text("console.log('v1');\n", encoding="utf-8")
            # Create a nested git repo inside subrepo/ to test S_ISDIR handling in git ls-files
            sub = g_root / "subrepo"
            sub.mkdir()
            (sub / "inner.txt").write_text("inner\n", encoding="utf-8")
            for args in (
                ["git", "init", "-b", "main"],
                ["git", "config", "user.email", "t@example.com"],
                ["git", "config", "user.name", "Tester"],
                ["git", "add", "inner.txt"],
                ["git", "commit", "-m", "inner"],
            ):
                subprocess.run(args, cwd=str(sub), capture_output=True, check=True)

            g_cfg = {
                "version": 2,
                "checks": [
                    {
                        "id": "unit",
                        "kind": "junit",
                        "report_path": "build/junit.xml",
                        "argv": ["{python}", "emit_junit.py"],
                    }
                ],
            }
            g_raw = json.dumps(g_cfg).encode("utf-8")
            (g_gate / "checks.json").write_bytes(g_raw)
            (g_root / "emit_junit.py").write_text(
                "from pathlib import Path\n"
                "Path('build').mkdir(exist_ok=True)\n"
                "Path('build/junit.xml').write_text('<testsuite><testcase classname=\"G\" name=\"t1\"/></testsuite>', encoding='utf-8')\n",
                encoding="utf-8",
            )
            for args in (
                ["git", "init", "-b", "main"],
                ["git", "config", "user.email", "t@example.com"],
                ["git", "config", "user.name", "Tester"],
                ["git", "add", ".gitignore", "test/app.test.js", "emit_junit.py"],
                ["git", "commit", "-m", "root init"],
            ):
                subprocess.run(args, cwd=str(g_root), capture_output=True, check=True)

            # Register subrepo as a gitlink entry in index
            sub_sha = subprocess.run(
                ["git", "rev-parse", "HEAD"], cwd=str(sub), capture_output=True, text=True, check=True
            ).stdout.strip()
            subprocess.run(
                ["git", "update-index", "--add", "--cacheinfo", f"160000,{sub_sha},subrepo"],
                cwd=str(g_root),
                capture_output=True,
                check=True,
            )
            subprocess.run(["git", "commit", "-m", "add gitlink"], cwd=str(g_root), capture_output=True, check=True)

            # Ignored file changes do not perturb snapshot, while ignored .agent-harness/verify.py IS still hashed
            (g_root / "ignored.log").write_text("noise 1\n", encoding="utf-8")
            g_reports = vmod._declared_junit_reports(g_root, g_cfg["checks"])
            ev1_v = vmod._collect_workspace_evidence(g_root, g_raw, declared_reports=g_reports)
            ev1_l = compute_workspace_evidence(g_root, g_raw, checks=g_cfg["checks"])
            self.assertEqual(ev1_v, ev1_l)
            self.assertIsNotNone(ev1_l[0])
            self.assertIs(ev1_l[1], False)

            (g_root / "ignored.log").write_text("noise 2\n", encoding="utf-8")
            self.assertEqual(compute_workspace_evidence(g_root, g_raw, checks=g_cfg["checks"]), ev1_l)

            # Running verify.py creates untracked build/junit.xml yet keeps dirty=False and PASS!
            g_rec = self._run_verify(g_root, code=0)
            self.assertEqual(g_rec["status"], "PASS")
            self.assertIs(g_rec["dirty"], False)
            self.assertEqual(g_rec["input_snapshot_sha256"], ev1_l[2])
            self.assertEqual(derive_adoption_state(g_root, receipt=g_rec)["state"], "READY")

            # Mutating git-ignored .agent-harness/verify.py STILL changes snapshot and invalidates receipt
            (g_gate / "verify.py").write_text("# modified\n", encoding="utf-8")
            ev_mod = compute_workspace_evidence(g_root, g_raw, checks=g_cfg["checks"])
            self.assertNotEqual(ev_mod[2], ev1_l[2])
            st_mod = derive_adoption_state(g_root, receipt=g_rec)
            self.assertEqual(st_mod["state"], "APPLIED")
            self.assertIn("stale_receipt_snapshot_mismatch", st_mod["invalidation_reasons"])
        finally:
            sys.path.remove(str(KIT / "templates"))
