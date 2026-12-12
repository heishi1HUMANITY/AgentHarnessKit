import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
from tempfile import mkdtemp
import unittest

from tools.lifecycle import derive_adoption_state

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

        # 8. Optional skips: forbid fails, allow_partial passes
        self._write_junit_runner(root, '<testsuite><testcase classname="A" name="t1"/><testcase classname="A" name="t2"><skipped/></testcase></testsuite>')
        self.assertEqual(self._run_verify(root, code=1)["results"][0]["reason"], "skipped_tests_forbidden")
        cfg["checks"][0]["skip_policy"] = "allow_partial"
        (gate / "checks.json").write_text(json.dumps(cfg), encoding="utf-8")
        self.assertEqual(self._run_verify(root, code=0)["status"], "PASS")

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
