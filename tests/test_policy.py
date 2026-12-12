import json
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import mkdtemp
import unittest

from tools.policy import merge_policies, parse_policy, validate_checks_against_policy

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


class PolicyTests(unittest.TestCase):
    def _org(self):
        return parse_policy(json.dumps({
            "version": 1,
            "scope": "critical-service",
            "owner": "platform-sec",
            "review_required": True,
            "mandatory_checks": [
                {"id": "unit", "min_evidence": "junit", "skip_policy": "forbid"},
                {"id": "lint", "min_evidence": "command", "skip_policy": "forbid"},
            ],
        }).encode("utf-8"))

    def test_precedence_conflicts_exceptions_and_validation(self):
        org = self._org()

        # Missing required org baseline fails
        self.assertEqual(merge_policies(None, None, require_org_baseline=True)["status"], "INVALID")

        # Project with no org overlay works cleanly
        proj_only = parse_policy(json.dumps({
            "version": 1,
            "scope": "ordinary",
            "owner": "app-team",
            "mandatory_checks": [{"id": "node-test", "min_evidence": "command"}],
        }).encode("utf-8"))
        self.assertEqual(merge_policies(None, proj_only)["status"], "OK")

        # Project cannot delete org check
        del_proj = parse_policy(json.dumps({
            "version": 1, "scope": "s", "owner": "app", "mandatory_checks": [], "remove_checks": ["unit"],
        }).encode("utf-8"))
        self.assertEqual(merge_policies(org, del_proj)["status"], "INVALID")

        # Project cannot weaken junit -> command or forbid -> allow_partial without exception
        weak_proj = parse_policy(json.dumps({
            "version": 1, "scope": "s", "owner": "app",
            "mandatory_checks": [{"id": "unit", "min_evidence": "command", "skip_policy": "allow_partial"}],
        }).encode("utf-8"))
        self.assertEqual(merge_policies(org, weak_proj)["status"], "INVALID")

        # Expired exception fails explicitly
        exp_proj = parse_policy(json.dumps({
            "version": 1, "scope": "s", "owner": "app",
            "mandatory_checks": [{"id": "unit", "min_evidence": "command"}],
            "exceptions": [{
                "id": "E1", "check_id": "unit", "reason": "temp", "approved_by": "platform-sec",
                "expires_on": "2020-01-01", "allow_min_evidence": "command",
            }],
        }).encode("utf-8"))
        self.assertEqual(merge_policies(org, exp_proj, as_of="2026-12-12")["status"], "INVALID")

        # Active approved exception succeeds and validates checks
        ok_proj = parse_policy(json.dumps({
            "version": 1, "scope": "s", "owner": "app",
            "mandatory_checks": [{"id": "unit", "min_evidence": "command"}],
            "exceptions": [{
                "id": "E2", "check_id": "unit", "reason": "temp", "approved_by": "platform-sec",
                "expires_on": "2027-01-01", "allow_min_evidence": "command",
            }],
        }).encode("utf-8"))
        merged = merge_policies(org, ok_proj, as_of="2026-12-12")
        self.assertEqual(merged["status"], "OK")
        self.assertTrue(validate_checks_against_policy(
            {"checks": [{"id": "unit", "kind": "command"}, {"id": "lint", "kind": "command"}]},
            merged["effective_policy"],
            merged["active_exceptions"],
        )["valid"])

        # Without exception, command-only cannot satisfy junit mandatory check
        strict = merge_policies(org, None, as_of="2026-12-12")
        self.assertFalse(validate_checks_against_policy(
            {"checks": [{"id": "unit", "kind": "command"}, {"id": "lint", "kind": "command"}]},
            strict["effective_policy"],
        )["valid"])

        # Reject duplicate fields, unknown fields, duplicate check IDs
        with self.assertRaises(ValueError):
            parse_policy(b'{"version":1,"scope":"s","owner":"o","mandatory_checks":[],"unknown":1}')
        with self.assertRaises(ValueError):
            parse_policy(b'{"version":1,"scope":"s","owner":"o","owner":"o2","mandatory_checks":[]}')

    def test_sample_policy_and_kit_plan_policy_binding(self):
        sample_raw = (KIT / "examples/team-policy.json").read_bytes()
        parsed = parse_policy(sample_raw)
        self.assertEqual(merge_policies(parsed, as_of="2026-12-12")["status"], "OK")

        work = Path(mkdtemp(prefix="kit-pol-cli-"))
        self.addCleanup(shutil.rmtree, work, ignore_errors=True)
        proj = work / "proj"
        proj.mkdir()
        (proj / "package.json").write_text(json.dumps({"scripts": {"test": "ok"}}), encoding="utf-8")
        (proj / "package-lock.json").write_text("{}", encoding="utf-8")
        pol_path = work / "pol.json"
        plan_path = work / "plan.json"
        pol_path.write_text(json.dumps({
            "version": 1, "scope": "ordinary", "owner": "app",
            "mandatory_checks": [{"id": "node-test", "min_evidence": "command"}],
        }), encoding="utf-8")
        invoke_kit("plan", proj, "--check", "node-test", "--policy", pol_path, "--plan-out", plan_path)

        # Changing policy before apply fails without writing
        pol_path.write_text(json.dumps({
            "version": 1, "scope": "changed", "owner": "app",
            "mandatory_checks": [{"id": "node-test", "min_evidence": "command"}],
        }), encoding="utf-8")
        invoke_kit("apply", proj, "--plan", plan_path, "--policy", pol_path, code=1)
        self.assertFalse((proj / ".agent-harness").exists())
