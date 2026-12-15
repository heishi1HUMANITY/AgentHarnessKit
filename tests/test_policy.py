import importlib
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import mkdtemp
import unittest
from contextlib import redirect_stderr

from tools.policy import (
    effective_check_requirements,
    merge_policies,
    parse_policy,
    resolve_effective_policy,
    validate_checks_against_policy,
)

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

    def test_reconciled_policy_digest_parity_strict_dates_legacy_and_incomplete_plan_rejection(self):
        # 1. Byte-for-byte digest parity between tools/policy.py and standalone templates/verify.py
        sys.path.insert(0, str(KIT / "templates"))
        try:
            vmod = importlib.import_module("verify")
            importlib.reload(vmod)

            for sample_rel in ("examples/team-policy.json", "examples/laravel-gate/policy.json"):
                raw = (KIT / sample_rel).read_bytes()
                _eff, tools_digest, _excs = resolve_effective_policy(raw, as_of="2026-12-15")
                v_pol = vmod.load_policy(raw, as_of="2026-12-15")
                self.assertEqual(v_pol["format"], "team_policy", sample_rel)
                self.assertEqual(v_pol["policy_digest"], tools_digest, sample_rel)

            # Mutating any operative exception field changes effective_policy_digest
            base_pol = {
                "version": 1,
                "scope": "svc",
                "owner": "sec",
                "review_required": True,
                "mandatory_checks": [
                    {"id": "unit", "min_evidence": "junit", "skip_policy": "forbid"},
                    {"id": "lint", "min_evidence": "command", "skip_policy": "forbid"},
                ],
                "exceptions": [{
                    "id": "EXC-1",
                    "check_id": "unit",
                    "reason": "migration",
                    "approved_by": "sec",
                    "expires_on": "2027-06-30",
                    "allow_min_evidence": "command",
                }],
            }
            eff0, dig0, excs0 = resolve_effective_policy(json.dumps(base_pol).encode("utf-8"), as_of="2026-12-15")
            self.assertEqual(
                vmod.load_policy(json.dumps(base_pol).encode("utf-8"), as_of="2026-12-15")["policy_digest"],
                dig0,
            )
            for mut in (
                {"expires_on": "2027-07-01"},
                {"allow_skip_policy": "allow_partial"},
                {"approved_by": "other-owner"},
                {"check_id": "lint"},
            ):
                m_pol = json.loads(json.dumps(base_pol))
                m_pol["exceptions"][0].update(mut)
                _, dig_m, _ = resolve_effective_policy(json.dumps(m_pol).encode("utf-8"), as_of="2026-12-15")
                self.assertNotEqual(dig_m, dig0, mut)
                self.assertEqual(
                    vmod.load_policy(json.dumps(m_pol).encode("utf-8"), as_of="2026-12-15")["policy_digest"],
                    dig_m,
                    mut,
                )

            # effective_check_requirements weakens only matching check_id & explicit dimension
            eff_reqs = effective_check_requirements(eff0, excs0)
            self.assertEqual(eff_reqs["unit"]["min_evidence"], "command")
            self.assertEqual(eff_reqs["unit"]["skip_policy"], "forbid")
            self.assertEqual(eff_reqs["lint"]["min_evidence"], "command")

            # validate_checks_against_policy enforces skip_policy, scope, and policy_digest
            weak_sp_cfg = {
                "version": 2,
                "scope": "wrong-scope",
                "policy_digest": "0" * 64,
                "checks": [
                    {"id": "unit", "argv": ["u"], "kind": "command", "skip_policy": "allow_partial"},
                    {"id": "lint", "argv": ["l"], "kind": "command", "skip_policy": "forbid"},
                ],
            }
            vres = validate_checks_against_policy(
                weak_sp_cfg,
                eff0,
                excs0,
                require_scope=True,
                expected_policy_digest=dig0,
            )
            self.assertFalse(vres["valid"])
            self.assertIn("scope_mismatch", vres["errors"])
            self.assertIn("applied_policy_digest_mismatch", vres["errors"])
            self.assertTrue(any(e.startswith("weak_skip_policy:unit") for e in vres["errors"]))

            # Strict YYYY-MM-DD validation on expires_on and as_of in both modules
            for bad_date in ("20270630", "2027-06-30T00:00:00", "2027/06/30"):
                bad_pol = json.loads(json.dumps(base_pol))
                bad_pol["exceptions"][0]["expires_on"] = bad_date
                with self.assertRaises(ValueError):
                    parse_policy(json.dumps(bad_pol).encode("utf-8"))
                with self.assertRaises(ValueError):
                    vmod.load_policy(json.dumps(bad_pol).encode("utf-8"))
                with self.assertRaises(ValueError):
                    resolve_effective_policy(json.dumps(base_pol).encode("utf-8"), as_of=bad_date)
                with self.assertRaises(ValueError):
                    vmod.load_policy(json.dumps(base_pol).encode("utf-8"), as_of=bad_date)

            # verify.py rejects mixed formats, invalid legacy payloads, and v1 checks.json with scope/policy_digest
            for bad_vpol in (
                {"version": 1, "scope": "s", "owner": "o", "mandatory_checks": [], "mandatory_ids": ["u"]},
                {"version": True, "mandatory_ids": ["u"]},
                {"version": 1, "mandatory_ids": ["u", "u"]},
                {"version": 1, "mandatory_ids": [""]},
                {"version": 1, "mandatory_ids": ["u"], "expected_scope": 123},
                {"version": 1, "mandatory_ids": ["u"], "expected_scope": "   "},
                {"version": 1, "mandatory_ids": ["u"], "default_skip_policy": None},
                {"version": 1, "mandatory_ids": ["u"], "extra_field": 1},
            ):
                with self.assertRaises(ValueError, msg=bad_vpol):
                    vmod.load_policy(json.dumps(bad_vpol).encode("utf-8"))

            for bad_v1_cfg in (
                {"version": 1, "scope": "s", "checks": [{"id": "u", "argv": ["u"]}]},
                {"version": 1, "policy_digest": "a" * 64, "checks": [{"id": "u", "argv": ["u"]}]},
                {"version": 2, "policy_digest": "not-hex", "checks": [{"id": "u", "argv": ["u"]}]},
            ):
                with self.assertRaises(ValueError, msg=bad_v1_cfg):
                    vmod.load_checks(json.dumps(bad_v1_cfg).encode("utf-8"))

            # Valid legacy verify-policy emits deprecation warning on stderr only
            err_buf = io.StringIO()
            with redirect_stderr(err_buf):
                leg = vmod.load_policy(json.dumps({"version": 1, "mandatory_ids": ["u"], "expected_scope": "app"}).encode("utf-8"))
            self.assertEqual(leg["format"], "legacy_verify_policy")
            self.assertIsNone(leg["policy_digest"])
            self.assertIn("deprecated legacy verify-policy", err_buf.getvalue())
        finally:
            sys.path.remove(str(KIT / "templates"))

        # 2. Incomplete selection and --scaffold-only rejected before writing plan or target files; omitting --policy at apply fails closed
        work = Path(mkdtemp(prefix="kit-pol-inc-"))
        self.addCleanup(shutil.rmtree, work, ignore_errors=True)
        proj = work / "proj"
        proj.mkdir()
        (proj / "package.json").write_text(json.dumps({"scripts": {"build": "echo b", "test": "echo t"}}), encoding="utf-8")
        (proj / "package-lock.json").write_text("{}", encoding="utf-8")
        pol_path = work / "pol.json"
        pol_path.write_text(
            json.dumps({
                "version": 1,
                "scope": "node-app",
                "owner": "platform",
                "mandatory_checks": [
                    {"id": "node-test", "min_evidence": "junit", "skip_policy": "forbid"},
                    {"id": "node-build", "min_evidence": "command", "skip_policy": "forbid"},
                ],
            }),
            encoding="utf-8",
        )
        bad_plan = work / "incomplete-plan.json"
        res_inc = invoke_kit("plan", proj, "--check", "node-build", "--policy", pol_path, "--plan-out", bad_plan, code=1)
        self.assertIn("missing_mandatory_check:node-test", res_inc.stderr)
        self.assertFalse(bad_plan.exists())
        self.assertFalse((proj / ".agent-harness").exists())

        res_scaf = invoke_kit("plan", proj, "--scaffold-only", "--policy", pol_path, "--plan-out", bad_plan, code=1)
        self.assertIn("missing_mandatory_check:node-test", res_scaf.stderr)
        self.assertFalse(bad_plan.exists())

        # Complete selection succeeds, binds v2 checks.json + policy_digest, and omitting --policy at apply fails closed
        good_plan = work / "good-plan.json"
        invoke_kit("plan", proj, "--check", "node-test", "--check", "node-build", "--policy", pol_path, "--plan-out", good_plan)
        self.assertTrue(good_plan.is_file())
        invoke_kit("apply", proj, "--plan", good_plan, code=1)
        self.assertFalse((proj / ".agent-harness").exists())
        invoke_kit("apply", proj, "--plan", good_plan, "--policy", pol_path)
        installed = json.loads((proj / ".agent-harness/checks.json").read_text(encoding="utf-8"))
        plan_obj = json.loads(good_plan.read_text(encoding="utf-8"))
        self.assertEqual(installed["version"], 2)
        self.assertEqual(installed["scope"], "node-app")
        self.assertEqual(installed["policy_digest"], plan_obj["policy_digest"])
        by_id = {c["id"]: c for c in installed["checks"]}
        self.assertEqual(by_id["node-test"]["kind"], "junit")
        self.assertEqual(by_id["node-test"]["report_path"], "build/junit-node-test.xml")
        self.assertEqual(by_id["node-build"]["kind"], "command")
