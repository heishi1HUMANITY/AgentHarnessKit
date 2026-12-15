import json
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


class MaintenanceTests(unittest.TestCase):
    def _make_dir(self, prefix="kit-maint-"):
        root = Path(mkdtemp(prefix=prefix))
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        return root

    def test_diagnose_clean_outdated_incomplete_conflict_and_current(self):
        # Not installed
        empty = self._make_dir("m-empty-")
        self.assertEqual(json.loads(invoke_kit("diagnose", empty).stdout)["status"], "NOT_INSTALLED")

        # Incomplete
        inc = self._make_dir("m-inc-")
        (inc / ".agent-harness").mkdir()
        (inc / ".agent-harness/checks.json").write_text("{", encoding="utf-8")
        self.assertEqual(json.loads(invoke_kit("diagnose", inc).stdout)["status"], "INCOMPLETE")

        # Manually edited verify.py -> CONFLICT
        conf = self._make_dir("m-conf-")
        (conf / ".agent-harness").mkdir()
        (conf / ".agent-harness/checks.json").write_text('{"version":2,"checks":[]}', encoding="utf-8")
        (conf / ".agent-harness/verify.py").write_text("# custom user verify.py\n", encoding="utf-8")
        self.assertEqual(json.loads(invoke_kit("diagnose", conf).stdout)["status"], "CONFLICT")
        invoke_kit("upgrade-plan", conf)
        plan_dir = self._make_dir("m-cplan-")
        cplan = plan_dir / "cplan.json"
        invoke_kit("upgrade-plan", conf, "--plan-out", cplan)
        invoke_kit("upgrade", conf, "--plan", cplan, "--apply", code=1)

    def test_v010_php_retention_read_only_plan_noop_second_upgrade_and_drift_stop(self):
        proj = self._make_dir("m-v010-")
        (proj / "composer.json").write_text(json.dumps({"require": {"php": "^8.4"}}), encoding="utf-8")
        (proj / "unrelated.txt").write_text("keep me\n", encoding="utf-8")
        (proj / ".agent-harness").mkdir()
        # Simulate v0.1.0 legacy verify.py + manually added PHP command
        (proj / ".agent-harness/verify.py").write_text(
            '"""Run the reviewed local checks. Print one receipt to stdout, progress to stderr."""\n'
            "from pathlib import Path\nHERE = Path(__file__).resolve().parent\ndef load_checks(): pass\n",
            encoding="utf-8",
        )
        (proj / ".agent-harness/checks.json").write_text(
            json.dumps({"version": 1, "checks": [{"id": "php-custom", "argv": ["php", "-l", "app.php"]}]}),
            encoding="utf-8",
        )

        before = {p: p.read_bytes() for p in proj.rglob("*") if p.is_file()}
        diag = json.loads(invoke_kit("diagnose", proj).stdout)
        self.assertEqual(diag["status"], "OUTDATED")
        self.assertEqual(diag["template_status"], "outdated_known")

        plan_dir = self._make_dir("m-plans-")
        uplan_path = plan_dir / "uplan.json"
        invoke_kit("upgrade-plan", proj, "--plan-out", uplan_path)
        self.assertEqual(before, {p: p.read_bytes() for p in proj.rglob("*") if p.is_file()})

        # Plain apply still refuses existing .agent-harness
        normal_plan = plan_dir / "nplan.json"
        invoke_kit("plan", proj, "--scaffold-only", "--plan-out", normal_plan, code=1)

        # Manifest change between upgrade-plan and upgrade stops safely
        (proj / "package.json").write_text('{"scripts":{"test":"ok"}}', encoding="utf-8")
        invoke_kit("upgrade", proj, "--plan", uplan_path, "--apply", code=1)
        (proj / "package.json").unlink()

        # Authorized upgrade retains php-custom and unrelated.txt, upgrades verify.py & checks.json
        up = json.loads(invoke_kit("upgrade", proj, "--plan", uplan_path, "--apply").stdout)
        self.assertEqual(up["status"], "UPGRADED")
        self.assertEqual(up["retained_checks"], ["php-custom"])
        self.assertEqual((proj / "unrelated.txt").read_text(encoding="utf-8"), "keep me\n")
        new_cfg = json.loads((proj / ".agent-harness/checks.json").read_text(encoding="utf-8"))
        self.assertEqual(new_cfg["version"], 2)
        self.assertEqual(new_cfg["checks"][0]["argv"], ["php", "-l", "app.php"])

        # Second upgrade is a no-op (ALREADY_CURRENT)
        diag2 = json.loads(invoke_kit("diagnose", proj).stdout)
        self.assertEqual(diag2["status"], "CURRENT")
        uplan2 = json.loads(invoke_kit("upgrade-plan", proj).stdout)
        self.assertEqual(uplan2["status"], "ALREADY_CURRENT")
        self.assertEqual(uplan2["changes"], {})

    def test_tampered_changes_agents_preservation_policy_drift_and_obsolete_checks(self):
        proj = self._make_dir("m-edge-")
        (proj / "AGENTS.md").write_text("# Custom Team Guide\nDo not overwrite.\n", encoding="utf-8")
        (proj / "billing").mkdir(parents=True)
        (proj / "billing/package.json").write_text('{"name":"billing"}', encoding="utf-8")
        (proj / ".agent-harness").mkdir()
        (proj / ".agent-harness/verify.py").write_text(
            '"""Run the reviewed local checks. Print one receipt to stdout, progress to stderr."""\n'
            "from pathlib import Path\nHERE = Path(__file__).resolve().parent\ndef load_checks(): pass\n",
            encoding="utf-8",
        )
        (proj / ".agent-harness/checks.json").write_text(
            json.dumps({
                "version": 1,
                "checks": [{"id": "legacy", "argv": ["python", "scripts/old.py"]}],
            }),
            encoding="utf-8",
        )
        pol_dir = self._make_dir("m-pol-")
        pol1 = pol_dir / "p1.json"
        pol2 = pol_dir / "p2.json"
        pol1.write_text(json.dumps({"version": 1, "scope": "project", "owner": "team-qa", "mandatory_checks": [{"id": "unit", "min_evidence": "command", "skip_policy": "forbid"}]}), encoding="utf-8")
        pol2.write_text(json.dumps({"version": 1, "scope": "project", "owner": "team-qa", "mandatory_checks": [{"id": "unit", "min_evidence": "junit", "skip_policy": "forbid"}]}), encoding="utf-8")

        diag = json.loads(invoke_kit("diagnose", proj, "--policy", pol1).stdout)
        self.assertEqual(diag["guidance_status"], "present_unreferenced")
        self.assertEqual(diag["obsolete_checks"], ["legacy"])
        self.assertEqual(diag["moved_modules"], ["billing"])

        uplan_path = pol_dir / "uplan.json"
        invoke_kit("upgrade-plan", proj, "--policy", pol1, "--plan-out", uplan_path)

        # Policy drift between upgrade-plan and upgrade fails closed
        invoke_kit("upgrade", proj, "--policy", pol2, "--plan", uplan_path, "--apply", code=1)

        # Tampering with changes without altering plan_digest fails closed
        tampered = json.loads(uplan_path.read_text(encoding="utf-8"))
        tampered["changes"][".agent-harness/verify.py"] = "# malicious tamper\n"
        tampered_path = pol_dir / "tampered.json"
        tampered_path.write_text(json.dumps(tampered), encoding="utf-8")
        invoke_kit("upgrade", proj, "--policy", pol1, "--plan", tampered_path, "--apply", code=1)

        # Valid upgrade preserves customized AGENTS.md
        up = json.loads(invoke_kit("upgrade", proj, "--policy", pol1, "--plan", uplan_path, "--apply").stdout)
        self.assertEqual(up["status"], "UPGRADED")
        self.assertEqual((proj / "AGENTS.md").read_text(encoding="utf-8"), "# Custom Team Guide\nDo not overwrite.\n")

    def test_bundle_only_diagnose_upgrade_conflict_and_gate_bundle_coexistence(self):
        # 1. Bundle-only with pre-existing unreferenced AGENTS.md -> BUNDLE_ONLY with kit/INDEX.md recommendation
        bproj = self._make_dir("m-bundle-only-")
        (bproj / "AGENTS.md").write_text("# Team Guide\nNo harness reference yet.\n", encoding="utf-8")
        invoke_kit("bundle", bproj, "--skill", "verification-gate", "--apply")

        bdiag = json.loads(invoke_kit("diagnose", bproj).stdout)
        self.assertEqual(bdiag["status"], "BUNDLE_ONLY")
        self.assertEqual(bdiag["adoption_mode"], "bundle_only")
        self.assertEqual(bdiag["bundle_status"], "valid")
        self.assertEqual(bdiag["bundle_skills"], ["verification-gate"])
        self.assertEqual(bdiag["guidance_status"], "present_unreferenced")
        self.assertTrue(any(".agent-harness/kit/INDEX.md" in rec for rec in bdiag["recommendations"]))
        self.assertFalse(any("verify.py in AGENTS.md" in rec for rec in bdiag["recommendations"]))

        uerr = invoke_kit("upgrade-plan", bproj, code=1)
        self.assertIn("BUNDLE_ONLY", uerr.stderr)

        # Unknown entry alongside bundle -> INCOMPLETE
        (bproj / ".agent-harness/extra.txt").write_text("stray\n", encoding="utf-8")
        self.assertEqual(json.loads(invoke_kit("diagnose", bproj).stdout)["status"], "INCOMPLETE")
        (bproj / ".agent-harness/extra.txt").unlink()

        # Corrupt bundle alone -> INCOMPLETE
        orig_manifest = (bproj / ".agent-harness/kit/manifest.json").read_bytes()
        (bproj / ".agent-harness/kit/manifest.json").write_text("{", encoding="utf-8")
        corrupt_diag = json.loads(invoke_kit("diagnose", bproj).stdout)
        self.assertEqual(corrupt_diag["status"], "INCOMPLETE")
        self.assertEqual(corrupt_diag["bundle_status"], "invalid")
        (bproj / ".agent-harness/kit/manifest.json").write_bytes(orig_manifest)

        # 2. Gate + bundle coexistence through diagnose -> upgrade-plan -> upgrade -> ALREADY_CURRENT
        proj = self._make_dir("m-coexist-")
        (proj / "pyproject.toml").write_text("[project]\nname='coexist'\n", encoding="utf-8")
        (proj / "tests").mkdir()
        (proj / "tests/test_x.py").write_text("", encoding="utf-8")
        out_dir = self._make_dir("m-coexist-out-")
        plan_path = out_dir / "plan.json"
        uplan_path = out_dir / "uplan.json"
        invoke_kit("plan", proj, "--check", "pytest", "--plan-out", plan_path)
        invoke_kit("apply", proj, "--plan", plan_path)
        invoke_kit("bundle", proj, "--skill", "verification-gate", "--apply")

        d_fresh = json.loads(invoke_kit("diagnose", proj).stdout)
        self.assertEqual(d_fresh["status"], "CURRENT")
        self.assertEqual(d_fresh["config_version"], 2)
        self.assertEqual(d_fresh["adoption_mode"], "gate_and_bundle")
        self.assertEqual(d_fresh["bundle_status"], "valid")
        self.assertEqual(json.loads(invoke_kit("upgrade-plan", proj).stdout)["status"], "ALREADY_CURRENT")

        # Seed a legacy v1 checks.json to exercise v1 -> v2 upgrade and drift rejection alongside bundle
        (proj / ".agent-harness/checks.json").write_text(
            json.dumps({"version": 1, "checks": [{"id": "pytest", "argv": ["{python}", "-m", "pytest"]}]}, indent=2) + "\n",
            encoding="utf-8",
        )
        d1 = json.loads(invoke_kit("diagnose", proj).stdout)
        self.assertEqual(d1["status"], "OUTDATED")
        self.assertEqual(d1["adoption_mode"], "gate_and_bundle")
        self.assertEqual(d1["bundle_status"], "valid")

        invoke_kit("upgrade-plan", proj, "--plan-out", uplan_path)
        # Corrupting bundle between upgrade-plan and upgrade fails closed on drift
        saved_manifest = (proj / ".agent-harness/kit/manifest.json").read_bytes()
        (proj / ".agent-harness/kit/manifest.json").write_text("{broken", encoding="utf-8")
        invoke_kit("upgrade", proj, "--plan", uplan_path, "--apply", code=1)
        (proj / ".agent-harness/kit/manifest.json").write_bytes(saved_manifest)

        up = json.loads(invoke_kit("upgrade", proj, "--plan", uplan_path, "--apply").stdout)
        self.assertEqual(up["status"], "UPGRADED")
        d2 = json.loads(invoke_kit("diagnose", proj).stdout)
        self.assertEqual(d2["status"], "CURRENT")
        self.assertEqual(d2["adoption_mode"], "gate_and_bundle")
        self.assertEqual(json.loads(invoke_kit("upgrade-plan", proj).stdout)["status"], "ALREADY_CURRENT")

        # 3. Valid v2 gate + invalid bundle -> CONFLICT across diagnose, upgrade-plan, and upgrade --apply
        (proj / ".agent-harness/kit/manifest.json").write_text("{broken", encoding="utf-8")
        d3 = json.loads(invoke_kit("diagnose", proj).stdout)
        self.assertEqual(d3["status"], "CONFLICT")
        self.assertEqual(d3["adoption_mode"], "gate_with_invalid_bundle")
        self.assertEqual(d3["bundle_status"], "invalid")

        cplan_path = out_dir / "cplan.json"
        cplan = json.loads(invoke_kit("upgrade-plan", proj, "--plan-out", cplan_path).stdout)
        self.assertEqual(cplan["status"], "CONFLICT")
        self.assertEqual(cplan["conflicts"], [".agent-harness/kit"])

        cup = json.loads(invoke_kit("upgrade", proj, "--plan", cplan_path, "--apply", code=1).stdout)
        self.assertEqual(cup["status"], "CONFLICT")
        self.assertFalse(cup["mutated"])

    def test_standalone_gate_migration_binds_scope_and_policy_digest_and_verifies(self):
        proj = self._make_dir("m-migrate-")
        (proj / "AGENTS.md").write_text("# Team Guide\nSee .agent-harness/verify.py\n", encoding="utf-8")
        (proj / ".agent-harness").mkdir()
        (proj / ".agent-harness/verify.py").write_text(
            '"""Run the reviewed local checks. Print one receipt to stdout, progress to stderr."""\n'
            "from pathlib import Path\nHERE = Path(__file__).resolve().parent\ndef load_checks(): pass\n",
            encoding="utf-8",
        )
        (proj / ".agent-harness/checks.json").write_text(
            json.dumps({
                "version": 1,
                "checks": [
                    {"id": "unit", "argv": ["{python}", "-c", "print('unit ok')"]},
                    {"id": "build", "argv": ["{python}", "-c", "print('build ok')"]},
                ],
            }),
            encoding="utf-8",
        )

        out = self._make_dir("m-migrate-out-")
        pol_path = out / "team-policy.json"
        pol_path.write_text(
            json.dumps({
                "version": 1,
                "scope": "migrated-service",
                "owner": "platform",
                "review_required": False,
                "mandatory_checks": [
                    {"id": "unit", "min_evidence": "command", "skip_policy": "forbid"},
                    {"id": "build", "min_evidence": "command", "skip_policy": "forbid"},
                ],
            }),
            encoding="utf-8",
        )

        # Before migration: diagnose flags outdated template + unbound scope/policy_digest
        diag1 = json.loads(invoke_kit("diagnose", proj, "--policy", pol_path).stdout)
        self.assertEqual(diag1["status"], "OUTDATED")
        self.assertTrue(any("scope_mismatch" in i for i in diag1["issues"]))
        self.assertTrue(any("applied_policy_digest_mismatch" in i for i in diag1["issues"]))

        uplan_path = out / "uplan.json"
        uplan = json.loads(invoke_kit("upgrade-plan", proj, "--policy", pol_path, "--plan-out", uplan_path).stdout)
        self.assertEqual(uplan["status"], "UPGRADE_PLANNED")
        self.assertIn(".agent-harness/verify.py", uplan["changes"])
        self.assertIn(".agent-harness/checks.json", uplan["changes"])

        up = json.loads(invoke_kit("upgrade", proj, "--policy", pol_path, "--plan", uplan_path, "--apply").stdout)
        self.assertEqual(up["status"], "UPGRADED")
        self.assertEqual(up["retained_checks"], ["unit", "build"])

        migrated_cfg = json.loads((proj / ".agent-harness/checks.json").read_text(encoding="utf-8"))
        self.assertEqual(migrated_cfg["version"], 2)
        self.assertEqual(migrated_cfg["scope"], "migrated-service")
        self.assertEqual(migrated_cfg["policy_digest"], uplan["policy_digest"])
        self.assertEqual(migrated_cfg["checks"][0]["argv"], ["{python}", "-c", "print('unit ok')"])

        # After migration: CURRENT and ALREADY_CURRENT, and upgraded verify.py --policy passes with matching policy_digest
        diag2 = json.loads(invoke_kit("diagnose", proj, "--policy", pol_path).stdout)
        self.assertEqual(diag2["status"], "CURRENT")
        uplan2 = json.loads(invoke_kit("upgrade-plan", proj, "--policy", pol_path).stdout)
        self.assertEqual(uplan2["status"], "ALREADY_CURRENT")

        vproc = subprocess.run(
            [sys.executable, "-X", "utf8", str(proj / ".agent-harness/verify.py"), "--policy", str(pol_path)],
            cwd=str(proj),
            capture_output=True,
            encoding="utf-8",
            errors="replace",
        )
        self.assertEqual(vproc.returncode, 0, (vproc.stdout, vproc.stderr))
        rec = json.loads(vproc.stdout)
        self.assertEqual(rec["status"], "PASS")
        self.assertEqual(rec["policy_digest"], uplan["policy_digest"])
        rec_path = out / "rec.json"
        rec_path.write_text(vproc.stdout, encoding="utf-8")
        st = json.loads(invoke_kit("status", proj, "--policy", pol_path, "--receipt", rec_path).stdout)
        self.assertEqual(st["state"], "READY")
        self.assertEqual(st["invalidation_reasons"], [])
