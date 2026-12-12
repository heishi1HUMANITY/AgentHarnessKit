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
