import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
from tempfile import mkdtemp
import unittest
import zipfile

from tools.conformance import (
    execution_environment_report,
    generate_model_scenarios,
    validate_trace_against_model,
)

KIT = Path(__file__).resolve().parents[1]


def _rmtree_readonly(path):
    def _onerr(func, p, _exc):
        os.chmod(p, stat.S_IWRITE)
        func(p)

    shutil.rmtree(path, onerror=_onerr)


def _run_py(script, *args, cwd=None, env=None, code=0):
    proc = subprocess.run(
        [sys.executable, "-X", "utf8", str(script), *map(str, args)],
        cwd=str(cwd) if cwd else None,
        env=env,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
    )
    if code is not None and proc.returncode != code:
        raise AssertionError((proc.returncode, proc.stdout, proc.stderr))
    return proc


class ConformanceTests(unittest.TestCase):
    def _make_dir(self, prefix="kit-conf-"):
        root = Path(mkdtemp(prefix=prefix))
        self.addCleanup(_rmtree_readonly, root)
        return root

    def _make_python_project(self, name="conf-py-"):
        proj = self._make_dir(name)
        (proj / "pyproject.toml").write_text("[project]\nname='sample'\n", encoding="utf-8")
        (proj / "tests").mkdir()
        (proj / "tests/test_ok.py").write_text(
            "import unittest\nclass Ok(unittest.TestCase):\n    def test_ok(self): self.assertTrue(True)\n",
            encoding="utf-8",
        )
        (proj / "pytest.py").write_text(
            "import sys, unittest\n"
            "res = unittest.TextTestRunner(verbosity=1).run(unittest.defaultTestLoader.discover('tests'))\n"
            "sys.exit(0 if res.wasSuccessful() else 1)\n",
            encoding="utf-8",
        )
        return proj

    def test_bidirectional_model_trace_and_cli_conformance(self):
        for scenario in generate_model_scenarios():
            proj = self._make_python_project()
            outside = self._make_dir("conf-out-")
            plan_path = outside / "plan.json"
            receipt_path = outside / "receipt.json"
            approval_path = outside / "approval.json"
            kit_py = KIT / "tools/kit.py"

            trace = [{"action": "init", "state": json.loads(_run_py(kit_py, "status", proj).stdout)["state"]}]

            for action in scenario["actions"]:
                if action == "assess":
                    _run_py(kit_py, "assess", proj)
                    st = json.loads(_run_py(kit_py, "status", proj).stdout)["state"]
                elif action == "plan":
                    if scenario["scaffold_only"]:
                        _run_py(kit_py, "plan", proj, "--scaffold-only", "--plan-out", plan_path)
                    else:
                        _run_py(kit_py, "plan", proj, "--check", "pytest", "--plan-out", plan_path)
                    st = json.loads(_run_py(kit_py, "status", proj, "--plan", plan_path).stdout)["state"]
                elif action == "apply":
                    _run_py(kit_py, "apply", proj, "--plan", plan_path)
                    st = json.loads(_run_py(kit_py, "status", proj, "--plan", plan_path).stdout)["state"]
                elif action == "verify_pass":
                    env = dict(os.environ, PYTHONPATH=str(proj))
                    vproc = _run_py(proj / ".agent-harness/verify.py", env=env)
                    receipt_path.write_text(vproc.stdout, encoding="utf-8")
                    args = ["status", proj, "--plan", plan_path, "--receipt", receipt_path]
                    if scenario["require_approval"]:
                        args.append("--require-approval")
                    st = json.loads(_run_py(kit_py, *args).stdout)["state"]
                elif action == "approve":
                    pre_st = json.loads(
                        _run_py(
                            kit_py,
                            "status",
                            proj,
                            "--plan",
                            plan_path,
                            "--receipt",
                            receipt_path,
                            "--require-approval",
                        ).stdout
                    )
                    rec_obj = json.loads(receipt_path.read_text(encoding="utf-8"))
                    approval_path.write_text(
                        json.dumps({
                            "approved": True,
                            "plan_digest": pre_st["plan_digest"],
                            "receipt_run_id": rec_obj["run"],
                        }),
                        encoding="utf-8",
                    )
                    st = json.loads(
                        _run_py(
                            kit_py,
                            "status",
                            proj,
                            "--plan",
                            plan_path,
                            "--receipt",
                            receipt_path,
                            "--approval",
                            approval_path,
                            "--require-approval",
                        ).stdout
                    )["state"]
                elif action == "corrupt_install":
                    (proj / ".agent-harness/verify.py").unlink()
                    st = json.loads(_run_py(kit_py, "status", proj, "--plan", plan_path).stdout)["state"]
                elif action == "recover":
                    _run_py(kit_py, "recover", proj, "--plan", plan_path, "--apply")
                    st = json.loads(_run_py(kit_py, "status", proj).stdout)["state"]
                else:
                    raise AssertionError(f"Unhandled action {action}")
                trace.append({"action": action, "state": st})

            res = validate_trace_against_model(
                trace,
                scaffold_only=scenario["scaffold_only"],
                require_approval=scenario["require_approval"],
            )
            self.assertEqual(res["status"], "CONFORMANT")
            self.assertEqual(res["final_state"], scenario["expected_final"])

    def test_isolated_fault_trials_with_specific_detectors_and_controls(self):
        kit_py = KIT / "tools/kit.py"

        # 1. Changed plan vs valid neighboring plan
        proj1 = self._make_python_project("f-plan-")
        out1 = self._make_dir("f-plan-out-")
        p1 = out1 / "plan.json"
        _run_py(kit_py, "plan", proj1, "--check", "pytest", "--plan-out", p1)
        (proj1 / "pyproject.toml").write_text("[project]\nname='changed'\n", encoding="utf-8")
        bad_apply = _run_py(kit_py, "apply", proj1, "--plan", p1, code=1)
        self.assertIn("changed since the plan was created", bad_apply.stderr)

        proj1_ok = self._make_python_project("f-plan-ok-")
        p1_ok = out1 / "plan_ok.json"
        _run_py(kit_py, "plan", proj1_ok, "--check", "pytest", "--plan-out", p1_ok)
        _run_py(kit_py, "apply", proj1_ok, "--plan", p1_ok, code=0)

        # 2. Wrong roots (kit copy / home / fs root) vs valid temp root
        nested_kit = self._make_dir("f-nested-")
        (nested_kit / "tools").mkdir()
        (nested_kit / "tools/kit.py").write_text("# fake kit\n", encoding="utf-8")
        (nested_kit / "templates").mkdir()
        (nested_kit / "templates/verify.py").write_text("# fake tpl\n", encoding="utf-8")
        (nested_kit / "skills/harness-bootstrap").mkdir(parents=True)
        (nested_kit / "skills/harness-bootstrap/SKILL.md").write_text("# fake skill\n", encoding="utf-8")
        bad_root = _run_py(kit_py, "plan", nested_kit, "--scaffold-only", code=1)
        self.assertIn("outside any AgentHarnessKit copy", bad_root.stderr)

        # 3. Missing mandatory evidence + 4. False PASS (zero-test JUnit XML)
        proj3 = self._make_dir("f-ev-")
        out3 = self._make_dir("f-ev-out-")
        p3 = out3 / "plan.json"
        _run_py(kit_py, "plan", proj3, "--scaffold-only", "--plan-out", p3)
        _run_py(kit_py, "apply", proj3, "--plan", p3)
        (proj3 / "zero.xml").write_text('<testsuite tests="0" failures="0" errors="0" skipped="0"/>', encoding="utf-8")
        (proj3 / "ok.xml").write_text(
            '<testsuite tests="1" failures="0" errors="0" skipped="0"><testcase classname="T" name="t1"/></testsuite>',
            encoding="utf-8",
        )
        pol_path = out3 / "pol.json"
        pol_path.write_text(json.dumps({"version": 1, "mandatory_ids": ["unit", "lint"]}), encoding="utf-8")
        (proj3 / ".agent-harness/checks.json").write_text(
            json.dumps({
                "version": 2,
                "checks": [{"id": "unit", "kind": "junit", "report_path": "zero.xml", "argv": [sys.executable, "-c", "pass"]}],
            }),
            encoding="utf-8",
        )
        v_bad = _run_py(proj3 / ".agent-harness/verify.py", "--policy", pol_path, code=1)
        rec_bad = json.loads(v_bad.stdout)
        self.assertEqual(rec_bad["status"], "FAIL")
        self.assertEqual(rec_bad["missing_mandatory_ids"], ["lint", "unit"])

        # Neighboring valid JUnit (written fresh during check execution) + complete mandatory checks -> PASS
        xml_writer = (
            "from pathlib import Path; "
            "Path('ok.xml').write_text('<testsuite tests=\"1\" failures=\"0\" errors=\"0\" skipped=\"0\">"
            "<testcase classname=\"T\" name=\"t1\"/></testsuite>', encoding='utf-8')"
        )
        (proj3 / ".agent-harness/checks.json").write_text(
            json.dumps({
                "version": 2,
                "checks": [
                    {"id": "unit", "kind": "junit", "report_path": "ok.xml", "argv": [sys.executable, "-c", xml_writer]},
                    {"id": "lint", "argv": [sys.executable, "-c", "pass"]},
                ],
            }),
            encoding="utf-8",
        )
        v_ok = _run_py(proj3 / ".agent-harness/verify.py", "--policy", pol_path, code=0)
        rec_ok = json.loads(v_ok.stdout)
        self.assertEqual(rec_ok["status"], "PASS")
        rec_ok_path = out3 / "rec_ok.json"
        rec_ok_path.write_text(v_ok.stdout, encoding="utf-8")

        # 5. Lost / stale approval vs matching approval
        stale_app = out3 / "stale_app.json"
        stale_app.write_text(json.dumps({"approved": True, "plan_digest": "0" * 64}), encoding="utf-8")
        st_bad = json.loads(
            _run_py(kit_py, "status", proj3, "--plan", p3, "--receipt", rec_ok_path, "--approval", stale_app, "--require-approval").stdout
        )
        self.assertNotEqual(st_bad["state"], "READY")
        self.assertIn("stale_approval_plan_mismatch", st_bad["invalidation_reasons"])

        # 6. Damaged templates -> incomplete / conflict detected
        (proj3 / ".agent-harness/verify.py").write_text("# damaged\n", encoding="utf-8")
        diag = json.loads(_run_py(kit_py, "diagnose", proj3).stdout)
        self.assertEqual(diag["status"], "CONFLICT")

    def test_clean_archive_unpack_end_to_end_new_existing_and_laravel(self):
        # Build clean archive of tracked kit directories into isolated temp dir
        archive_dir = self._make_dir("conf-arch-")
        zip_path = archive_dir / "kit-clean.zip"
        with zipfile.ZipFile(zip_path, "w") as zf:
            for root_name in ("AGENTS.md", "README.md"):
                p = KIT / root_name
                if p.is_file():
                    zf.write(p, root_name)
            for folder in ("tools", "templates", "schemas", "skills", "patterns", "examples", "docs"):
                for file in (KIT / folder).rglob("*"):
                    if file.is_file() and "__pycache__" not in file.parts:
                        zf.write(file, file.relative_to(KIT).as_posix())

        unpacked = self._make_dir("conf-unpacked-")
        with zipfile.ZipFile(zip_path, "r") as zf:
            zf.extractall(unpacked)
        kit_py = unpacked / "tools/kit.py"

        # 1. Existing app with AGENTS.md + CI workflow preserved
        exist_app = self._make_dir("conf-exist-")
        (exist_app / "AGENTS.md").write_text("# Keep Me\n", encoding="utf-8")
        (exist_app / ".github/workflows").mkdir(parents=True)
        (exist_app / ".github/workflows/ci.yml").write_text("name: CI\njobs:\n  build:\n    runs-on: ubuntu-latest\n", encoding="utf-8")
        ci_prop = json.loads(_run_py(kit_py, "ci-propose", exist_app).stdout)
        self.assertEqual(ci_prop["preserved_jobs"], ["build"])

        # 2. Synthetic Laravel app: assess -> plan -> apply -> bundle -> diagnose -> upgrade -> recover
        laravel = self._make_dir("conf-laravel-")
        (laravel / "composer.json").write_text(json.dumps({"require": {"php": "^8.4", "laravel/framework": "^11.0"}}), encoding="utf-8")
        (laravel / "phpunit.xml").write_text("<phpunit/>", encoding="utf-8")
        inv = json.loads(_run_py(kit_py, "assess", laravel).stdout)
        self.assertIn("PHP", inv["stacks"])

        out_dir = self._make_dir("conf-lout-")
        lplan = out_dir / "lplan.json"
        first_check = next(iter(inv["candidates"]))
        _run_py(kit_py, "plan", laravel, "--check", first_check, "--plan-out", lplan)
        _run_py(kit_py, "apply", laravel, "--plan", lplan)
        bundle = json.loads(_run_py(kit_py, "bundle", laravel, "--skill", "verification-gate", "--apply").stdout)
        self.assertEqual(bundle["status"], "APPLIED")
        self.assertEqual(json.loads(_run_py(kit_py, "diagnose", laravel).stdout)["status"], "CURRENT")
        self.assertEqual(json.loads(_run_py(kit_py, "upgrade-plan", laravel).stdout)["status"], "ALREADY_CURRENT")
        # Seed legacy v1 checks.json to exercise v1 -> v2 upgrade and recover preservation
        (laravel / ".agent-harness/checks.json").write_text(
            json.dumps({"version": 1, "checks": [{"id": first_check, "argv": inv["candidates"][first_check]}]}, indent=2) + "\n",
            encoding="utf-8",
        )
        self.assertEqual(json.loads(_run_py(kit_py, "diagnose", laravel).stdout)["status"], "OUTDATED")
        uplan = out_dir / "luplan.json"
        _run_py(kit_py, "upgrade-plan", laravel, "--plan-out", uplan)
        self.assertEqual(json.loads(_run_py(kit_py, "upgrade", laravel, "--plan", uplan, "--apply").stdout)["status"], "UPGRADED")
        self.assertEqual(json.loads(_run_py(kit_py, "diagnose", laravel).stdout)["status"], "CURRENT")
        self.assertEqual(json.loads(_run_py(kit_py, "upgrade-plan", laravel).stdout)["status"], "ALREADY_CURRENT")
        _run_py(kit_py, "recover", laravel, "--plan", lplan, "--apply")
        self.assertFalse((laravel / ".agent-harness/verify.py").exists())
        self.assertTrue((laravel / ".agent-harness/checks.json").exists())

        # 3. Review packet check on unpacked repo (init disposable git repo so no main branch assumption)
        git_repo = self._make_dir("conf-git-")
        (git_repo / "app.txt").write_text("v1\n", encoding="utf-8")
        for gargs in (
            ["git", "init"],
            ["git", "config", "user.name", "Test"],
            ["git", "config", "user.email", "test@localhost"],
            ["git", "add", "app.txt"],
            ["git", "commit", "-m", "init"],
        ):
            subprocess.run(gargs, cwd=git_repo, check=True, capture_output=True)
        (git_repo / "app.txt").write_text("v2\n", encoding="utf-8")
        pkt_path = out_dir / "clean-pkt.json"
        _run_py(
            unpacked / "tools/ticket_flow.py",
            "packet",
            "--repo-root",
            git_repo,
            "--issue",
            "14",
            "--base",
            "HEAD",
            "--kind",
            "implementation",
            "--criteria",
            "clean archive packet check",
            "--out",
            pkt_path,
        )
        pcheck = json.loads(
            _run_py(unpacked / "tools/ticket_flow.py", "packet-check", "--repo-root", git_repo, "--packet", pkt_path).stdout
        )
        self.assertTrue(pcheck["fresh"])

        env_rep = execution_environment_report(has_php=False, has_composer=False)
        self.assertEqual(env_rep["live_php_composer_binary"], "UNEXECUTED_HOST_DEPENDENCY_ABSENT")
        self.assertEqual(env_rep["synthetic_laravel_gate"], "EXECUTED_SYNTHETIC")
