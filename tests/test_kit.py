import json
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from examples.check_boundary import forbidden_path
from tools.kit import (
    _classify_node_test_script,
    _resolve_planned_checks,
    compute_plan_digest,
    inspect_root,
)

KIT = Path(__file__).resolve().parents[1]


def invoke(*args, code=0):
    result = subprocess.run([sys.executable, "-X", "utf8", *map(str, args)],
                            capture_output=True, encoding="utf-8", errors="replace")
    if result.returncode != code:
        raise AssertionError((result.returncode, result.stdout, result.stderr))
    return result


class Project(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory(prefix="kit test ")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.gate = self.root / ".agent-harness"
        self.config = self.gate / "checks.json"

    def cli(self, action, *args, code=0):
        return invoke(KIT / "tools/kit.py", action, self.root, *args, code=code)

    def fixture(self, name, body=""):
        path = self.root / name
        path.parent.mkdir(exist_ok=True, parents=True)
        path.write_text(body, encoding="utf-8")

    def apply_via_plan(self, *plan_args, code=0):
        plan_dir = Path(TemporaryDirectory(prefix="kit-plan-").name)
        self.addCleanup(lambda: plan_dir.exists() and __import__("shutil").rmtree(plan_dir, ignore_errors=True))
        plan_path = plan_dir / "plan.json"
        self.cli("plan", *plan_args, "--plan-out", plan_path)
        return self.cli("apply", "--plan", plan_path, code=code)

    def test_inventory_preserves_files_and_hides_script_contents(self):
        self.fixture("package.json", json.dumps({"scripts": {"test": "echo PRIVATE > ran"}}))
        self.fixture("pnpm-lock.yaml")
        self.fixture("android/build.gradle.kts")
        self.fixture("AGENTS.md", "team rules")
        def contents():
            return {p: p.read_bytes() for p in self.root.rglob("*") if p.is_file()}
        before = contents()
        assessment = self.cli("assess").stdout
        self.assertNotIn("PRIVATE", assessment)
        data = json.loads(assessment)
        self.assertEqual(data["nested"], {"android": ["JVM / Gradle"]})
        self.assertEqual(data["candidates"]["node-test"], ["pnpm", "run", "test"])
        plan_dir = Path(TemporaryDirectory(prefix="kit-plan-").name)
        self.addCleanup(lambda: plan_dir.exists() and __import__("shutil").rmtree(plan_dir, ignore_errors=True))
        plan_path = plan_dir / "plan.json"
        plan = self.cli("plan", "--check", "node-test", "--plan-out", plan_path).stdout
        self.assertIn("+++ .agent-harness/checks.json", plan)
        self.assertNotIn("+++ AGENTS.md", plan)
        self.assertEqual(before, contents())
        self.cli("apply", "--plan", plan_path)
        self.assertEqual((self.root / "AGENTS.md").read_bytes(), b"team rules")
        self.assertFalse((self.root / "ran").exists())
        self.assertEqual(json.loads(self.config.read_bytes())["checks"][0]["argv"],
                         ["pnpm", "run", "test"])

    def test_empty_target_and_repeated_apply(self):
        self.assertEqual(json.loads(self.cli("assess").stdout)["mode"], "empty")
        plan_dir = Path(TemporaryDirectory(prefix="kit-plan-").name)
        self.addCleanup(lambda: plan_dir.exists() and __import__("shutil").rmtree(plan_dir, ignore_errors=True))
        plan_path = plan_dir / "plan.json"
        self.cli("plan", "--scaffold-only", "--plan-out", plan_path)
        self.cli("apply", "--plan", plan_path)
        self.assertTrue((self.root / "AGENTS.md").is_file())
        self.assertEqual(self.receipt(2)["status"], "NOT_RUN")
        self.config.write_bytes(b"team data")
        self.cli("apply", "--plan", plan_path, code=1)
        self.assertEqual(self.config.read_bytes(), b"team data")

    def test_reject_unknown_or_repeated_checks_before_writing(self):
        self.fixture("Cargo.toml")
        self.cli("plan", "--check", "made-up", code=1)
        self.cli("plan", "--check", "rust-test", "--check", "rust-test", code=1)
        self.assertEqual([p.name for p in self.root.iterdir()], ["Cargo.toml"])

    def test_path_collision(self):
        self.fixture(".agent-harness", "original")
        self.cli("plan", "--scaffold-only", code=1)
        self.assertEqual(self.gate.read_bytes(), b"original")
        self.assertFalse((self.root / "AGENTS.md").exists())

    def test_bundle_only_coexistence_and_checks_json_collision_rejection(self):
        self.fixture("pyproject.toml", "[project]\nname='demo'\n")
        self.fixture("tests/test_a.py", "")
        self.cli("bundle", "--skill", "verification-gate", "--apply")
        agents_before = (self.root / "AGENTS.md").read_bytes()

        tmp_plan_dir = TemporaryDirectory(prefix="kit-coexist-plan-")
        self.addCleanup(tmp_plan_dir.cleanup)
        plan_path = Path(tmp_plan_dir.name) / "plan.json"
        plan_out = self.cli("plan", "--check", "pytest", "--plan-out", plan_path).stdout
        self.assertIn("Existing .agent-harness/kit skill bundle preserved.", plan_out)
        plan_obj = json.loads(plan_path.read_text(encoding="utf-8"))
        self.assertEqual(plan_obj["preserved_paths"], [".agent-harness/kit", "AGENTS.md"])

        apply_out = self.cli("apply", "--plan", plan_path).stdout
        self.assertIn("Existing .agent-harness/kit skill bundle preserved.", apply_out)
        self.assertEqual((self.root / "AGENTS.md").read_bytes(), agents_before)
        self.assertTrue((self.gate / "checks.json").is_file())
        self.assertTrue((self.gate / "verify.py").is_file())
        self.assertTrue((self.gate / "kit/INDEX.md").is_file())

        # Genuine .agent-harness/checks.json collision (with bundle present) is refused without overwriting
        self.config.write_bytes(b"team checks")
        self.cli("plan", "--check", "pytest", code=1)
        self.cli("apply", "--plan", plan_path, code=1)
        self.assertEqual(self.config.read_bytes(), b"team checks")

    def test_discovery_and_ambiguous_inputs(self):
        for file in ["Cargo.toml", "Cargo.lock", "tests/test_a.py", "pyproject.toml",
                     "go.mod", "app.sln", "pom.xml", "mvnw", "gradlew", "build.gradle"]:
            self.fixture(file)
        self.fixture("package.json", "{")
        self.assertIn("Review package.json", " ".join(inspect_root(self.root)["notes"]))
        self.fixture("package.json", '{"scripts":{"test":"run"}}')
        self.fixture("yarn.lock")
        self.fixture("package-lock.json")
        data = inspect_root(self.root)
        checks = data["candidates"]
        self.assertEqual(set(checks), {"rust-test", "pytest", "go-test", "dotnet-test",
                                      "maven-test", "gradle-test"})
        self.assertIn("--locked", checks["rust-test"])
        self.assertEqual(checks["maven-test"][0], "mvnw")
        self.assertIn("Multiple Node", " ".join(data["notes"]))

    def configure(self, *commands):
        checks = [{"id": f"check-{i}", "argv": cmd} for i, cmd in enumerate(commands)]
        self.config.write_text(json.dumps({"version": 1, "checks": checks}), encoding="utf-8")

    def receipt(self, code):
        return json.loads(invoke(self.gate / "verify.py", code=code).stdout)

    def test_fresh_outcomes_do_not_leak_check_output(self):
        self.apply_via_plan("--scaffold-only")
        good = ["{python}", "-c", "print('private fixture')"]
        self.configure(good)
        first = self.receipt(0)
        self.assertEqual(first["status"], "PASS")
        self.assertNotIn("private fixture", json.dumps(first))
        self.configure(good, ["definitely-not-an-installed-tool"])
        second = self.receipt(2)
        self.assertEqual(second["status"], "PARTIAL")
        self.assertEqual(second["results"][1]["status"], "NOT_RUN")
        self.assertEqual(second["results"][1]["tool"], "definitely-not-an-installed-tool")
        self.assertNotEqual(first["run"], second["run"])
        self.assertNotEqual(first["config_sha256"], second["config_sha256"])
        self.configure(["{python}", "-c", "raise SystemExit(7)"], good)
        last = self.receipt(1)
        self.assertEqual(last["status"], "FAIL")
        self.assertEqual([row["exit"] for row in last["results"]], [7, 0])

    def test_changed_config_invalidates_success(self):
        self.apply_via_plan("--scaffold-only")
        self.configure(["{python}", "-c", "open('.agent-harness/checks.json', 'w').close()"])
        self.assertEqual(self.receipt(2)["status"], "PARTIAL")

    def test_invalid_config_never_partially_executes(self):
        self.apply_via_plan("--scaffold-only")
        cmd = {"id": "one", "argv": ["{python}", "-c", "open('ran','w').close()"]}
        for bad in [cmd, {"id": "two", "argv": []}, dict(cmd, id="two", skip=True)]:
            self.config.write_text(json.dumps({"version": 1, "checks": [cmd, bad]}))
            self.assertEqual(self.receipt(2)["status"], "NOT_RUN")
        self.assertFalse((self.root / "ran").exists())
        self.config.write_bytes(b'{"version":1,"checks":[],"checks":[{"id":"x","argv":["git","--version"]}]}')
        self.assertEqual(self.receipt(2)["status"], "NOT_RUN")
        self.config.write_bytes(b"{")
        self.assertEqual(self.receipt(2)["status"], "NOT_RUN")
        self.config.unlink()
        self.assertEqual(self.receipt(2)["status"], "NOT_RUN")

    def test_evidence_aware_plan_setup_reporting_zero_leak_v1_safety_and_tamper_rejection(self):
        # 1. _classify_node_test_script handles env vars, space-separated flags, and standard runners without leaking
        self.assertEqual(_classify_node_test_script("NODE_ENV=test node --test --test-reporter=spec")["reporter"], "node_spec")
        self.assertEqual(_classify_node_test_script("cross-env CI=1 node --test --test-reporter tap")["reporter"], "node_tap")
        self.assertEqual(_classify_node_test_script("node --test")["reporter"], "node_test_default")
        self.assertEqual(_classify_node_test_script("node --test --test-reporter=dot")["reporter"], "node_unsupported_reporter")
        self.assertEqual(_classify_node_test_script("node --test --test-reporter=junit")["reporter"], "node_junit")
        self.assertEqual(_classify_node_test_script("jest --ci")["reporter"], "jest_vitest")
        self.assertEqual(_classify_node_test_script("vitest run")["reporter"], "jest_vitest")
        self.assertEqual(_classify_node_test_script("mocha tests/")["reporter"], "mocha")
        self.assertEqual(_classify_node_test_script("echo SECRET_TOKEN_123")["reporter"], "unrecognized")

        # 2. Missing runner setup reported explicitly for unrecognized Node & PHP scripts with zero secret leakage
        self.fixture(
            "package.json",
            json.dumps({"scripts": {"test": "echo SECRET_NODE_TOKEN", "build": "echo ok"}}),
        )
        self.fixture("package-lock.json", "{}")
        self.fixture(
            "composer.json",
            json.dumps({
                "require": {"laravel/framework": "^11.0"},
                "scripts": {"test": "echo SECRET_PHP_TOKEN"},
            }),
        )
        self.fixture("artisan", "#!/usr/bin/env php\n")
        self.fixture("bootstrap/app.php", "<?php\n")

        assess_out = self.cli("assess").stdout
        self.assertNotIn("SECRET_NODE_TOKEN", assess_out)
        self.assertNotIn("SECRET_PHP_TOKEN", assess_out)

        plan_dir = TemporaryDirectory(prefix="kit-ev-plan-")
        self.addCleanup(plan_dir.cleanup)
        plan_path = Path(plan_dir.name) / "plan.json"
        plan_out = self.cli(
            "plan", "--check", "node-test", "--check", "node-build", "--check", "composer-test",
            "--plan-out", plan_path,
        ).stdout
        plan_raw = plan_path.read_text(encoding="utf-8")
        self.assertNotIn("SECRET_NODE_TOKEN", plan_out)
        self.assertNotIn("SECRET_PHP_TOKEN", plan_out)
        self.assertNotIn("SECRET_NODE_TOKEN", plan_raw)
        self.assertNotIn("SECRET_PHP_TOKEN", plan_raw)
        self.assertIn("Planned checks (3):", plan_out)
        self.assertIn("require_executed_tests=true", plan_out)
        self.assertIn("require_executed_tests=false", plan_out)
        self.assertIn("build/junit-composer-test.xml", plan_out)
        self.assertIn("Setup requirements (", plan_out)

        plan_obj = json.loads(plan_raw)
        by_id = {c["id"]: c for c in plan_obj["checks"]}
        self.assertEqual(by_id["node-test"]["kind"], "command")
        self.assertIs(by_id["node-test"]["require_executed_tests"], True)
        self.assertEqual(by_id["node-test"]["skip_policy"], "forbid")
        self.assertEqual(by_id["node-build"]["kind"], "command")
        self.assertIs(by_id["node-build"]["require_executed_tests"], False)
        self.assertEqual(by_id["composer-test"]["kind"], "junit")
        self.assertEqual(by_id["composer-test"]["report_path"], "build/junit-composer-test.xml")
        self.assertNotIn("require_executed_tests", by_id["composer-test"])
        self.assertEqual(plan_obj["runner_settings"]["node-test"]["expected_evidence"], "executed_tests_stdout")
        self.assertEqual(plan_obj["runner_settings"]["node-build"]["expected_evidence"], "exit_code_only")
        self.assertEqual(plan_obj["runner_settings"]["composer-test"]["expected_evidence"], "fresh_junit_xml")
        reqs_joined = "\n".join(plan_obj["setup_requirements"])
        self.assertIn("node-test:", reqs_joined)
        self.assertIn("composer-test: PHP vendor/ directory is missing", reqs_joined)
        self.assertIn("build/junit-composer-test.xml", reqs_joined)

        # 3. _resolve_planned_checks does not mutate inventory['candidates'] in place
        lar_dir = TemporaryDirectory(prefix="kit-immut-")
        self.addCleanup(lar_dir.cleanup)
        lar = Path(lar_dir.name)
        (lar / "composer.json").write_text(json.dumps({"require": {"laravel/framework": "^11.0"}}), encoding="utf-8")
        (lar / "artisan").write_text("#!/usr/bin/env php\n", encoding="utf-8")
        (lar / "bootstrap").mkdir()
        (lar / "bootstrap/app.php").write_text("<?php\n", encoding="utf-8")
        inv = inspect_root(lar)
        orig_argv = list(inv["candidates"]["laravel-test"])
        c1, _, _, _ = _resolve_planned_checks(inv, ["laravel-test"])
        c2, _, _, _ = _resolve_planned_checks(inv, ["laravel-test"])
        self.assertEqual(inv["candidates"]["laravel-test"], orig_argv)
        self.assertEqual(c1[0]["argv"], ["php", "artisan", "test", "--log-junit", "build/junit-laravel-test.xml"])
        self.assertEqual(c1, c2)

        # 4. Negative plan validation: invalid v2 check shapes & tampered runner_settings/setup_requirements rejected
        bad_mutations = [
            {"checks": [dict(by_id["composer-test"], require_executed_tests=True)]},
            {"checks": [{k: v for k, v in by_id["composer-test"].items() if k != "report_path"}]},
            {"checks": [dict(by_id["node-test"], report_path="build/x.xml")]},
            {"checks": [dict(by_id["node-test"], require_executed_tests=1)]},
            {"checks": [dict(by_id["node-test"], extra_field="bad")]},
            {"unknown_top_key": True},
            {"runner_settings": {"node-test": {"expected_evidence": "exit_code_only"}}},
            {"setup_requirements": []},
        ]
        for idx, mut in enumerate(bad_mutations):
            bad_plan = dict(plan_obj, **mut)
            bad_plan["plan_digest"] = compute_plan_digest(bad_plan)
            bp = Path(plan_dir.name) / f"bad-{idx}.json"
            bp.write_text(json.dumps(bad_plan, indent=2), encoding="utf-8")
            self.cli("apply", "--plan", bp, code=1)

        # 5. Apply valid plan, then verify tampering require_executed_tests in installed checks.json is caught by status
        self.cli("apply", "--plan", plan_path)
        installed_cfg = json.loads(self.config.read_text(encoding="utf-8"))
        self.assertEqual(installed_cfg["version"], 2)
        tampered = json.loads(json.dumps(installed_cfg))
        tampered["checks"][0]["require_executed_tests"] = False
        self.config.write_text(json.dumps(tampered, indent=2) + "\n", encoding="utf-8")
        st_tampered = json.loads(self.cli("status", "--plan", plan_path).stdout)
        self.assertEqual(st_tampered["state"], "PLANNED")
        self.assertIn("applied_checks_differ_from_plan", st_tampered["invalidation_reasons"])
        self.assertIn("applied_outputs_differ_from_plan", st_tampered["invalidation_reasons"])

        # 6. Safe handling of existing v1 installations: runs verify.py, reaches READY, diagnoses OUTDATED, upgrades cleanly
        v1_dir = TemporaryDirectory(prefix="kit-v1-safe-")
        self.addCleanup(v1_dir.cleanup)
        v1_root = Path(v1_dir.name)
        v1_gate = v1_root / ".agent-harness"
        v1_gate.mkdir()
        (v1_root / "AGENTS.md").write_text("# Team\nRun .agent-harness/verify.py\n", encoding="utf-8")
        (v1_gate / "verify.py").write_bytes((KIT / "templates/verify.py").read_bytes())
        (v1_gate / "checks.json").write_text(
            json.dumps({"version": 1, "checks": [{"id": "custom-v1", "argv": ["{python}", "-c", "print('ok')"]}]}, indent=2) + "\n",
            encoding="utf-8",
        )
        v1_rec = invoke(v1_gate / "verify.py", code=0).stdout
        self.assertEqual(json.loads(v1_rec)["status"], "PASS")
        rec_file = Path(plan_dir.name) / "v1-rec.json"
        rec_file.write_text(v1_rec, encoding="utf-8")
        v1_st = json.loads(invoke(KIT / "tools/kit.py", "status", v1_root, "--receipt", rec_file).stdout)
        self.assertEqual(v1_st["state"], "READY")
        v1_diag = json.loads(invoke(KIT / "tools/kit.py", "diagnose", v1_root).stdout)
        self.assertEqual(v1_diag["status"], "OUTDATED")
        self.assertEqual(v1_diag["config_version"], 1)
        uplan_file = Path(plan_dir.name) / "v1-uplan.json"
        invoke(KIT / "tools/kit.py", "upgrade-plan", v1_root, "--plan-out", uplan_file)
        up = json.loads(invoke(KIT / "tools/kit.py", "upgrade", v1_root, "--plan", uplan_file, "--apply").stdout)
        self.assertEqual(up["status"], "UPGRADED")
        self.assertEqual(up["retained_checks"], ["custom-v1"])
        upgraded_cfg = json.loads((v1_gate / "checks.json").read_text(encoding="utf-8"))
        self.assertEqual(upgraded_cfg["version"], 2)
        self.assertEqual(upgraded_cfg["checks"][0]["argv"], ["{python}", "-c", "print('ok')"])


class Distribution(unittest.TestCase):
    def test_demo(self):
        result = invoke(KIT / "examples/demo.py")
        self.assertIn("ui -> shared -> accounting", result.stderr)

    def test_shortest_path_and_coverage(self):
        graph = {"a": ["b", "c"], "b": ["a", "d"], "c": ["x"], "d": ["x"], "x": []}
        self.assertEqual(forbidden_path(graph, "a", "x"), ["a", "c", "x"])
        self.assertIsNone(forbidden_path(graph, "x", "a"))
        with self.assertRaises(KeyError):
            forbidden_path({"a": ["b"]}, "a", "x")

    def test_kit_links_and_discovery(self):
        index = (KIT / "AGENTS.md").read_text(encoding="utf-8")
        for skill in (KIT / "skills").glob("*/SKILL.md"):
            self.assertIn(skill.relative_to(KIT).as_posix(), index)
            self.assertIn("name: " + skill.parent.name, skill.read_text(encoding="utf-8"))
        for doc in KIT.rglob("*.md"):
            for link in re.findall(r"\]\(([^)]+)\)", doc.read_text(encoding="utf-8")):
                if "://" not in link and not link.startswith("#"):
                    target = (doc.parent / link.partition("#")[0]).resolve()
                    self.assertTrue(target.is_relative_to(KIT) and target.exists(), (doc, link))
