import json
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from examples.check_boundary import forbidden_path
from tools.kit import inspect_root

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
