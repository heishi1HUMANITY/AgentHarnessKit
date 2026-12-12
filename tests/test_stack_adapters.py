import json
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import mkdtemp
import unittest

KIT = Path(__file__).resolve().parents[1]


def _run_py(script, *args, code=0):
    proc = subprocess.run(
        [sys.executable, "-X", "utf8", str(script), *map(str, args)],
        capture_output=True,
        encoding="utf-8",
        errors="replace",
    )
    if code is not None and proc.returncode != code:
        raise AssertionError((proc.returncode, proc.stdout, proc.stderr))
    return proc


class StackAdapterTests(unittest.TestCase):
    def _make_dir(self, prefix="kit-stack-"):
        root = Path(mkdtemp(prefix=prefix))
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        return root

    def _install_scaffold(self, proj):
        out = self._make_dir("kit-stack-out-")
        plan_path = out / "plan.json"
        _run_py(KIT / "tools/kit.py", "plan", proj, "--scaffold-only", "--plan-out", plan_path)
        _run_py(KIT / "tools/kit.py", "apply", proj, "--plan", plan_path)

    def test_node_zero_test_and_python_empty_unittest_blocked_while_build_only_passes(self):
        proj = self._make_dir("st-zero-")
        (proj / "package.json").write_text(
            json.dumps({"name": "app", "scripts": {"build": "echo ok", "test": "node --test"}}),
            encoding="utf-8",
        )
        (proj / "pnpm-lock.yaml").write_text("lockfileVersion: '9.0'\n", encoding="utf-8")
        (proj / "pyproject.toml").write_text("[project]\nname='app'\n", encoding="utf-8")
        (proj / "tests").mkdir()
        self._install_scaffold(proj)

        # 1. Node zero-test reproducer + Python empty unittest discovery -> FAIL with zero_tests_executed
        (proj / ".agent-harness/checks.json").write_text(
            json.dumps({
                "version": 2,
                "checks": [
                    {
                        "id": "node-build",
                        "argv": [sys.executable, "-c", "print('compiled bundle')"],
                        "require_executed_tests": False,
                    },
                    {
                        "id": "node-test",
                        "argv": [sys.executable, "-c", "print('# tests 0\\n# pass 0')"],
                        "require_executed_tests": True,
                    },
                    {
                        "id": "python-unittest",
                        "argv": ["{python}", "-m", "unittest", "discover", "-s", "tests"],
                        "require_executed_tests": True,
                    },
                ],
            }),
            encoding="utf-8",
        )
        v_fail = _run_py(proj / ".agent-harness/verify.py", code=1)
        rec_fail = json.loads(v_fail.stdout)
        self.assertEqual(rec_fail["status"], "FAIL")
        by_id = {r["id"]: r for r in rec_fail["results"]}
        self.assertEqual(by_id["node-build"]["status"], "PASS")
        self.assertEqual(by_id["node-test"]["status"], "FAIL")
        self.assertEqual(by_id["node-test"]["reason"], "zero_tests_executed")
        self.assertEqual(by_id["python-unittest"]["status"], "FAIL")
        self.assertEqual(by_id["python-unittest"]["reason"], "zero_tests_executed")

        # 2. Add a real Python test + passing Node test output -> PASS
        (proj / "tests/test_real.py").write_text(
            "import unittest\nclass RealTest(unittest.TestCase):\n    def test_ok(self): self.assertEqual(1, 1)\n",
            encoding="utf-8",
        )
        (proj / ".agent-harness/checks.json").write_text(
            json.dumps({
                "version": 2,
                "checks": [
                    {
                        "id": "node-build",
                        "argv": [sys.executable, "-c", "print('compiled bundle')"],
                    },
                    {
                        "id": "node-test",
                        "argv": [sys.executable, "-c", "print('2 passing')"],
                        "require_executed_tests": True,
                    },
                    {
                        "id": "python-unittest",
                        "argv": ["{python}", "-m", "unittest", "discover", "-s", "tests"],
                        "require_executed_tests": True,
                    },
                ],
            }),
            encoding="utf-8",
        )
        v_pass = _run_py(proj / ".agent-harness/verify.py", code=0)
        self.assertEqual(json.loads(v_pass.stdout)["status"], "PASS")

    def test_rust_jvm_dotnet_go_discovery_wrappers_and_missing_tool_fail_closed(self):
        # Rust workspace + Cargo.lock
        rust = self._make_dir("st-rust-")
        (rust / "Cargo.toml").write_text("[workspace]\nmembers = [\"crates/core\"]\n", encoding="utf-8")
        (rust / "Cargo.lock").write_text("# lock\n", encoding="utf-8")
        rust_sd = json.loads(_run_py(KIT / "tools/kit.py", "assess", rust).stdout)["stack_discovery"]
        self.assertIn("Rust", rust_sd["detected_stacks"])
        rust_cands = {c["id"]: c for c in rust_sd["candidates"]}
        self.assertEqual(rust_cands["rust-test"]["argv"], ["cargo", "test", "--workspace", "--locked"])
        self.assertEqual(rust_cands["rust-build"]["kind"], "build")

        # JVM Maven + mvnw, JVM Gradle + gradlew
        mvn = self._make_dir("st-mvn-")
        (mvn / "pom.xml").write_text("<project/>", encoding="utf-8")
        (mvn / "mvnw").write_text("#!/bin/sh\n", encoding="utf-8")
        mvn_sd = json.loads(_run_py(KIT / "tools/kit.py", "assess", mvn).stdout)["stack_discovery"]
        self.assertEqual(mvn_sd["candidates"][0]["wrapper_used"], "mvnw")

        grd = self._make_dir("st-grd-")
        (grd / "settings.gradle").write_text("rootProject.name='demo'\n", encoding="utf-8")
        (grd / "gradlew").write_text("#!/bin/sh\n", encoding="utf-8")
        grd_sd = json.loads(_run_py(KIT / "tools/kit.py", "assess", grd).stdout)["stack_discovery"]
        self.assertEqual(grd_sd["candidates"][0]["wrapper_used"], "gradlew")

        # .NET single solution + Go module
        dn = self._make_dir("st-dn-")
        (dn / "App.sln").write_text("", encoding="utf-8")
        (dn / "App.csproj").write_text("<Project/>", encoding="utf-8")
        dn_sd = json.loads(_run_py(KIT / "tools/kit.py", "assess", dn).stdout)["stack_discovery"]
        dn_cands = {c["id"]: c for c in dn_sd["candidates"]}
        self.assertEqual(dn_cands["dotnet-test"]["argv"], ["dotnet", "test", "App.sln", "--no-build"])

        go = self._make_dir("st-go-")
        (go / "go.mod").write_text("module example.com/app\n", encoding="utf-8")
        (go / "go.sum").write_text("", encoding="utf-8")
        go_sd = json.loads(_run_py(KIT / "tools/kit.py", "assess", go).stdout)["stack_discovery"]
        self.assertEqual(go_sd["candidates"][0]["lockfile"], "go.sum")

        # Missing third-party tool cannot silently remove a required check -> PARTIAL (exit 2)
        self._install_scaffold(go)
        (go / ".agent-harness/checks.json").write_text(
            json.dumps({
                "version": 2,
                "checks": [{"id": "go-test", "argv": ["nonexistent-go-tool-xyz", "test", "./..."]}],
            }),
            encoding="utf-8",
        )
        v_missing = _run_py(go / ".agent-harness/verify.py", code=2)
        rec_missing = json.loads(v_missing.stdout)
        self.assertEqual(rec_missing["status"], "PARTIAL")
        self.assertEqual(rec_missing["results"][0]["status"], "NOT_RUN")

    def test_mixed_stack_monorepo_and_no_python_native_runner_contract(self):
        mono = self._make_dir("st-mono-")
        (mono / ".github/workflows").mkdir(parents=True)
        (mono / ".github/workflows/ci.yml").write_text("name: CI\njobs:\n  lint:\n    runs-on: ubuntu-latest\n", encoding="utf-8")
        (mono / "web").mkdir()
        (mono / "web/package.json").write_text(json.dumps({"scripts": {"test": "vitest"}}), encoding="utf-8")
        (mono / "api").mkdir()
        (mono / "api/go.mod").write_text("module mono/api\n", encoding="utf-8")
        (mono / "core").mkdir()
        (mono / "core/Cargo.toml").write_text("[package]\nname='core'\n", encoding="utf-8")

        assess = json.loads(_run_py(KIT / "tools/kit.py", "assess", mono).stdout)
        sd = assess["stack_discovery"]
        self.assertEqual(set(sd["detected_stacks"]), {"Node", "Go", "Rust"})
        self.assertEqual(sd["existing_ci_jobs"], ["lint"])
        self.assertEqual([w["path"] for w in sd["monorepo_workspaces"]], ["api", "core", "web"])

        # No-Python native runner contract verification
        contract = sd["native_evidence_contract"]
        native_receipt = {
            "run": "native-1",
            "status": "PASS",
            "config_sha256": "a" * 64,
            "input_snapshot_sha256": "b" * 64,
            "results": [{"id": "go-test", "status": "PASS"}],
        }
        for field in contract["required_fields"]:
            self.assertIn(field, native_receipt)
