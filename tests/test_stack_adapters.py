import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
from tempfile import mkdtemp
import unittest

KIT = Path(__file__).resolve().parents[1]


def _run_py(script, *args, code=0, env=None, utf8_flag=True):
    cmd = [sys.executable]
    if utf8_flag:
        cmd.extend(["-X", "utf8"])
    cmd.extend([str(script), *map(str, args)])
    proc = subprocess.run(
        cmd,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        env=env,
    )
    if code is not None and proc.returncode != code:
        raise AssertionError((proc.returncode, proc.stdout, proc.stderr))
    return proc


def _detect_node():
    node_bin = shutil.which("node")
    if not node_bin:
        return None, None, None
    proc = subprocess.run(
        [node_bin, "--version"],
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=10,
    )
    if proc.returncode != 0:
        return node_bin, None, None
    ver = proc.stdout.strip()
    m = re.match(r"^v(\d+)\.", ver)
    return node_bin, ver, (int(m.group(1)) if m else None)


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

        # 1. Node zero-test reproducer + Python empty unittest discovery -> FAIL with zero_tests_discovered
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
        self.assertNotIn("tests_executed", by_id["node-build"])
        self.assertEqual(by_id["node-test"]["status"], "FAIL")
        self.assertEqual(by_id["node-test"]["reason"], "zero_tests_discovered")
        self.assertEqual(by_id["node-test"]["tests_discovered"], 0)
        self.assertEqual(by_id["node-test"]["tests_executed"], 0)
        self.assertEqual(by_id["python-unittest"]["status"], "FAIL")
        self.assertEqual(by_id["python-unittest"]["reason"], "zero_tests_discovered")
        self.assertEqual(by_id["python-unittest"]["tests_discovered"], 0)
        self.assertEqual(by_id["python-unittest"]["tests_executed"], 0)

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
        rec_pass = json.loads(v_pass.stdout)
        self.assertEqual(rec_pass["status"], "PASS")
        pass_by_id = {r["id"]: r for r in rec_pass["results"]}
        self.assertEqual(pass_by_id["node-test"]["tests_executed"], 2)
        self.assertEqual(pass_by_id["python-unittest"]["tests_executed"], 1)
        self.assertFalse(pass_by_id["python-unittest"]["partial_skips"])

    def _emit_check(self, proj, text, *, exit_code=0, skip_policy=None, require_executed_tests=True):
        script = proj / "emit_out.py"
        script.write_text(
            "import sys\n"
            f"sys.stdout.buffer.write({text!r}.encode('utf-8'))\n"
            "sys.stdout.buffer.flush()\n"
            f"raise SystemExit({exit_code})\n",
            encoding="utf-8",
        )
        chk = {
            "id": "check-1",
            "argv": ["{python}", "emit_out.py"],
            "require_executed_tests": require_executed_tests,
        }
        if skip_policy is not None:
            chk["skip_policy"] = skip_policy
        (proj / ".agent-harness/checks.json").write_text(
            json.dumps({"version": 2, "checks": [chk]}),
            encoding="utf-8",
        )

    def test_node_captured_spec_tap_edge_cases_and_cross_runner_summaries(self):
        proj = self._make_dir("st-node-fixtures-")
        self._install_scaffold(proj)

        # Captured Node v26.15.0 default spec summaries
        spec_zero_empty_dir = (
            "ℹ tests 0\nℹ suites 0\nℹ pass 0\nℹ fail 0\n"
            "ℹ cancelled 0\nℹ skipped 0\nℹ todo 0\nℹ duration_ms 10.1\n"
        )
        spec_zero_describe = (
            "✔ empty (0.45ms)\n"
            "ℹ tests 0\nℹ suites 1\nℹ pass 0\nℹ fail 0\n"
            "ℹ cancelled 0\nℹ skipped 0\nℹ todo 0\nℹ duration_ms 82.3\n"
        )
        spec_pass = (
            "✔ passes (0.8ms)\n"
            "ℹ tests 1\nℹ suites 0\nℹ pass 1\nℹ fail 0\n"
            "ℹ cancelled 0\nℹ skipped 0\nℹ todo 0\nℹ duration_ms 79.5\n"
        )
        spec_pass_ansi = (
            "\x1b[32m✔ passes\x1b[39m (0.8ms)\n"
            "\x1b[34mℹ tests 1\x1b[39m\n\x1b[34mℹ suites 0\x1b[39m\n"
            "\x1b[34mℹ pass 1\x1b[39m\n\x1b[34mℹ fail 0\x1b[39m\n"
            "\x1b[34mℹ cancelled 0\x1b[39m\n\x1b[34mℹ skipped 0\x1b[39m\n"
            "\x1b[34mℹ todo 0\x1b[39m\n\x1b[34mℹ duration_ms 81.2\x1b[39m\n"
        )
        spec_skip_only = (
            "﹣ skipped (0.2ms) # SKIP\n"
            "ℹ tests 1\nℹ suites 0\nℹ pass 0\nℹ fail 0\n"
            "ℹ cancelled 0\nℹ skipped 1\nℹ todo 0\nℹ duration_ms 76.4\n"
        )
        spec_todo_only = (
            "﹣ todo item (0.2ms) # TODO\n"
            "ℹ tests 1\nℹ suites 0\nℹ pass 0\nℹ fail 0\n"
            "ℹ cancelled 0\nℹ skipped 0\nℹ todo 1\nℹ duration_ms 74.0\n"
        )
        spec_partial_skip = (
            "✔ ok (0.6ms)\n﹣ sk (0.2ms) # SKIP\n"
            "ℹ tests 2\nℹ suites 0\nℹ pass 1\nℹ fail 0\n"
            "ℹ cancelled 0\nℹ skipped 1\nℹ todo 0\nℹ duration_ms 88.9\n"
        )
        spec_fail = (
            "✖ fails (1.2ms)\n"
            "ℹ tests 1\nℹ suites 0\nℹ pass 0\nℹ fail 1\n"
            "ℹ cancelled 0\nℹ skipped 0\nℹ todo 0\nℹ duration_ms 92.1\n\n"
            "✖ failing tests:\n\ntest at fail.test.mjs:3:1\n✖ fails (1.2ms)\n"
        )

        # Captured Node v26.15.0 TAP (--test-reporter=tap) summaries
        tap_zero_describe = (
            "TAP version 13\n# Subtest: empty\nok 1 - empty\n  ---\n  duration_ms: 0.5\n  type: 'suite'\n  ...\n"
            "1..1\n# tests 0\n# suites 1\n# pass 0\n# fail 0\n"
            "# cancelled 0\n# skipped 0\n# todo 0\n# duration_ms 80.1\n"
        )
        tap_pass = (
            "TAP version 13\n# Subtest: passes\nok 1 - passes\n1..1\n"
            "# tests 1\n# suites 0\n# pass 1\n# fail 0\n"
            "# cancelled 0\n# skipped 0\n# todo 0\n# duration_ms 77.2\n"
        )
        tap_skip_only = (
            "TAP version 13\nok 1 - sk # SKIP\n1..1\n"
            "# tests 1\n# suites 0\n# pass 0\n# fail 0\n"
            "# cancelled 0\n# skipped 1\n# todo 0\n# duration_ms 75.5\n"
        )
        tap_partial_skip = (
            "TAP version 13\nok 1 - ok\nok 2 - sk # SKIP\n1..2\n"
            "# tests 2\n# suites 0\n# pass 1\n# fail 0\n"
            "# cancelled 0\n# skipped 1\n# todo 0\n# duration_ms 79.0\n"
        )
        tap_fail = (
            "TAP version 13\nnot ok 1 - fails\n1..1\n"
            "# tests 1\n# suites 0\n# pass 0\n# fail 1\n"
            "# cancelled 0\n# skipped 0\n# todo 0\n# duration_ms 84.4\n"
        )

        cases = [
            # (text, exit_code, skip_policy, expected_code, expected_status, expected_reason, expected_reporter, expected_counts)
            (spec_zero_empty_dir, 0, None, 1, "FAIL", "zero_tests_discovered", "node_spec", (0, 0, 0, 0, 0)),
            (spec_zero_describe, 0, None, 1, "FAIL", "zero_tests_discovered", "node_spec", (0, 0, 0, 0, 0)),
            (spec_pass, 0, None, 0, "PASS", None, "node_spec", (1, 1, 0, 0, 0)),
            (spec_pass_ansi, 0, None, 0, "PASS", None, "node_spec", (1, 1, 0, 0, 0)),
            (spec_skip_only, 0, "allow_partial", 1, "FAIL", "all_tests_skipped", "node_spec", (1, 0, 1, 0, 0)),
            (spec_todo_only, 0, "allow_partial", 1, "FAIL", "all_tests_skipped", "node_spec", (1, 0, 1, 0, 0)),
            (spec_partial_skip, 0, "forbid", 1, "FAIL", "skipped_tests_forbidden", "node_spec", (2, 1, 1, 0, 0)),
            (spec_partial_skip, 0, "allow_partial", 0, "PASS", None, "node_spec", (2, 1, 1, 0, 0)),
            (spec_fail, 1, None, 1, "FAIL", "test_failures", "node_spec", (1, 1, 0, 1, 0)),
            (spec_pass, 1, None, 1, "FAIL", "nonzero_exit", "node_spec", (1, 1, 0, 0, 0)),
            (tap_zero_describe, 0, None, 1, "FAIL", "zero_tests_discovered", "node_tap", (0, 0, 0, 0, 0)),
            (tap_pass, 0, None, 0, "PASS", None, "node_tap", (1, 1, 0, 0, 0)),
            (tap_skip_only, 0, "allow_partial", 1, "FAIL", "all_tests_skipped", "node_tap", (1, 0, 1, 0, 0)),
            (tap_partial_skip, 0, "forbid", 1, "FAIL", "skipped_tests_forbidden", "node_tap", (2, 1, 1, 0, 0)),
            (tap_partial_skip, 0, "allow_partial", 0, "PASS", None, "node_tap", (2, 1, 1, 0, 0)),
            (tap_fail, 1, None, 1, "FAIL", "test_failures", "node_tap", (1, 1, 0, 1, 0)),
            ("ℹ tests 2\nℹ pass 0\nℹ fail 1\n", 1, None, 1, "FAIL", "test_failures", "node_spec", (2, 1, 0, 1, 0)),
            ("ok example.com/pkg 0.002s [no tests to run]\n", 0, None, 1, "FAIL", "zero_tests_discovered", "go_test", (0, 0, 0, 0, 0)),
            ("?   example.com/pkg\t[no test files]\n", 0, None, 1, "FAIL", "zero_tests_discovered", "go_test", (0, 0, 0, 0, 0)),
            ("ok  example.com/pkg\t0.004s\n", 0, None, 0, "PASS", None, "go_test", (1, 1, 0, 0, 0)),
            ("FAIL\texample.com/pkg\t0.003s\n", 1, None, 1, "FAIL", "test_failures", "go_test", (1, 1, 0, 1, 0)),
            ("=== 2 passed, 1 warning in 0.05s ===\n", 0, None, 0, "PASS", None, "pytest", (2, 2, 0, 0, 0)),
            ("=== 2 skipped in 0.02s ===\n", 0, "allow_partial", 1, "FAIL", "all_tests_skipped", "pytest", (2, 0, 2, 0, 0)),
            ("=== 3 deselected in 0.02s ===\n", 0, None, 1, "FAIL", "zero_tests_discovered", "pytest", (0, 0, 0, 0, 0)),
            ("=== 2 passed, 1 deselected in 0.04s ===\n", 0, None, 0, "PASS", None, "pytest", (2, 2, 0, 0, 0)),
            ("=== 1 xfailed, 1 xpassed in 0.03s ===\n", 0, None, 0, "PASS", None, "pytest", (2, 2, 0, 0, 0)),
            ("=== 1 passed, 1 skipped in 0.03s ===\n", 0, "forbid", 1, "FAIL", "skipped_tests_forbidden", "pytest", (2, 1, 1, 0, 0)),
            ("=== 1 passed, 1 skipped in 0.03s ===\n", 0, "allow_partial", 0, "PASS", None, "pytest", (2, 1, 1, 0, 0)),
        ]
        for text, exit_code, sp, exp_code, exp_status, exp_reason, exp_rep, exp_counts in cases:
            self._emit_check(proj, text, exit_code=exit_code, skip_policy=sp)
            rec = json.loads(_run_py(proj / ".agent-harness/verify.py", code=exp_code).stdout)
            row = rec["results"][0]
            self.assertEqual(row["status"], exp_status, (text, row))
            self.assertEqual(row.get("reason"), exp_reason, (text, row))
            self.assertEqual(row.get("reporter"), exp_rep, (text, row))
            self.assertEqual(
                (
                    row["tests_discovered"],
                    row["tests_executed"],
                    row["tests_skipped"],
                    row["tests_failed"],
                    row["tests_errored"],
                ),
                exp_counts,
                (text, row),
            )
            self.assertEqual(row["partial_skips"], exp_counts[1] > 0 and exp_counts[2] > 0)

        # Individual success lines, truncated summaries, contradictory summaries, and unrecognized text -> unknown_test_output
        unknown_outputs = [
            "",
            "compiled bundle\n",
            "✔ ok (1.2ms)\n",
            "ok 1 - ok\n",
            "ok 1 - sk # SKIP\n",
            "ℹ pass 1\n",
            "# pass 1\n",
            "ℹ tests 1\n",
            "ℹ tests 1\n# pass 1\n",
            "ℹ tests 2\nℹ pass 1\n",
            "ℹ tests 2\nℹ pass 0\n",
            "ℹ tests 0\nℹ pass 1\n",
        ]
        for bad_text in unknown_outputs:
            self._emit_check(proj, bad_text, exit_code=0)
            rec = json.loads(_run_py(proj / ".agent-harness/verify.py", code=1).stdout)
            row = rec["results"][0]
            self.assertEqual(row["status"], "FAIL", (bad_text, row))
            self.assertEqual(row["reason"], "unknown_test_output", (bad_text, row))
            self.assertNotIn("tests_discovered", row, (bad_text, row))
            self.assertNotIn("tests_executed", row, (bad_text, row))

        # Non-UTF-8 stderr encoding (legacy Windows codepage) does not crash verify.py on Unicode spec glyphs
        self._emit_check(proj, spec_pass, exit_code=0)
        ascii_env = dict(os.environ, PYTHONIOENCODING="ascii")
        ascii_rec = json.loads(
            _run_py(proj / ".agent-harness/verify.py", code=0, env=ascii_env, utf8_flag=False).stdout
        )
        self.assertEqual(ascii_rec["status"], "PASS")
        self.assertEqual(ascii_rec["results"][0]["reporter"], "node_spec")
        self.assertEqual(ascii_rec["results"][0]["tests_executed"], 1)

        # Build-only behavior preserved: arbitrary output passes on exit 0 and fails on exit 2
        self._emit_check(proj, "compiled bundle\n", exit_code=0, require_executed_tests=False)
        build_ok = json.loads(_run_py(proj / ".agent-harness/verify.py", code=0).stdout)
        self.assertEqual(build_ok["status"], "PASS")
        self.assertNotIn("tests_executed", build_ok["results"][0])
        self._emit_check(proj, "build failed\n", exit_code=2, require_executed_tests=False)
        build_fail = json.loads(_run_py(proj / ".agent-harness/verify.py", code=1).stdout)
        self.assertEqual(build_fail["status"], "FAIL")

    def test_real_node_reporters_zero_pass_skip_partial_fail_and_color(self):
        proj = self._make_dir("st-real-node-")
        self._install_scaffold(proj)
        node_bin, node_ver, node_major = _detect_node()
        py_ver = platform.python_version()
        sys.stderr.write(
            f"[test_stack_adapters] runtimes: python={py_ver}, node={node_ver or 'unavailable'}\n"
        )

        if not node_bin or node_major is None or node_major < 20:
            sys.stderr.write(
                "[test_stack_adapters] explicit gap: Node >= v20 unavailable; "
                "exercising missing-tool NOT_RUN instead of live node --test subprocesses.\n"
            )
            (proj / ".agent-harness/checks.json").write_text(
                json.dumps({
                    "version": 2,
                    "checks": [{
                        "id": "node-missing",
                        "argv": ["nonexistent-node-binary-xyz", "--test"],
                        "require_executed_tests": True,
                    }],
                }),
                encoding="utf-8",
            )
            rec = json.loads(_run_py(proj / ".agent-harness/verify.py", code=2).stdout)
            self.assertEqual(rec["status"], "PARTIAL")
            self.assertEqual(rec["results"][0]["status"], "NOT_RUN")
            return

        # Empty describe() deterministically emits tests 0 / pass 0 alongside individual suite line across Node 20-26
        (proj / "zero.test.mjs").write_text(
            "import { describe } from 'node:test';\ndescribe('empty', () => {});\n",
            encoding="utf-8",
        )
        (proj / "pass.test.mjs").write_text(
            "import test from 'node:test';\nimport assert from 'node:assert/strict';\n"
            "test('passes', () => { assert.equal(1 + 1, 2); });\n",
            encoding="utf-8",
        )
        (proj / "skip_only.test.mjs").write_text(
            "import test from 'node:test';\ntest('skipped', { skip: true }, () => {});\n",
            encoding="utf-8",
        )
        (proj / "partial_skip.test.mjs").write_text(
            "import test from 'node:test';\nimport assert from 'node:assert/strict';\n"
            "test('passes', () => { assert.equal(2 + 2, 4); });\n"
            "test('skipped', { skip: true }, () => {});\n",
            encoding="utf-8",
        )
        (proj / "fail.test.mjs").write_text(
            "import test from 'node:test';\nimport assert from 'node:assert/strict';\n"
            "test('fails', () => { assert.equal(1, 2); });\n",
            encoding="utf-8",
        )

        # Pin the reporter explicitly: Node 20-22 default to TAP when stdout is not a TTY, Node 23+ default to spec.
        for reporter_flag, expected_reporter in (("--test-reporter=spec", "node_spec"), ("--test-reporter=tap", "node_tap")):
            def make_argv(filename):
                argv = [node_bin, "--test"]
                if reporter_flag:
                    argv.append(reporter_flag)
                argv.append(filename)
                return argv

            scenarios = [
                ("zero.test.mjs", "forbid", 1, "FAIL", "zero_tests_discovered", (0, 0, 0, 0, 0)),
                ("pass.test.mjs", "forbid", 0, "PASS", None, (1, 1, 0, 0, 0)),
                ("skip_only.test.mjs", "forbid", 1, "FAIL", "all_tests_skipped", (1, 0, 1, 0, 0)),
                ("skip_only.test.mjs", "allow_partial", 1, "FAIL", "all_tests_skipped", (1, 0, 1, 0, 0)),
                ("partial_skip.test.mjs", "forbid", 1, "FAIL", "skipped_tests_forbidden", (2, 1, 1, 0, 0)),
                ("partial_skip.test.mjs", "allow_partial", 0, "PASS", None, (2, 1, 1, 0, 0)),
                ("fail.test.mjs", "forbid", 1, "FAIL", "test_failures", (1, 1, 0, 1, 0)),
            ]
            for filename, sp, exp_code, exp_status, exp_reason, exp_counts in scenarios:
                (proj / ".agent-harness/checks.json").write_text(
                    json.dumps({
                        "version": 2,
                        "checks": [{
                            "id": "node-live",
                            "argv": make_argv(filename),
                            "require_executed_tests": True,
                            "skip_policy": sp,
                        }],
                    }),
                    encoding="utf-8",
                )
                rec = json.loads(_run_py(proj / ".agent-harness/verify.py", code=exp_code).stdout)
                row = rec["results"][0]
                self.assertEqual(row["status"], exp_status, (expected_reporter, filename, sp, row))
                self.assertEqual(row.get("reason"), exp_reason, (expected_reporter, filename, sp, row))
                self.assertEqual(row.get("reporter"), expected_reporter, (expected_reporter, filename, sp, row))
                self.assertEqual(
                    (
                        row["tests_discovered"],
                        row["tests_executed"],
                        row["tests_skipped"],
                        row["tests_failed"],
                        row["tests_errored"],
                    ),
                    exp_counts,
                    (expected_reporter, filename, sp, row),
                )
                self.assertEqual(row["partial_skips"], exp_counts[1] > 0 and exp_counts[2] > 0)

        # Real Node spec reporter with ANSI colors enabled (FORCE_COLOR=1)
        (proj / ".agent-harness/checks.json").write_text(
            json.dumps({
                "version": 2,
                "checks": [{
                    "id": "node-color",
                    "argv": [node_bin, "--test", "--test-reporter=spec", "pass.test.mjs"],
                    "require_executed_tests": True,
                }],
            }),
            encoding="utf-8",
        )
        color_env = dict(os.environ, FORCE_COLOR="1")
        color_rec = json.loads(_run_py(proj / ".agent-harness/verify.py", code=0, env=color_env).stdout)
        self.assertEqual(color_rec["status"], "PASS")
        self.assertEqual(color_rec["results"][0]["reporter"], "node_spec")
        self.assertEqual(color_rec["results"][0]["tests_executed"], 1)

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

    def _make_npm_fallback_shim(self):
        shim_dir = self._make_dir("st-npm-shim-")
        helper = shim_dir / "fake_npm.py"
        helper.write_text(
            "import json\n"
            "from pathlib import Path\n"
            "import sys\n"
            "script_name = sys.argv[2] if len(sys.argv) > 2 else ''\n"
            "pkg = json.loads(Path('package.json').read_text(encoding='utf-8'))\n"
            "cmd = pkg.get('scripts', {}).get(script_name, '')\n"
            "if script_name == 'build':\n"
            "    print('built ok')\n"
            "    raise SystemExit(0)\n"
            "if 'node --test' in cmd:\n"
            "    has_test = any(Path('.').glob('*.test.mjs'))\n"
            "    if '--test-reporter tap' in cmd or '--test-reporter=tap' in cmd:\n"
            "        if has_test:\n"
            "            print('TAP version 13\\nok 1 - passes\\n1..1\\n# tests 1\\n# pass 1\\n# fail 0\\n# skipped 0\\n# cancelled 0\\n# todo 0')\n"
            "        else:\n"
            "            print('TAP version 13\\n# tests 0\\n# pass 0\\n# fail 0\\n# skipped 0\\n# cancelled 0\\n# todo 0')\n"
            "        raise SystemExit(0)\n"
            "    if has_test:\n"
            "        sys.stdout.buffer.write('\\u2139 tests 1\\n\\u2139 pass 1\\n\\u2139 fail 0\\n\\u2139 skipped 0\\n\\u2139 cancelled 0\\n\\u2139 todo 0\\n'.encode('utf-8'))\n"
            "    else:\n"
            "        sys.stdout.buffer.write('\\u2139 tests 0\\n\\u2139 pass 0\\n\\u2139 fail 0\\n\\u2139 skipped 0\\n\\u2139 cancelled 0\\n\\u2139 todo 0\\n'.encode('utf-8'))\n"
            "    raise SystemExit(0)\n"
            "print('custom ok')\n"
            "raise SystemExit(0)\n",
            encoding="utf-8",
        )
        if os.name == "nt":
            (shim_dir / "npm.cmd").write_text(
                f'@echo off\r\n"{sys.executable}" "{helper}" %*\r\n',
                encoding="utf-8",
            )
        else:
            p = shim_dir / "npm"
            p.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{helper}" "$@"\n', encoding="utf-8")
            p.chmod(0o755)
        return shim_dir

    def test_standard_installer_unchanged_node_empty_passing_reporters_build_only_and_unrecognized(self):
        node_bin, node_ver, node_major = _detect_node()
        npm_bin = shutil.which("npm.cmd" if os.name == "nt" else "npm")
        use_live_node = bool(node_bin and node_major is not None and node_major >= 20 and npm_bin)
        run_env = dict(os.environ)
        if not use_live_node:
            shim_dir = self._make_npm_fallback_shim()
            run_env["PATH"] = str(shim_dir)
            sys.stderr.write(
                f"[test_stack_adapters] live Node>=20+npm unavailable (node={node_ver}, npm={npm_bin}); "
                "using deterministic PATH shim without skipping.\n"
            )

        out = self._make_dir("st-std-out-")

        # 1. Exact #42 reproducer: empty Node suite with installed files UNCHANGED -> FAIL zero_tests_discovered, never READY
        empty_proj = self._make_dir("st-empty-node-")
        (empty_proj / "package.json").write_text(
            json.dumps({"name": "empty-suite", "scripts": {"test": "node --test"}}),
            encoding="utf-8",
        )
        (empty_proj / "package-lock.json").write_text("{}", encoding="utf-8")
        empty_plan = out / "empty-plan.json"
        plan_proc = _run_py(KIT / "tools/kit.py", "plan", empty_proj, "--check", "node-test", "--plan-out", empty_plan)
        self.assertIn("require_executed_tests=true", plan_proc.stdout)
        plan_data = json.loads(empty_plan.read_text(encoding="utf-8"))
        self.assertEqual(plan_data["checks"][0]["kind"], "command")
        self.assertIs(plan_data["checks"][0]["require_executed_tests"], True)
        self.assertEqual(plan_data["checks"][0]["skip_policy"], "forbid")
        self.assertEqual(plan_data["runner_settings"]["node-test"]["expected_evidence"], "executed_tests_stdout")
        _run_py(KIT / "tools/kit.py", "apply", empty_proj, "--plan", empty_plan)

        # Installed files are executed UNCHANGED (no editing of .agent-harness/checks.json or verify.py)
        empty_v = _run_py(empty_proj / ".agent-harness/verify.py", code=1, env=run_env)
        empty_rec = json.loads(empty_v.stdout)
        self.assertEqual(empty_rec["status"], "FAIL")
        self.assertEqual(empty_rec["results"][0]["reason"], "zero_tests_discovered")
        self.assertEqual(empty_rec["results"][0]["tests_discovered"], 0)
        self.assertEqual(empty_rec["results"][0]["tests_executed"], 0)
        empty_rec_path = out / "empty-rec.json"
        empty_rec_path.write_text(empty_v.stdout, encoding="utf-8")
        empty_st = json.loads(
            _run_py(
                KIT / "tools/kit.py", "status", empty_proj,
                "--plan", empty_plan, "--receipt", empty_rec_path,
            ).stdout
        )
        self.assertEqual(empty_st["state"], "APPLIED")
        self.assertNotEqual(empty_st["state"], "READY")

        # 2. Passing Node suite with explicit supported reporters (--test-reporter=spec and --test-reporter tap), UNCHANGED
        for tag, script_cmd, exp_rep in (
            ("spec", "node --test --test-reporter=spec", "node_spec"),
            ("tap", "node --test --test-reporter tap", "node_tap"),
        ):
            pass_proj = self._make_dir(f"st-pass-{tag}-")
            (pass_proj / "package.json").write_text(
                json.dumps({"name": f"pass-{tag}", "scripts": {"test": script_cmd}}),
                encoding="utf-8",
            )
            (pass_proj / "package-lock.json").write_text("{}", encoding="utf-8")
            (pass_proj / "app.test.mjs").write_text(
                "import test from 'node:test';\nimport assert from 'node:assert/strict';\n"
                "test('passes', () => { assert.equal(2 + 2, 4); });\n",
                encoding="utf-8",
            )
            pass_plan = out / f"pass-{tag}-plan.json"
            _run_py(KIT / "tools/kit.py", "plan", pass_proj, "--check", "node-test", "--plan-out", pass_plan)
            pdata = json.loads(pass_plan.read_text(encoding="utf-8"))
            self.assertEqual(pdata["runner_settings"]["node-test"]["detected_reporter"], exp_rep)
            self.assertEqual(pdata["setup_requirements"], [])
            _run_py(KIT / "tools/kit.py", "apply", pass_proj, "--plan", pass_plan)

            pass_v = _run_py(pass_proj / ".agent-harness/verify.py", code=0, env=run_env)
            pass_rec = json.loads(pass_v.stdout)
            self.assertEqual(pass_rec["status"], "PASS")
            self.assertEqual(pass_rec["results"][0]["reporter"], exp_rep)
            self.assertEqual(pass_rec["results"][0]["tests_executed"], 1)
            pass_rec_path = out / f"pass-{tag}-rec.json"
            pass_rec_path.write_text(pass_v.stdout, encoding="utf-8")
            pass_st = json.loads(
                _run_py(
                    KIT / "tools/kit.py", "status", pass_proj,
                    "--plan", pass_plan, "--receipt", pass_rec_path,
                ).stdout
            )
            self.assertEqual(pass_st["state"], "READY")
            self.assertEqual(pass_st["invalidation_reasons"], [])

        # 3. Legitimate build-only check remains usable with installed files UNCHANGED -> PASS & READY
        build_proj = self._make_dir("st-build-only-")
        (build_proj / "package.json").write_text(
            json.dumps({"name": "build-only", "scripts": {"build": "node -e \"console.log('built ok')\""}}),
            encoding="utf-8",
        )
        (build_proj / "package-lock.json").write_text("{}", encoding="utf-8")
        build_plan = out / "build-plan.json"
        _run_py(KIT / "tools/kit.py", "plan", build_proj, "--check", "node-build", "--plan-out", build_plan)
        bdata = json.loads(build_plan.read_text(encoding="utf-8"))
        self.assertIs(bdata["checks"][0]["require_executed_tests"], False)
        self.assertEqual(bdata["runner_settings"]["node-build"]["expected_evidence"], "exit_code_only")
        _run_py(KIT / "tools/kit.py", "apply", build_proj, "--plan", build_plan)

        build_v = _run_py(build_proj / ".agent-harness/verify.py", code=0, env=run_env)
        build_rec = json.loads(build_v.stdout)
        self.assertEqual(build_rec["status"], "PASS")
        self.assertNotIn("tests_executed", build_rec["results"][0])
        build_rec_path = out / "build-rec.json"
        build_rec_path.write_text(build_v.stdout, encoding="utf-8")
        build_st = json.loads(
            _run_py(
                KIT / "tools/kit.py", "status", build_proj,
                "--plan", build_plan, "--receipt", build_rec_path,
            ).stdout
        )
        self.assertEqual(build_st["state"], "READY")

        # 4. Unrecognized custom test script reports missing setup at plan and fails closed at runtime (unknown_test_output)
        unrec_proj = self._make_dir("st-unrec-node-")
        (unrec_proj / "package.json").write_text(
            json.dumps({"name": "custom-test", "scripts": {"test": "node -e \"console.log('custom ok')\""}}),
            encoding="utf-8",
        )
        (unrec_proj / "package-lock.json").write_text("{}", encoding="utf-8")
        unrec_plan = out / "unrec-plan.json"
        unrec_plan_out = _run_py(
            KIT / "tools/kit.py", "plan", unrec_proj, "--check", "node-test", "--plan-out", unrec_plan
        ).stdout
        self.assertIn("Setup requirements (", unrec_plan_out)
        udata = json.loads(unrec_plan.read_text(encoding="utf-8"))
        self.assertTrue(any("node-test:" in r for r in udata["setup_requirements"]))
        _run_py(KIT / "tools/kit.py", "apply", unrec_proj, "--plan", unrec_plan)

        unrec_v = _run_py(unrec_proj / ".agent-harness/verify.py", code=1, env=run_env)
        unrec_rec = json.loads(unrec_v.stdout)
        self.assertEqual(unrec_rec["status"], "FAIL")
        self.assertEqual(unrec_rec["results"][0]["reason"], "unknown_test_output")
        unrec_rec_path = out / "unrec-rec.json"
        unrec_rec_path.write_text(unrec_v.stdout, encoding="utf-8")
        unrec_st = json.loads(
            _run_py(
                KIT / "tools/kit.py", "status", unrec_proj,
                "--plan", unrec_plan, "--receipt", unrec_rec_path,
            ).stdout
        )
        self.assertEqual(unrec_st["state"], "APPLIED")
