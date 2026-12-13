import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
from tempfile import mkdtemp
import unittest

from tools.installer import parse_python_invocation
from tools.verify_kit import FULL_CHECKS, build_parser, verify_kit

KIT = Path(__file__).resolve().parents[1]


class VerifyKitTests(unittest.TestCase):
    def _make_synthetic_kit(self):
        root = Path(mkdtemp(prefix="kit-vk-"))
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        (root / "AGENTS.md").write_text("- [Demo](skills/demo-skill/SKILL.md)\n", encoding="utf-8")
        (root / "README.md").write_text("# Demo\n", encoding="utf-8")
        (root / "skills" / "demo-skill").mkdir(parents=True)
        (root / "skills" / "demo-skill" / "SKILL.md").write_text(
            '---\nname: demo-skill\ndescription: demo\n---\n\nRun `python "<KIT>/tools/kit.py" assess "<TARGET>"`.\n',
            encoding="utf-8",
        )
        (root / "schemas").mkdir()
        (root / "schemas" / "demo.schema.json").write_text(
            json.dumps({"$schema": "https://json-schema.org/draft/2020-12/schema", "title": "Demo", "type": "object"}),
            encoding="utf-8",
        )
        (root / "tools").mkdir()
        (root / "tools" / "kit.py").write_text("import json\n", encoding="utf-8")
        (root / "tools" / "verify_kit.py").write_text("import sys\n", encoding="utf-8")
        (root / "templates").mkdir()
        (root / "templates" / "verify.py").write_text("import json\n", encoding="utf-8")
        (root / "examples").mkdir()
        (root / "examples" / "demo.py").write_text(
            "import sys\nprint('ui -> shared -> accounting', file=sys.stderr)\n",
            encoding="utf-8",
        )
        (root / "tests").mkdir()
        (root / "tests" / "test_ok.py").write_text(
            "import unittest\nclass T(unittest.TestCase):\n    def test_one(self):\n        self.assertEqual(1, 1)\n",
            encoding="utf-8",
        )
        return root

    def test_positive_synthetic_full_and_fast(self):
        root = self._make_synthetic_kit()
        full = verify_kit(repo_root=root, mode="full")
        self.assertEqual(full["status"], "PASS", full)
        self.assertEqual(full["tests_run"], 1)
        self.assertEqual(full["tests_failed"], 0)
        self.assertEqual(full["tests_skipped"], 0)
        full_cli = next(c for c in full["checks"] if c["id"] == "cli-examples")
        self.assertEqual(full_cli["status"], "PASS")
        self.assertGreaterEqual(full_cli["checked_commands"], 1)

        fast = verify_kit(repo_root=root, mode="fast", modules=["tests.test_ok"])
        self.assertEqual(fast["status"], "PASS", fast)
        fast_cli = next(c for c in fast["checks"] if c["id"] == "cli-examples")
        self.assertEqual(fast_cli["status"], "PASS")

        # CLI fast mode against real kit repo
        proc = subprocess.run(
            [sys.executable, str(KIT / "tools/verify_kit.py"), "--mode", "fast", "--module", "tests.test_kit"],
            cwd=str(KIT),
            capture_output=True,
            encoding="utf-8",
            errors="replace",
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        self.assertEqual(data["status"], "PASS")
        self.assertGreaterEqual(data["tests_run"], 11)
        real_cli = next(c for c in data["checks"] if c["id"] == "cli-examples")
        self.assertEqual(real_cli["status"], "PASS")
        self.assertGreaterEqual(real_cli["checked_commands"], 40)

    def test_negative_cases_cannot_pass(self):
        # 1. Missing skill in AGENTS.md
        r1 = self._make_synthetic_kit()
        (r1 / "skills" / "orphan").mkdir(parents=True)
        (r1 / "skills" / "orphan" / "SKILL.md").write_text("---\nname: orphan\n---\n", encoding="utf-8")
        self.assertEqual(verify_kit(r1, mode="fast")["status"], "FAIL")

        # 2. Broken relative markdown link
        r2 = self._make_synthetic_kit()
        (r2 / "README.md").write_text("[broken](does/not/exist.md)\n", encoding="utf-8")
        self.assertEqual(verify_kit(r2, mode="fast")["status"], "FAIL")

        # 3. Failed unit test
        r3 = self._make_synthetic_kit()
        (r3 / "tests" / "test_ok.py").write_text(
            "import unittest\nclass T(unittest.TestCase):\n    def test_fail(self):\n        self.fail('boom')\n",
            encoding="utf-8",
        )
        res3 = verify_kit(r3, mode="fast")
        self.assertEqual(res3["status"], "FAIL")
        self.assertEqual(res3["tests_failed"], 1)

        # 4. Empty test discovery (0 tests)
        r4 = self._make_synthetic_kit()
        (r4 / "tests" / "test_ok.py").write_text("# empty\n", encoding="utf-8")
        res4 = verify_kit(r4, mode="fast")
        self.assertEqual(res4["status"], "FAIL")
        self.assertIn("empty_test_discovery", res4["missing_evidence"])

        # 5. Non-stdlib import
        r5 = self._make_synthetic_kit()
        (r5 / "tools" / "kit.py").write_text("import requests\n", encoding="utf-8")
        self.assertEqual(verify_kit(r5, mode="fast")["status"], "FAIL")

        # 6. Invalid schema
        r6 = self._make_synthetic_kit()
        (r6 / "schemas" / "bad.json").write_text("{", encoding="utf-8")
        self.assertEqual(verify_kit(r6, mode="fast")["status"], "FAIL")

        # 7. Omitted / unknown required check returns PARTIAL, never PASS
        r7 = self._make_synthetic_kit()
        res7 = verify_kit(r7, mode="fast", required_checks=["unit-tests", "nonexistent-job"])
        self.assertEqual(res7["status"], "PARTIAL")

    def test_cli_examples_validation_and_negative_fixtures(self):
        def run_cli_check(markdown_body):
            root = self._make_synthetic_kit()
            (root / "skills" / "demo-skill" / "SKILL.md").write_text(
                "---\nname: demo-skill\ndescription: demo\n---\n\n" + markdown_body,
                encoding="utf-8",
            )
            return verify_kit(root, mode="fast", required_checks=["cli-examples"])

        # Negative cases: stale/invalid kit.py & ticket_flow.py CLI blocks, cross-action flags, zero examples, bad quotes
        invalid_blocks = [
            ("legacy-apply-check", '```text\npython "<KIT>/tools/kit.py" apply "<TARGET>" --check ID1 --check ID2\n```\n'),
            ("unknown-flag", '```sh\npython "<KIT>/tools/kit.py" assess "<TARGET>" --removed-flag\n```\n'),
            ("plan-no-check-no-scaffold", '```sh\npython "<KIT>/tools/kit.py" plan "<TARGET>"\n```\n'),
            ("plan-both-check-and-scaffold", '```sh\npython "<KIT>/tools/kit.py" plan "<TARGET>" --check ID1 --scaffold-only\n```\n'),
            ("apply-missing-plan", '```sh\npython "<KIT>/tools/kit.py" apply "<TARGET>"\n```\n'),
            ("cross-action-plan-apply", '```sh\npython "<KIT>/tools/kit.py" plan "<TARGET>" --check ID1 --apply\n```\n'),
            ("cross-action-assess-plan", '```sh\npython "<KIT>/tools/kit.py" assess "<TARGET>" --plan p.json\n```\n'),
            ("cross-action-apply-receipt", '```sh\npython "<KIT>/tools/kit.py" apply "<TARGET>" --plan p.json --receipt r.json\n```\n'),
            ("cross-action-bundle-receipt", '```sh\npython "<KIT>/tools/kit.py" bundle "<TARGET>" --receipt r.json\n```\n'),
            ("tf-invalid-flag", "Run `python tools/ticket_flow.py next --github --bogus`.\n"),
            ("tf-bad-int", "Run `python tools/ticket_flow.py next --github --issue abc`.\n"),
            ("tf-affected-no-mod", "Run `python tools/ticket_flow.py review verify --mode affected`.\n"),
            ("zero-examples", "No CLI commands documented here.\n"),
            ("malformed-quotes", '```sh\npython "<KIT>/tools/kit.py assess "<TARGET>"\n```\n'),
        ]
        for label, body in invalid_blocks:
            res = run_cli_check(body)
            self.assertEqual(res["status"], "FAIL", (label, res))
            cli_chk = res["checks"][0]
            self.assertEqual(cli_chk["id"], "cli-examples")
            self.assertEqual(cli_chk["status"], "FAIL", (label, cli_chk))
            self.assertTrue(cli_chk["errors"], (label, cli_chk))

        # Live kit.py subprocess rejects cross-action flags with exit code 2
        tmp_target = Path(mkdtemp(prefix="kit-cross-flag-"))
        self.addCleanup(shutil.rmtree, tmp_target, ignore_errors=True)
        for bad_argv in (
            ["plan", str(tmp_target), "--check", "pytest", "--apply"],
            ["assess", str(tmp_target), "--plan", "p.json"],
            ["apply", str(tmp_target), "--plan", "p.json", "--receipt", "r.json"],
            ["bundle", str(tmp_target), "--receipt", "r.json"],
        ):
            proc = subprocess.run(
                [sys.executable, "-X", "utf8", str(KIT / "tools/kit.py"), *bad_argv],
                capture_output=True,
                encoding="utf-8",
                errors="replace",
            )
            self.assertEqual(proc.returncode, 2, (bad_argv, proc.stdout, proc.stderr))

        # Positive precision controls: verify_kit.py excluded, -X/-W flags, pipes/redirections, <N> placeholder
        valid_body = (
            "```sh\n"
            'python -X utf8 "<KIT>/tools/kit.py" assess "<TARGET>" 2>&1 | jq .\n'
            'python -W ignore tools/kit.py status <target> >/dev/null\n'
            'python "<KIT>/tools/kit.py" plan "<TARGET>" --scaffold-only --plan-out "<OUTSIDE/plan.json>" && '
            'python "<KIT>/tools/kit.py" apply "<TARGET>" --plan "<OUTSIDE/plan.json>"\n'
            "python tools/verify_kit.py --mode full\n"
            "# `python tools/kit.py assess <TARGET> --commented-out-inside-fence`\n"
            "```\n\n"
            "Run `python tools/ticket_flow.py next --github --issue <N>` and see `tools/ticket_flow.py`.\n"
        )
        ok_res = run_cli_check(valid_body)
        self.assertEqual(ok_res["status"], "PASS", ok_res)
        self.assertEqual(ok_res["checks"][0]["checked_commands"], 5, ok_res)

    def _discover_test_count(self, tests_dir):
        suite = unittest.TestLoader().discover(start_dir=str(tests_dir), pattern="test*.py")
        return suite.countTestCases()

    def test_full_mode_rejects_filtered_runs_and_ci_command_performs_full_discovery(self):
        # 1. Multi-module synthetic kit with dynamically derived test inventory
        root = self._make_synthetic_kit()
        (root / "tests" / "test_ok.py").unlink()
        (root / "tests" / "test_alpha.py").write_text(
            "import unittest\n"
            "class Alpha(unittest.TestCase):\n"
            "    def test_a1(self): self.assertEqual(1, 1)\n"
            "    def test_a2(self): self.assertTrue(True)\n",
            encoding="utf-8",
        )
        (root / "tests" / "test_beta.py").write_text(
            "import unittest\n"
            "class Beta(unittest.TestCase):\n"
            "    def test_b1(self): self.assertEqual(2, 2)\n"
            "    def test_b2(self): self.assertEqual(3, 3)\n"
            "    def test_b3(self): self.assertEqual(4, 4)\n",
            encoding="utf-8",
        )
        expected_total = self._discover_test_count(root / "tests")
        self.assertEqual(expected_total, 5)

        # Full library run discovers all modules dynamically
        full = verify_kit(repo_root=root, mode="full")
        self.assertEqual(full["status"], "PASS", full)
        self.assertEqual(full["mode"], "full")
        self.assertEqual(full["discovery_mode"], "full")
        self.assertEqual(full["tests_run"], expected_total)
        unit_chk = next(c for c in full["checks"] if c["id"] == "unit-tests")
        self.assertEqual(unit_chk["discovery_mode"], "full")
        self.assertEqual(unit_chk["modules"], [])

        # Library boundary rejects incompatible --module / modules filters in full mode
        with self.assertRaisesRegex(ValueError, "mode='full'"):
            verify_kit(repo_root=root, mode="full", modules=["tests.test_alpha"])
        with self.assertRaisesRegex(ValueError, "mode='full'"):
            verify_kit(repo_root=root, mode="full", modules="tests.test_alpha")
        with self.assertRaises(ValueError):
            verify_kit(repo_root=root, mode="fast", modules=["   "])

        # Library boundary validates required_checks strictly and marks constrained full runs PARTIAL
        for bad_req in ("unit-tests", b"unit-tests", [""], ["   "], [123], 42):
            with self.assertRaises(ValueError, msg=repr(bad_req)):
                verify_kit(repo_root=root, mode="full", required_checks=bad_req)

        partial_subset = verify_kit(repo_root=root, mode="full", required_checks=["unit-tests", "unit-tests"])
        self.assertEqual(partial_subset["status"], "PARTIAL", partial_subset)
        self.assertEqual([c["id"] for c in partial_subset["checks"]], ["unit-tests"])
        for omitted in FULL_CHECKS:
            if omitted != "unit-tests":
                self.assertIn(f"omitted_full_check:{omitted}", partial_subset["missing_evidence"])

        partial_empty = verify_kit(repo_root=root, mode="full", required_checks=[])
        self.assertEqual(partial_empty["status"], "PARTIAL", partial_empty)
        for omitted in FULL_CHECKS:
            self.assertIn(f"omitted_full_check:{omitted}", partial_empty["missing_evidence"])

        fast_empty = verify_kit(repo_root=root, mode="fast", required_checks=[])
        self.assertEqual(fast_empty["status"], "PARTIAL", fast_empty)
        self.assertIn("no_checks_requested", fast_empty["missing_evidence"])

        # CLI boundary rejects --mode full --module with exit 2 and writes no --out receipt
        out_dir = Path(mkdtemp(prefix="kit-vk-out-"))
        self.addCleanup(shutil.rmtree, out_dir, ignore_errors=True)
        rejected_out = out_dir / "rejected.json"
        proc_bad = subprocess.run(
            [
                sys.executable,
                str(KIT / "tools/verify_kit.py"),
                "--mode",
                "full",
                "--module",
                "tests.test_alpha",
                "--repo-root",
                str(root),
                "--out",
                str(rejected_out),
            ],
            capture_output=True,
            encoding="utf-8",
            errors="replace",
        )
        self.assertEqual(proc_bad.returncode, 2, (proc_bad.stdout, proc_bad.stderr))
        self.assertNotIn('"PASS"', proc_bad.stdout)
        self.assertFalse(rejected_out.exists())

        # Exact #44 bug repro: PYTHONPATH=tests with --mode full --module test_lifecycle must exit 2
        repro_env = dict(os.environ, PYTHONPATH=str(KIT / "tests"), PYTHONDONTWRITEBYTECODE="1")
        proc_repro = subprocess.run(
            [
                sys.executable,
                str(KIT / "tools/verify_kit.py"),
                "--mode",
                "full",
                "--module",
                "test_lifecycle",
            ],
            cwd=str(KIT),
            env=repro_env,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
        )
        self.assertEqual(proc_repro.returncode, 2, (proc_repro.stdout, proc_repro.stderr))
        self.assertNotIn('"PASS"', proc_repro.stdout)

        # Fast mode remains available for focused module runs
        proc_fast = subprocess.run(
            [
                sys.executable,
                str(KIT / "tools/verify_kit.py"),
                "--mode",
                "fast",
                "--module",
                "tests.test_alpha",
                "--repo-root",
                str(root),
            ],
            capture_output=True,
            encoding="utf-8",
            errors="replace",
        )
        self.assertEqual(proc_fast.returncode, 0, proc_fast.stderr)
        fast_data = json.loads(proc_fast.stdout)
        self.assertEqual(fast_data["status"], "PASS")
        self.assertEqual(fast_data["mode"], "fast")
        self.assertEqual(fast_data["discovery_mode"], "filtered")
        self.assertEqual(fast_data["tests_run"], 2)

        # 2. Verify actual .github/workflows/kit-ci.yml command performs full discovery
        ci_text = (KIT / ".github/workflows/kit-ci.yml").read_text(encoding="utf-8")
        ci_runs = [m.group(1).strip() for m in re.finditer(r"^\s*run:\s*(.+)$", ci_text, re.MULTILINE)]
        verify_cmds = [cmd for cmd in ci_runs if "verify_kit.py" in cmd]
        self.assertEqual(len(verify_cmds), 1, verify_cmds)
        tokens = shlex.split(verify_cmds[0], posix=True)
        inv = parse_python_invocation(tokens)
        self.assertIsNotNone(inv, verify_cmds[0])
        mode_kind, script_ref, ci_flags = inv
        self.assertEqual(mode_kind, "script")
        self.assertEqual(script_ref.replace("\\", "/"), "tools/verify_kit.py")
        parsed_ci = build_parser().parse_args(ci_flags)
        self.assertEqual(parsed_ci.mode, "full")
        self.assertEqual(parsed_ci.module, [])

        proc_ci = subprocess.run(
            [sys.executable, str(KIT / "tools/verify_kit.py"), *ci_flags, "--repo-root", str(root)],
            capture_output=True,
            encoding="utf-8",
            errors="replace",
        )
        self.assertEqual(proc_ci.returncode, 0, proc_ci.stderr)
        ci_receipt = json.loads(proc_ci.stdout)
        self.assertEqual(ci_receipt["status"], "PASS")
        self.assertEqual(ci_receipt["mode"], "full")
        self.assertEqual(ci_receipt["discovery_mode"], "full")
        self.assertEqual(ci_receipt["tests_run"], expected_total)

        # Dynamic live kit inventory sanity check (no hardcoded total test count)
        live_test_files = sorted((KIT / "tests").glob("test_*.py"))
        self.assertGreater(len(live_test_files), 1)
        self.assertGreaterEqual(self._discover_test_count(KIT / "tests"), len(live_test_files))
