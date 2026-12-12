import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import mkdtemp
import unittest

from tools.installer import (
    install_staged,
    recover_partial_install,
    validate_output_path,
    validate_target_root,
)
from tools.skill_bundle import verify_distributed_bundle

KIT = Path(__file__).resolve().parents[1]


def invoke_kit(*args, code=0):
    result = subprocess.run(
        [sys.executable, "-X", "utf8", str(KIT / "tools/kit.py"), *map(str, args)],
        capture_output=True,
        encoding="utf-8",
        errors="replace",
    )
    if result.returncode != code:
        raise AssertionError((result.returncode, result.stdout, result.stderr))
    return result


class InstallerConfinementTests(unittest.TestCase):
    def _make_dir(self, prefix="kit-inst-"):
        root = Path(mkdtemp(prefix=prefix))
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        return root

    def test_rejects_kit_nested_copies_home_fs_root_and_path_escapes(self):
        # Real kit root and subdir rejected
        with self.assertRaises(ValueError):
            validate_target_root(KIT)
        with self.assertRaises(ValueError):
            validate_target_root(KIT / "examples")

        # Disposable copy of kit tree + its examples subdir rejected
        kit_copy = self._make_dir("kit-copy-")
        (kit_copy / "tools").mkdir()
        (kit_copy / "templates").mkdir()
        (kit_copy / "skills").mkdir()
        (kit_copy / "examples").mkdir()
        (kit_copy / "tools/kit.py").write_text("# copy\n", encoding="utf-8")
        (kit_copy / "templates/verify.py").write_text("# copy\n", encoding="utf-8")
        with self.assertRaises(ValueError):
            validate_target_root(kit_copy / "examples")

        # Home and filesystem root rejected
        with self.assertRaises(ValueError):
            validate_target_root(Path.home())
        with self.assertRaises(ValueError):
            validate_target_root(Path(KIT.anchor))

        # Output path escapes rejected
        proj = self._make_dir("proj-")
        with self.assertRaises(ValueError):
            validate_output_path(proj, "../outside.txt")
        with self.assertRaises(ValueError):
            validate_output_path(proj, str(proj / "abs.txt"))

        # Symlink / alias rejection if OS permits creating symlinks
        alias = self._make_dir("alias-") / "link"
        try:
            os.symlink(proj, alias, target_is_directory=True)
        except OSError:
            pass
        else:
            with self.assertRaises(ValueError):
                validate_target_root(alias)

    def test_interrupted_writes_recovery_preservation_and_clean_retry(self):
        proj = self._make_dir("proj-rec-")
        (proj / "package.json").write_text(
            json.dumps({"scripts": {"test": "echo SHOULD_NOT_RUN > ran.txt"}}),
            encoding="utf-8",
        )
        (proj / "package-lock.json").write_text("{}", encoding="utf-8")
        (proj / "user_notes.txt").write_bytes(b"keep-bytes-\x00\xff")

        plan_dir = self._make_dir("plans-")
        plan_path = plan_dir / "plan.json"
        invoke_kit("plan", proj, "--check", "node-test", "--plan-out", plan_path)
        plan_data = json.loads(plan_path.read_text(encoding="utf-8"))

        files = {
            ".agent-harness/checks.json": json.dumps({"version": 1, "checks": plan_data["checks"]}, indent=2) + "\n",
            ".agent-harness/verify.py": (KIT / "templates/verify.py").read_text(encoding="utf-8"),
            "AGENTS.md": (KIT / "templates/AGENTS.md").read_text(encoding="utf-8"),
        }

        # Interrupted write at position 0, 1, 2 -> exact incomplete report -> recover -> clean retry
        for fail_pos in (0, 1, 2):
            res = install_staged(proj, files, fail_after=fail_pos)
            self.assertTrue(res["incomplete"])
            self.assertEqual(len(res["added"]), fail_pos)
            # Add an unrelated file inside .agent-harness that recover must preserve
            (proj / ".agent-harness/custom.txt").write_text("team custom\n", encoding="utf-8")

            preview = json.loads(invoke_kit("recover", proj, "--plan", plan_path).stdout)
            self.assertFalse(preview["mutated"])
            self.assertIn(".agent-harness/custom.txt", preview["preserved"])

            recovered = json.loads(invoke_kit("recover", proj, "--plan", plan_path, "--apply").stdout)
            self.assertTrue(recovered["mutated"] or fail_pos == 0)
            self.assertEqual((proj / "user_notes.txt").read_bytes(), b"keep-bytes-\x00\xff")
            self.assertEqual((proj / ".agent-harness/custom.txt").read_text(encoding="utf-8"), "team custom\n")
            (proj / ".agent-harness/custom.txt").unlink()
            if (proj / ".agent-harness").exists():
                (proj / ".agent-harness").rmdir()

        # New AGENTS.md created after planning blocks apply cleanly
        (proj / "AGENTS.md").write_text("new guide after plan\n", encoding="utf-8")
        invoke_kit("apply", proj, "--plan", plan_path, code=1)
        self.assertEqual((proj / "AGENTS.md").read_text(encoding="utf-8"), "new guide after plan\n")

        # Re-plan with existing AGENTS.md, apply succeeds and preserves AGENTS.md byte-for-byte
        invoke_kit("plan", proj, "--check", "node-test", "--plan-out", plan_path)
        invoke_kit("apply", proj, "--plan", plan_path)
        self.assertEqual((proj / "AGENTS.md").read_text(encoding="utf-8"), "new guide after plan\n")
        self.assertFalse((proj / "ran.txt").exists())

    def test_interrupted_gate_write_alongside_bundle_recovers_and_retries_cleanly(self):
        proj = self._make_dir("proj-bundle-rec-")
        (proj / "package.json").write_text(
            json.dumps({"scripts": {"test": "echo SHOULD_NOT_RUN > ran.txt"}}),
            encoding="utf-8",
        )
        (proj / "package-lock.json").write_text("{}", encoding="utf-8")

        # Install skill bundle first
        invoke_kit("bundle", proj, "--skill", "verification-gate", "--apply")
        agents_before = (proj / "AGENTS.md").read_bytes()
        index_before = (proj / ".agent-harness/kit/INDEX.md").read_bytes()

        plan_dir = self._make_dir("plans-bundle-rec-")
        plan_path = plan_dir / "plan.json"
        invoke_kit("plan", proj, "--check", "node-test", "--plan-out", plan_path)
        plan_data = json.loads(plan_path.read_text(encoding="utf-8"))
        self.assertEqual(plan_data["preserved_paths"], [".agent-harness/kit", "AGENTS.md"])

        files = {
            ".agent-harness/checks.json": json.dumps({"version": 1, "checks": plan_data["checks"]}, indent=2) + "\n",
            ".agent-harness/verify.py": (KIT / "templates/verify.py").read_text(encoding="utf-8"),
        }

        # 1. Interrupted write (checks.json written, verify.py failed)
        partial = install_staged(proj, files, fail_after=1)
        self.assertTrue(partial["incomplete"])
        self.assertEqual(partial["added"], [".agent-harness/checks.json"])
        self.assertEqual(partial["preserved"], [".agent-harness/kit", "AGENTS.md"])

        # Interrupted state is detected across status, diagnose, plan, and apply
        st_inc = json.loads(invoke_kit("status", proj).stdout)
        self.assertTrue(st_inc["incomplete_install"])
        self.assertEqual(st_inc["adoption_mode"], "incomplete")
        self.assertEqual(json.loads(invoke_kit("diagnose", proj).stdout)["status"], "INCOMPLETE")
        invoke_kit("plan", proj, "--check", "node-test", code=1)
        invoke_kit("apply", proj, "--plan", plan_path, code=1)

        # Recover preview & apply with --plan removes checks.json while preserving kit/ and AGENTS.md
        preview = json.loads(invoke_kit("recover", proj, "--plan", plan_path).stdout)
        self.assertFalse(preview["mutated"])
        self.assertEqual(preview["would_remove"], [".agent-harness/checks.json"])
        self.assertIn(".agent-harness/kit", preview["preserved"])
        self.assertIn("AGENTS.md", preview["preserved"])

        recovered = json.loads(invoke_kit("recover", proj, "--plan", plan_path, "--apply").stdout)
        self.assertTrue(recovered["mutated"])
        self.assertEqual(recovered["removed"], [".agent-harness/checks.json"])
        self.assertIn(".agent-harness/kit", recovered["preserved"])
        self.assertFalse((proj / ".agent-harness/checks.json").exists())
        self.assertEqual((proj / "AGENTS.md").read_bytes(), agents_before)
        self.assertEqual((proj / ".agent-harness/kit/INDEX.md").read_bytes(), index_before)
        self.assertTrue(verify_distributed_bundle(proj)["valid"])

        # Original plan retries cleanly immediately after recover
        invoke_kit("apply", proj, "--plan", plan_path)
        self.assertTrue((proj / ".agent-harness/checks.json").is_file())
        self.assertTrue((proj / ".agent-harness/verify.py").is_file())
        self.assertTrue(verify_distributed_bundle(proj)["valid"])

        # 2. Recover without --plan after interrupted write also unblocks fresh plan + apply
        proj2 = self._make_dir("proj-bundle-rec-noplan-")
        (proj2 / "package.json").write_text(json.dumps({"scripts": {"test": "echo NO"}}), encoding="utf-8")
        (proj2 / "package-lock.json").write_text("{}", encoding="utf-8")
        invoke_kit("bundle", proj2, "--skill", "verification-gate", "--apply")
        partial2 = install_staged(proj2, files, fail_after=1)
        self.assertTrue(partial2["incomplete"])

        rec2 = json.loads(invoke_kit("recover", proj2, "--apply").stdout)
        self.assertTrue(rec2["mutated"])
        self.assertEqual(rec2["removed"], [".agent-harness/checks.json"])
        self.assertIn(".agent-harness/kit", rec2["preserved"])
        self.assertTrue(verify_distributed_bundle(proj2)["valid"])

        plan2 = plan_dir / "plan2.json"
        invoke_kit("plan", proj2, "--check", "node-test", "--plan-out", plan2)
        invoke_kit("apply", proj2, "--plan", plan2)
        self.assertTrue((proj2 / ".agent-harness/checks.json").is_file())
        self.assertTrue((proj2 / ".agent-harness/verify.py").is_file())
        self.assertTrue(verify_distributed_bundle(proj2)["valid"])
        self.assertFalse((proj2 / "ran.txt").exists())
