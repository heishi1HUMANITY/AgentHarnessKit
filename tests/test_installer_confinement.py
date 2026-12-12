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
