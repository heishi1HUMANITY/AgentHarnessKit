import json
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import mkdtemp
import unittest

from tools.skill_bundle import apply_skill_bundle, verify_distributed_bundle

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


class SkillBundleTests(unittest.TestCase):
    def _make_dir(self, prefix="kit-bundle-"):
        root = Path(mkdtemp(prefix=prefix))
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        return root

    def test_absent_and_existing_agents_moved_checkout_and_idempotency(self):
        # 1. Absent AGENTS.md -> creates AGENTS.md + .agent-harness/kit/
        p1 = self._make_dir("bundle-new-") / "app one"
        p1.mkdir()
        preview = json.loads(invoke_kit("bundle", p1).stdout)
        self.assertEqual(preview["status"], "PREVIEW")
        self.assertFalse((p1 / ".agent-harness").exists())

        applied = json.loads(invoke_kit("bundle", p1, "--apply").stdout)
        self.assertEqual(applied["status"], "APPLIED")
        self.assertTrue((p1 / "AGENTS.md").is_file())
        self.assertTrue(verify_distributed_bundle(p1)["valid"])

        # Idempotent second run
        again = apply_skill_bundle(p1, apply=True)
        self.assertEqual(again["status"], "APPLIED")
        self.assertEqual(again["written"], [])
        self.assertFalse(again["mutated"])

        # Move checkout into a new path with spaces -> still valid!
        moved = self._make_dir("moved dest-") / "renamed project"
        shutil.move(str(p1), str(moved))
        self.assertTrue(verify_distributed_bundle(moved)["valid"])

        # 2. Existing AGENTS.md preserved byte-for-byte + snippet proposed
        p2 = self._make_dir("bundle-existing-")
        (p2 / "AGENTS.md").write_text("existing project rules\n", encoding="utf-8")
        res2 = json.loads(invoke_kit("bundle", p2, "--apply").stdout)
        self.assertEqual((p2 / "AGENTS.md").read_text(encoding="utf-8"), "existing project rules\n")
        self.assertIn("AGENTS.md", res2["preserved"])
        self.assertIn(".agent-harness/kit/INDEX.md", res2["proposed_guide_snippet"])
        self.assertTrue(verify_distributed_bundle(p2)["valid"])

        # 3. Conflicting custom file preserved and reported as CONFLICT
        idx = p2 / ".agent-harness/kit/INDEX.md"
        idx.write_text("custom user index\n", encoding="utf-8")
        conflict = json.loads(invoke_kit("bundle", p2, "--apply", code=1).stdout)
        self.assertEqual(conflict["status"], "CONFLICT")
        self.assertIn(".agent-harness/kit/INDEX.md", conflict["conflicts"])
        self.assertEqual(idx.read_text(encoding="utf-8"), "custom user index\n")

        # 4. Missing reference caught by verify_distributed_bundle
        (p2 / ".agent-harness/kit/skills/project-assessment/SKILL.md").unlink()
        self.assertFalse(verify_distributed_bundle(p2)["valid"])
