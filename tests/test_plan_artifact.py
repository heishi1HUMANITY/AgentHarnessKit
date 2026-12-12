import json
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import mkdtemp
import unittest

from tools.lifecycle import derive_adoption_state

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


class PlanArtifactTests(unittest.TestCase):
    def _make_target(self, suffix="plan test"):
        root = Path(mkdtemp(prefix=f"kit-{suffix}-"))
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        return root

    def _snapshot_files(self, root):
        return {p.relative_to(root).as_posix(): p.read_bytes() for p in root.rglob("*") if p.is_file()}

    def test_reproducibility_unicode_spaces_and_no_script_leaks(self):
        base = self._make_target("unicode space テスト")
        target = base / "my app 日本語"
        target.mkdir()
        (target / "package.json").write_text(
            json.dumps({"scripts": {"test": "echo SECRET_TOKEN_BODY", "lint": "echo lint"}}),
            encoding="utf-8",
        )
        (target / "package-lock.json").write_text("{}", encoding="utf-8")

        plan_dir = self._make_target("plans")
        p1 = plan_dir / "p1.json"
        p2 = plan_dir / "p2.json"
        invoke_kit("plan", target, "--check", "node-lint", "--check", "node-test", "--plan-out", p1)
        invoke_kit("plan", target, "--check", "node-lint", "--check", "node-test", "--plan-out", p2)

        raw_p1 = p1.read_text(encoding="utf-8")
        self.assertEqual(raw_p1, p2.read_text(encoding="utf-8"))
        self.assertNotIn("SECRET_TOKEN_BODY", raw_p1)

        # --plan-out inside target is rejected
        invoke_kit("plan", target, "--check", "node-test", "--plan-out", target / "inside.json", code=1)
        self.assertFalse((target / "inside.json").exists())

        # Apply succeeds with exact reviewed plan
        invoke_kit("apply", target, "--plan", p1)
        self.assertTrue((target / ".agent-harness/checks.json").is_file())

    def test_all_mismatches_fail_without_target_writes(self):
        target = self._make_target("neg")
        (target / "package.json").write_text(json.dumps({"scripts": {"test": "npm test", "lint": "npm run lint"}}), encoding="utf-8")
        (target / "package-lock.json").write_text("{}", encoding="utf-8")
        (target / "AGENTS.md").write_text("guide v1\n", encoding="utf-8")

        plan_dir = self._make_target("plans-neg")
        plan_path = plan_dir / "plan.json"
        # Empty checks without --scaffold-only fails
        invoke_kit("plan", target, code=1)
        # Unknown or repeated checks fail
        invoke_kit("plan", target, "--check", "unknown", code=1)
        invoke_kit("plan", target, "--check", "node-test", "--check", "node-test", code=1)
        # apply without --plan fails
        invoke_kit("apply", target, code=1)

        invoke_kit("plan", target, "--check", "node-lint", "--check", "node-test", "--plan-out", plan_path)
        orig_plan = json.loads(plan_path.read_text(encoding="utf-8"))
        before = self._snapshot_files(target)

        # 1. Tampered plan_digest / outputs
        bad_digest = dict(orig_plan, scaffold_only=True)
        (plan_dir / "tampered.json").write_text(json.dumps(bad_digest), encoding="utf-8")
        invoke_kit("apply", target, "--plan", plan_dir / "tampered.json", code=1)

        # 2. Tampered template_digests
        bad_tpl = dict(orig_plan)
        bad_tpl["template_digests"] = {"templates/verify.py": "0" * 64, "templates/AGENTS.md": "0" * 64}
        (plan_dir / "bad_tpl.json").write_text(json.dumps(bad_tpl), encoding="utf-8")
        invoke_kit("apply", target, "--plan", plan_dir / "bad_tpl.json", code=1)

        # 3. Reordered checks
        reordered = dict(orig_plan)
        reordered["checks"] = list(reversed(orig_plan["checks"]))
        (plan_dir / "reordered.json").write_text(json.dumps(reordered), encoding="utf-8")
        invoke_kit("apply", target, "--plan", plan_dir / "reordered.json", code=1)

        # 4. Different target directory
        other = self._make_target("other")
        (other / "package.json").write_text(json.dumps({"scripts": {"test": "npm test", "lint": "npm run lint"}}), encoding="utf-8")
        (other / "package-lock.json").write_text("{}", encoding="utf-8")
        (other / "AGENTS.md").write_text("guide v1\n", encoding="utf-8")
        invoke_kit("apply", other, "--plan", plan_path, code=1)
        self.assertFalse((other / ".agent-harness").exists())

        # 5. Changed script body keeping same script name
        (target / "package.json").write_text(json.dumps({"scripts": {"test": "echo DIFFERENT", "lint": "npm run lint"}}), encoding="utf-8")
        invoke_kit("apply", target, "--plan", plan_path, code=1)
        (target / "package.json").write_bytes(before["package.json"])

        # 6. npm -> pnpm lockfile switch
        (target / "package-lock.json").unlink()
        (target / "pnpm-lock.yaml").write_text("", encoding="utf-8")
        invoke_kit("apply", target, "--plan", plan_path, code=1)
        (target / "pnpm-lock.yaml").unlink()
        (target / "package-lock.json").write_bytes(before["package-lock.json"])

        # 7. Altered guide
        (target / "AGENTS.md").write_text("guide v2\n", encoding="utf-8")
        invoke_kit("apply", target, "--plan", plan_path, code=1)
        (target / "AGENTS.md").write_bytes(before["AGENTS.md"])

        # 8. Added manifest
        (target / "Cargo.toml").write_text("[package]\nname='x'\n", encoding="utf-8")
        invoke_kit("apply", target, "--plan", plan_path, code=1)
        (target / "Cargo.toml").unlink()

        self.assertEqual(self._snapshot_files(target), before)

    def test_scaffold_only_never_ready(self):
        target = self._make_target("scaffold")
        plan_dir = self._make_target("scaffold-plan")
        plan_path = plan_dir / "plan.json"
        invoke_kit("plan", target, "--scaffold-only", "--plan-out", plan_path)
        invoke_kit("apply", target, "--plan", plan_path)
        derived = derive_adoption_state(target, receipt={"status": "NOT_RUN", "results": []})
        self.assertTrue(derived["explicit_scaffold"])
        self.assertEqual(derived["state"], "APPLIED")
