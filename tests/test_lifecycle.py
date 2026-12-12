import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import mkdtemp
import unittest

from tools.kit import inspect_root
from tools.lifecycle import (
    compute_target_fingerprint,
    derive_adoption_state,
    evaluate_transition,
    explore_lifecycle_invariants,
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


class LifecycleTests(unittest.TestCase):
    def _make_node_project(self):
        root = Path(mkdtemp(prefix="kit-lc-"))
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        (root / "package.json").write_text(
            json.dumps({"scripts": {"test": "echo SECRET > ran.txt"}}),
            encoding="utf-8",
        )
        (root / "package-lock.json").write_text("{}", encoding="utf-8")
        return root

    def test_normal_path_to_ready_and_read_only_repeated_status(self):
        root = self._make_node_project()
        before_bytes = {p: p.read_bytes() for p in root.rglob("*") if p.is_file()}

        # Repeated status queries keep target byte-for-byte unchanged and never execute scripts
        s1 = json.loads(invoke_kit("status", root).stdout)
        s2 = json.loads(invoke_kit("status", root).stdout)
        self.assertEqual(s1["state"], "ASSESSED")
        self.assertEqual(s1, s2)
        self.assertEqual(before_bytes, {p: p.read_bytes() for p in root.rglob("*") if p.is_file()})
        self.assertFalse((root / "ran.txt").exists())

        # Out-of-order transition rejected
        self.assertFalse(evaluate_transition("UNINITIALIZED", "APPLIED", s1)["allowed"])
        self.assertFalse(evaluate_transition("ASSESSED", "READY", s1)["allowed"])

        # Apply and verify via synthetic PASS receipt -> READY
        plan_dir = Path(mkdtemp(prefix="kit-lc-plan-"))
        self.addCleanup(shutil.rmtree, plan_dir, ignore_errors=True)
        plan_path = plan_dir / "plan.json"
        invoke_kit("plan", root, "--check", "node-test", "--plan-out", plan_path)
        invoke_kit("apply", root, "--plan", plan_path)
        cfg_sha = hashlib.sha256((root / ".agent-harness/checks.json").read_bytes()).hexdigest()
        fp = compute_target_fingerprint(root)
        assess = inspect_root(root)
        a_dig = hashlib.sha256(
            json.dumps(assess, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        ).hexdigest()
        plan = {"target_fingerprint": fp, "assessment_digest": a_dig, "checks": ["node-test"]}
        receipt = {
            "run": "run-1",
            "status": "PASS",
            "config_sha256": cfg_sha,
            "results": [{"id": "node-test", "status": "PASS"}],
        }
        p_dig = hashlib.sha256(
            json.dumps(plan, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        ).hexdigest()
        approval = {"approved": True, "plan_digest": p_dig, "receipt_run_id": "run-1"}

        derived = derive_adoption_state(
            root,
            assessment=assess,
            plan=plan,
            receipt=receipt,
            approval=approval,
            policy_requires_approval=True,
            mandatory_checks=["node-test"],
        )
        self.assertEqual(derived["state"], "READY")
        self.assertTrue(evaluate_transition("VERIFIED", "READY", derived)["allowed"])

        # Changing mandatory checks or target input downgrades READY -> APPLIED
        changed_mand = derive_adoption_state(
            root,
            assessment=assess,
            plan=plan,
            receipt=receipt,
            approval=approval,
            policy_requires_approval=True,
            mandatory_checks=["node-test", "lint"],
        )
        self.assertEqual(changed_mand["state"], "APPLIED")
        self.assertFalse(evaluate_transition("VERIFIED", "READY", changed_mand)["allowed"])

        (root / "package.json").write_text('{"scripts":{"test":"ok2"}}', encoding="utf-8")
        downgraded = derive_adoption_state(root, assessment=assess, plan=plan, receipt=receipt)
        self.assertEqual(downgraded["state"], "ASSESSED")
        self.assertTrue(evaluate_transition("READY", "ASSESSED", downgraded)["allowed"])

    def test_interrupted_setup_repair_scaffold_and_invariant_explorer(self):
        root = self._make_node_project()
        # Interrupted setup: .agent-harness exists without verify.py -> incomplete_install
        (root / ".agent-harness").mkdir()
        (root / ".agent-harness/checks.json").write_text('{"version":1,"checks":[]}', encoding="utf-8")
        interrupted = derive_adoption_state(root)
        self.assertTrue(interrupted["incomplete_install"])
        self.assertEqual(interrupted["state"], "ASSESSED")

        # Repair into explicit empty scaffold -> APPLIED only, never VERIFIED
        (root / ".agent-harness/verify.py").write_text("# stub\n", encoding="utf-8")
        scaffold = derive_adoption_state(root, receipt={"status": "NOT_RUN", "results": []})
        self.assertTrue(scaffold["explicit_scaffold"])
        self.assertEqual(scaffold["state"], "APPLIED")

        # Bounded invariant explorer passes on real implementation
        inv = explore_lifecycle_invariants()
        self.assertTrue(inv["passed"], inv["violations"])
        self.assertGreaterEqual(inv["checked_cases"], 9)

        # Intentionally weakened transition function is caught by invariant explorer
        def weakened(target_root, **kwargs):
            res = derive_adoption_state(target_root, **kwargs)
            if res["explicit_scaffold"]:
                res["state"] = "READY"
            return res

        caught = explore_lifecycle_invariants(derive_fn=weakened)
        self.assertFalse(caught["passed"])
        self.assertTrue(caught["violations"])
