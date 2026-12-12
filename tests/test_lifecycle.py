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
from tools.skill_bundle import apply_skill_bundle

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
        self.assertGreaterEqual(inv["checked_cases"], 10)

        # Intentionally weakened transition function is caught by invariant explorer
        def weakened(target_root, **kwargs):
            res = derive_adoption_state(target_root, **kwargs)
            if res["explicit_scaffold"]:
                res["state"] = "READY"
            return res

        caught = explore_lifecycle_invariants(derive_fn=weakened)
        self.assertFalse(caught["passed"])
        self.assertTrue(caught["violations"])

        def weakened_bundle(target_root, **kwargs):
            res = derive_adoption_state(target_root, **kwargs)
            if res["bundle_only"]:
                res["state"] = "READY"
            return res

        caught_bundle = explore_lifecycle_invariants(derive_fn=weakened_bundle)
        self.assertFalse(caught_bundle["passed"])
        self.assertTrue(caught_bundle["violations"])

    def _assert_matches_lifecycle_schema(self, payload, schema):
        props = schema["properties"]
        self.assertIsInstance(payload, dict)
        self.assertTrue(set(schema["required"]).issubset(payload.keys()))
        if schema.get("additionalProperties") is False:
            self.assertEqual(set(payload.keys()) - set(props.keys()), set())
        for key, spec in props.items():
            if key not in payload:
                continue
            val = payload[key]
            if "const" in spec:
                self.assertEqual(val, spec["const"])
            if "enum" in spec:
                self.assertIn(val, spec["enum"], (key, val))
            expected_type = spec.get("type")
            if expected_type == "string":
                self.assertIsInstance(val, str)
                if "minLength" in spec:
                    self.assertGreaterEqual(len(val), spec["minLength"])
            elif expected_type == ["string", "null"]:
                self.assertTrue(val is None or isinstance(val, str), (key, val))
            elif expected_type == "boolean":
                self.assertIsInstance(val, bool)
            elif expected_type == "array":
                self.assertIsInstance(val, list)
                for item in val:
                    self.assertIsInstance(item, str)
            elif expected_type == "object":
                self.assertIsInstance(val, dict)
                self.assertEqual(set(val.keys()), set(spec["required"]))
                for ev_k, ev_v in val.items():
                    self.assertIsInstance(ev_v, bool, (ev_k, ev_v))

    def test_bundle_only_invalid_bundle_fingerprints_and_schema_conformance(self):
        schema = json.loads((KIT / "schemas/adoption-lifecycle.schema.json").read_text(encoding="utf-8"))
        seen_modes = set()

        # 1. none
        root = self._make_node_project()
        fp_none = compute_target_fingerprint(root)
        st_none = derive_adoption_state(root)
        self._assert_matches_lifecycle_schema(st_none, schema)
        self.assertEqual(st_none["adoption_mode"], "none")
        seen_modes.add(st_none["adoption_mode"])

        # 2. native_gate (no .agent-harness)
        assess_none = inspect_root(root)
        a_dig = hashlib.sha256(
            json.dumps(assess_none, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        ).hexdigest()
        native_plan = {
            "target_fingerprint": fp_none,
            "assessment_digest": a_dig,
            "checks": ["node-test"],
            "native_gate_configured": True,
        }
        st_native = derive_adoption_state(root, assessment=assess_none, plan=native_plan)
        self._assert_matches_lifecycle_schema(st_native, schema)
        self.assertEqual(st_native["adoption_mode"], "native_gate")
        seen_modes.add(st_native["adoption_mode"])

        # 3. Fingerprint detects empty .agent-harness and unknown subdir
        (root / ".agent-harness").mkdir()
        fp_empty_dir = compute_target_fingerprint(root)
        self.assertNotEqual(fp_none, fp_empty_dir)
        st_inc = derive_adoption_state(root)
        self._assert_matches_lifecycle_schema(st_inc, schema)
        self.assertEqual(st_inc["adoption_mode"], "incomplete")
        self.assertTrue(st_inc["incomplete_install"])
        seen_modes.add(st_inc["adoption_mode"])

        (root / ".agent-harness/extra").mkdir()
        fp_unknown_subdir = compute_target_fingerprint(root)
        self.assertNotEqual(fp_empty_dir, fp_unknown_subdir)
        (root / ".agent-harness/extra").rmdir()
        (root / ".agent-harness").rmdir()

        # 4. bundle_only & native_gate_and_bundle + fingerprint change on bundle install/modify/corrupt
        apply_skill_bundle(root, skills=["verification-gate"], apply=True)
        fp_bundle = compute_target_fingerprint(root)
        self.assertNotEqual(fp_none, fp_bundle)
        self.assertNotEqual(fp_empty_dir, fp_bundle)

        st_bundle = derive_adoption_state(
            root,
            receipt={"run": "r1", "status": "PASS", "results": [{"id": "node-test", "status": "PASS"}]},
        )
        self._assert_matches_lifecycle_schema(st_bundle, schema)
        self.assertEqual(st_bundle["adoption_mode"], "bundle_only")
        self.assertTrue(st_bundle["bundle_only"])
        self.assertTrue(st_bundle["skill_bundle_installed"])
        self.assertFalse(st_bundle["incomplete_install"])
        self.assertEqual(st_bundle["state"], "ASSESSED")
        seen_modes.add(st_bundle["adoption_mode"])

        assess_bundle = inspect_root(root)
        ab_dig = hashlib.sha256(
            json.dumps(assess_bundle, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        ).hexdigest()
        st_native_bundle = derive_adoption_state(
            root,
            assessment=assess_bundle,
            plan={
                "target_fingerprint": fp_bundle,
                "assessment_digest": ab_dig,
                "checks": ["node-test"],
                "native_gate_configured": True,
            },
        )
        self._assert_matches_lifecycle_schema(st_native_bundle, schema)
        self.assertEqual(st_native_bundle["adoption_mode"], "native_gate_and_bundle")
        self.assertFalse(st_native_bundle["bundle_only"])
        self.assertTrue(st_native_bundle["skill_bundle_installed"])
        seen_modes.add(st_native_bundle["adoption_mode"])

        # Modifying INDEX.md changes target_fingerprint
        idx_path = root / ".agent-harness/kit/INDEX.md"
        orig_idx = idx_path.read_bytes()
        idx_path.write_text(orig_idx.decode("utf-8") + "\n<!-- note -->\n", encoding="utf-8")
        fp_bundle_mod = compute_target_fingerprint(root)
        self.assertNotEqual(fp_bundle, fp_bundle_mod)
        idx_path.write_bytes(orig_idx)

        # 5. gate_and_bundle + gate_with_invalid_bundle (capped at APPLIED)
        cfg_bytes = json.dumps({"version": 1, "checks": [{"id": "node-test", "argv": ["npm", "run", "test"]}]}).encode("utf-8")
        (root / ".agent-harness/checks.json").write_bytes(cfg_bytes)
        (root / ".agent-harness/verify.py").write_text("# stub\n", encoding="utf-8")
        cfg_sha = hashlib.sha256(cfg_bytes).hexdigest()
        good_receipt = {"run": "r1", "status": "PASS", "config_sha256": cfg_sha, "results": [{"id": "node-test", "status": "PASS"}]}

        st_both = derive_adoption_state(root, receipt=good_receipt)
        self._assert_matches_lifecycle_schema(st_both, schema)
        self.assertEqual(st_both["adoption_mode"], "gate_and_bundle")
        self.assertEqual(st_both["state"], "READY")
        self.assertEqual(st_both["invalidation_reasons"], [])
        seen_modes.add(st_both["adoption_mode"])

        manifest_path = root / ".agent-harness/kit/manifest.json"
        orig_manifest = manifest_path.read_bytes()
        manifest_path.write_text("{corrupt", encoding="utf-8")
        fp_corrupt = compute_target_fingerprint(root)
        self.assertNotEqual(fp_bundle, fp_corrupt)

        st_gate_bad = derive_adoption_state(root, receipt=good_receipt)
        self._assert_matches_lifecycle_schema(st_gate_bad, schema)
        self.assertEqual(st_gate_bad["adoption_mode"], "gate_with_invalid_bundle")
        self.assertEqual(st_gate_bad["bundle_status"], "invalid")
        self.assertFalse(st_gate_bad["skill_bundle_installed"])
        self.assertIn("invalid_skill_bundle", st_gate_bad["invalidation_reasons"])
        self.assertEqual(st_gate_bad["state"], "APPLIED")
        seen_modes.add(st_gate_bad["adoption_mode"])

        # Repairing bundle restores READY with empty invalidation_reasons
        manifest_path.write_bytes(orig_manifest)
        st_repaired = derive_adoption_state(root, receipt=good_receipt)
        self.assertEqual(st_repaired["state"], "READY")
        self.assertEqual(st_repaired["invalidation_reasons"], [])

        # 6. gate_only
        shutil.rmtree(root / ".agent-harness/kit")
        st_gate_only = derive_adoption_state(root, receipt=good_receipt)
        self._assert_matches_lifecycle_schema(st_gate_only, schema)
        self.assertEqual(st_gate_only["adoption_mode"], "gate_only")
        self.assertEqual(st_gate_only["state"], "READY")
        seen_modes.add(st_gate_only["adoption_mode"])

        # Every enum member of adoption_mode in schema was exercised and validated
        self.assertEqual(seen_modes, set(schema["properties"]["adoption_mode"]["enum"]))

        # 7. Non-directory .agent-harness changes fingerprint cleanly
        root_col = self._make_node_project()
        fp_before_col = compute_target_fingerprint(root_col)
        (root_col / ".agent-harness").write_text("file collision\n", encoding="utf-8")
        self.assertNotEqual(fp_before_col, compute_target_fingerprint(root_col))
