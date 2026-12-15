import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
from tempfile import mkdtemp
import unittest

from tools.kit import inspect_root
from tools.policy import resolve_effective_policy
from tools.lifecycle import (
    compute_target_fingerprint,
    compute_workspace_evidence,
    derive_adoption_state,
    evaluate_transition,
    explore_lifecycle_invariants,
)
from tools.skill_bundle import apply_skill_bundle

KIT = Path(__file__).resolve().parents[1]


def _rmtree_readonly(path):
    def _onerr(func, target, _exc):
        os.chmod(target, stat.S_IWRITE)
        func(target)

    if Path(path).exists():
        shutil.rmtree(path, onerror=_onerr)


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


def invoke_verify(root, *args, code=0, env=None, stdout_path=None):
    cmd = [sys.executable, "-X", "utf8", str(root / ".agent-harness/verify.py"), *map(str, args)]
    run_env = dict(os.environ)
    if env:
        run_env.update(env)
    if stdout_path is not None:
        with Path(stdout_path).open("w", encoding="utf-8") as handle:
            proc = subprocess.run(
                cmd,
                cwd=str(root),
                env=run_env,
                stdout=handle,
                stderr=subprocess.PIPE,
                encoding="utf-8",
                errors="replace",
            )
        if proc.returncode != code:
            raise AssertionError((proc.returncode, Path(stdout_path).read_text(encoding="utf-8"), proc.stderr))
        return json.loads(Path(stdout_path).read_text(encoding="utf-8"))
    proc = subprocess.run(
        cmd,
        cwd=str(root),
        env=run_env,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
    )
    if proc.returncode != code:
        raise AssertionError((proc.returncode, proc.stdout, proc.stderr))
    return json.loads(proc.stdout)


def _git(root, *args):
    proc = subprocess.run(
        ["git", *args],
        cwd=str(root),
        capture_output=True,
        encoding="utf-8",
        errors="replace",
    )
    if proc.returncode != 0:
        raise AssertionError((args, proc.returncode, proc.stdout, proc.stderr))
    return proc.stdout.strip()


class LifecycleTests(unittest.TestCase):
    def _make_dir(self, prefix="kit-lc-"):
        root = Path(mkdtemp(prefix=prefix))
        self.addCleanup(_rmtree_readonly, root)
        return root

    def _make_node_project(self):
        root = self._make_dir("kit-lc-")
        (root / "package.json").write_text(
            json.dumps({"scripts": {"test": "echo SECRET > ran.txt"}}),
            encoding="utf-8",
        )
        (root / "package-lock.json").write_text("{}", encoding="utf-8")
        (root / "test").mkdir()
        (root / "test/app.test.js").write_text("console.log('ok');\n", encoding="utf-8")
        return root

    def _make_python_cli_project(self, *, init_git=False):
        root = self._make_dir("kit-lc-py-")
        (root / "pyproject.toml").write_text("[project]\nname = 'demo'\n", encoding="utf-8")
        (root / "pytest.py").write_text(
            "import sys, unittest\n"
            "suite = unittest.defaultTestLoader.discover('tests')\n"
            "res = unittest.TextTestRunner(stream=sys.stderr, verbosity=1).run(suite)\n"
            "raise SystemExit(0 if res.wasSuccessful() and res.testsRun > 0 else 1)\n",
            encoding="utf-8",
        )
        (root / "tests").mkdir()
        (root / "tests/test_app.py").write_text(
            "import unittest\n"
            "class AppTest(unittest.TestCase):\n"
            "    def test_sum(self):\n"
            "        self.assertEqual(1 + 1, 2)\n",
            encoding="utf-8",
        )
        if init_git:
            _git(root, "init", "-b", "main")
            _git(root, "config", "user.email", "tester@example.com")
            _git(root, "config", "user.name", "Tester")
            _git(root, "add", ".")
            _git(root, "commit", "-m", "initial commit")
        return root

    def _snapshot_tree(self, root):
        return {
            p.relative_to(root).as_posix(): p.read_bytes()
            for p in sorted(root.rglob("*"))
            if p.is_file() and ".git" not in p.parts
        }

    def test_normal_path_to_ready_and_read_only_repeated_status(self):
        root = self._make_node_project()
        before_bytes = self._snapshot_tree(root)

        # Repeated status queries keep target byte-for-byte unchanged and never execute scripts
        s1 = json.loads(invoke_kit("status", root).stdout)
        s2 = json.loads(invoke_kit("status", root).stdout)
        self.assertEqual(s1["state"], "ASSESSED")
        self.assertEqual(s1, s2)
        self.assertEqual(before_bytes, self._snapshot_tree(root))
        self.assertFalse((root / "ran.txt").exists())

        # Out-of-order transition rejected
        self.assertFalse(evaluate_transition("UNINITIALIZED", "APPLIED", s1)["allowed"])
        self.assertFalse(evaluate_transition("ASSESSED", "READY", s1)["allowed"])

        # Plan, apply, and verify via real emitted plan and matching workspace snapshot -> READY
        plan_dir = self._make_dir("kit-lc-plan-")
        plan_path = plan_dir / "plan.json"
        invoke_kit("plan", root, "--check", "node-test", "--plan-out", plan_path)
        invoke_kit("apply", root, "--plan", plan_path)
        plan = json.loads(plan_path.read_text(encoding="utf-8"))
        raw_cfg = (root / ".agent-harness/checks.json").read_bytes()
        cfg_sha = hashlib.sha256(raw_cfg).hexdigest()
        live_head, live_dirty, live_snap = compute_workspace_evidence(root, raw_cfg)
        assess = inspect_root(root)
        receipt = {
            "run": "run-1",
            "head": live_head,
            "dirty": live_dirty,
            "input_snapshot_sha256": live_snap,
            "config_sha256": cfg_sha,
            "policy_sha256": None,
            "status": "PASS",
            "results": [{"id": "node-test", "status": "PASS"}],
            "missing_mandatory_ids": [],
            "scope_mismatch": False,
        }
        approval = {"approved": True, "plan_digest": plan["plan_digest"], "receipt_run_id": "run-1"}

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
        self.assertEqual(derived["plan_digest"], plan["plan_digest"])
        self.assertTrue(evaluate_transition("VERIFIED", "READY", derived)["allowed"])

        # Changing mandatory checks downgrades READY -> APPLIED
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

        # Changing package.json invalidates emitted plan -> ASSESSED
        (root / "package.json").write_text('{"scripts":{"test":"ok2"}}', encoding="utf-8")
        downgraded = derive_adoption_state(root, assessment=assess, plan=plan, receipt=receipt)
        self.assertEqual(downgraded["state"], "ASSESSED")
        self.assertIn("stale_plan_inputs_changed", downgraded["invalidation_reasons"])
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
        self.assertGreaterEqual(inv["checked_cases"], 16)

        # Intentionally weakened transition functions are caught by invariant explorer
        def weakened_scaffold(target_root, **kwargs):
            res = derive_adoption_state(target_root, **kwargs)
            if res["explicit_scaffold"]:
                res["state"] = "READY"
            return res

        caught = explore_lifecycle_invariants(derive_fn=weakened_scaffold)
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

        def weakened_policy_omission(target_root, **kwargs):
            res = derive_adoption_state(target_root, **kwargs)
            if "missing_required_policy" in res.get("invalidation_reasons", []):
                res["state"] = "READY"
            return res

        caught_pol = explore_lifecycle_invariants(derive_fn=weakened_policy_omission)
        self.assertFalse(caught_pol["passed"])
        self.assertTrue(caught_pol["violations"])

        # v1 checks.json with scope or policy_digest is rejected as invalid_checks_json
        v1_bad = self._make_node_project()
        (v1_bad / ".agent-harness").mkdir()
        (v1_bad / ".agent-harness/verify.py").write_text("# stub\n", encoding="utf-8")
        (v1_bad / ".agent-harness/checks.json").write_text(
            json.dumps({"version": 1, "scope": "illegal-in-v1", "checks": [{"id": "node-test", "argv": ["npm", "test"]}]}),
            encoding="utf-8",
        )
        st_v1_bad = derive_adoption_state(v1_bad)
        self.assertTrue(st_v1_bad["incomplete_install"])
        self.assertIn("invalid_checks_json", st_v1_bad["invalidation_reasons"])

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

        # 2. Legacy unsigned native_gate_configured dicts are rejected (no fake-plan bypass)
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
        self.assertEqual(st_native["adoption_mode"], "none")
        self.assertFalse(st_native["evidence"]["planned"])
        self.assertFalse(st_native["evidence"]["applied"])
        self.assertIn("invalid_plan_artifact", st_native["invalidation_reasons"])
        self.assertEqual(st_native["state"], "ASSESSED")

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

        # 4. bundle_only + fingerprint change on bundle install/modify/corrupt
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
        st_native_bundle = derive_adoption_state(
            root,
            assessment=assess_bundle,
            plan={
                "target_fingerprint": fp_bundle,
                "assessment_digest": a_dig,
                "checks": ["node-test"],
                "native_gate_configured": True,
            },
        )
        self._assert_matches_lifecycle_schema(st_native_bundle, schema)
        self.assertEqual(st_native_bundle["adoption_mode"], "bundle_only")
        self.assertTrue(st_native_bundle["bundle_only"])
        self.assertFalse(st_native_bundle["evidence"]["applied"])
        self.assertIn("invalid_plan_artifact", st_native_bundle["invalidation_reasons"])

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

        def bound_receipt():
            head, dirty, snap = compute_workspace_evidence(root, cfg_bytes)
            return {
                "run": "r1",
                "status": "PASS",
                "config_sha256": cfg_sha,
                "head": head,
                "dirty": dirty,
                "input_snapshot_sha256": snap,
                "results": [{"id": "node-test", "status": "PASS"}],
            }

        good_receipt = bound_receipt()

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

        # 6. gate_only (bundle removal changes the workspace snapshot, so a fresh bound receipt is required)
        shutil.rmtree(root / ".agent-harness/kit")
        st_gate_stale = derive_adoption_state(root, receipt=good_receipt)
        self.assertEqual(st_gate_stale["state"], "APPLIED")
        self.assertIn("stale_receipt_snapshot_mismatch", st_gate_stale["invalidation_reasons"])
        st_gate_only = derive_adoption_state(root, receipt=bound_receipt())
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

    def test_real_cli_git_clean_changed_failed_restored_and_dirty_to_dirty(self):
        root = self._make_python_cli_project(init_git=True)
        outside = self._make_dir("kit-lc-out-")
        plan_path = outside / "plan.json"
        rec1_path = outside / "rec1.json"
        rec2_path = outside / "rec2.json"
        rec3_path = outside / "rec3.json"
        rec4_path = outside / "rec4.json"
        app_path = outside / "approval.json"
        env = {"PYTHONPATH": str(root)}

        # 1. Real CLI plan -> apply -> commit clean harness
        invoke_kit("plan", root, "--check", "pytest", "--plan-out", plan_path)
        invoke_kit("apply", root, "--plan", plan_path)
        _git(root, "add", ".agent-harness", "AGENTS.md")
        _git(root, "commit", "-m", "add harness")
        clean_head = _git(root, "rev-parse", "HEAD")

        plan_obj = json.loads(plan_path.read_text(encoding="utf-8"))
        rec1 = invoke_verify(root, code=0, env=env)
        rec1_path.write_text(json.dumps(rec1, indent=2), encoding="utf-8")
        self.assertEqual(rec1["status"], "PASS")
        self.assertEqual(rec1["head"], clean_head)
        self.assertIs(rec1["dirty"], False)

        # Emitted plan_digest works directly in --require-approval and repeated status is read-only
        app_path.write_text(
            json.dumps({"approved": True, "plan_digest": plan_obj["plan_digest"], "receipt_run_id": rec1["run"]}),
            encoding="utf-8",
        )
        before_tree = self._snapshot_tree(root)
        st_ready_1 = json.loads(
            invoke_kit(
                "status", root, "--plan", plan_path, "--receipt", rec1_path, "--approval", app_path, "--require-approval"
            ).stdout
        )
        st_ready_2 = json.loads(
            invoke_kit(
                "status", root, "--plan", plan_path, "--receipt", rec1_path, "--approval", app_path, "--require-approval"
            ).stdout
        )
        self.assertEqual(st_ready_1["state"], "READY")
        self.assertEqual(st_ready_1["plan_digest"], plan_obj["plan_digest"])
        self.assertEqual(st_ready_1, st_ready_2)
        self.assertEqual(before_tree, self._snapshot_tree(root))

        # 2. Commit a failing edit to nested tests/test_app.py -> old receipt MUST be invalidated
        original_test = (root / "tests/test_app.py").read_text(encoding="utf-8")
        (root / "tests/test_app.py").write_text(
            "import unittest\n"
            "class AppTest(unittest.TestCase):\n"
            "    def test_sum(self):\n"
            "        self.assertEqual(1 + 1, 999)\n",
            encoding="utf-8",
        )
        _git(root, "add", "tests/test_app.py")
        _git(root, "commit", "-m", "break nested test")

        st_stale = json.loads(invoke_kit("status", root, "--plan", plan_path, "--receipt", rec1_path).stdout)
        self.assertEqual(st_stale["state"], "APPLIED")
        self.assertIn("stale_receipt_head_mismatch", st_stale["invalidation_reasons"])
        self.assertIn("stale_receipt_snapshot_mismatch", st_stale["invalidation_reasons"])

        rec2 = invoke_verify(root, code=1, env=env)
        rec2_path.write_text(json.dumps(rec2, indent=2), encoding="utf-8")
        self.assertEqual(rec2["status"], "FAIL")
        self.assertNotEqual(rec2["input_snapshot_sha256"], rec1["input_snapshot_sha256"])
        st_fail = json.loads(invoke_kit("status", root, "--plan", plan_path, "--receipt", rec2_path).stdout)
        self.assertEqual(st_fail["state"], "APPLIED")
        self.assertIn("verification_not_pass:FAIL", st_fail["invalidation_reasons"])

        # 3. Restore exact original file bytes via new commit -> old receipt R1 STILL cannot restore READY
        (root / "tests/test_app.py").write_text(original_test, encoding="utf-8")
        _git(root, "add", "tests/test_app.py")
        _git(root, "commit", "-m", "restore nested test")
        restored_head = _git(root, "rev-parse", "HEAD")
        self.assertNotEqual(restored_head, clean_head)

        st_replay = json.loads(invoke_kit("status", root, "--plan", plan_path, "--receipt", rec1_path).stdout)
        self.assertEqual(st_replay["state"], "APPLIED")
        self.assertIn("stale_receipt_head_mismatch", st_replay["invalidation_reasons"])

        # Fresh verify on restored commit restores READY
        rec3 = invoke_verify(root, code=0, env=env)
        rec3_path.write_text(json.dumps(rec3, indent=2), encoding="utf-8")
        self.assertEqual(rec3["status"], "PASS")
        self.assertEqual(rec3["head"], restored_head)
        st_restored = json.loads(invoke_kit("status", root, "--plan", plan_path, "--receipt", rec3_path).stdout)
        self.assertEqual(st_restored["state"], "READY")

        # 4. Dirty-to-dirty changes (same HEAD, dirty=True before and after) + untracked nested file
        (root / "tests/test_app.py").write_text(original_test + "# dirty pass v1\n", encoding="utf-8")
        rec4 = invoke_verify(root, code=0, env=env)
        rec4_path.write_text(json.dumps(rec4, indent=2), encoding="utf-8")
        self.assertIs(rec4["dirty"], True)
        self.assertEqual(
            json.loads(invoke_kit("status", root, "--plan", plan_path, "--receipt", rec4_path).stdout)["state"],
            "READY",
        )

        # Edit nested file again while still dirty at same HEAD -> invalidated by snapshot mismatch
        (root / "tests/test_app.py").write_text(original_test + "# dirty pass v2\n", encoding="utf-8")
        st_d2d = json.loads(invoke_kit("status", root, "--plan", plan_path, "--receipt", rec4_path).stdout)
        self.assertEqual(st_d2d["state"], "APPLIED")
        self.assertIn("stale_receipt_snapshot_mismatch", st_d2d["invalidation_reasons"])

        # Revert edit to v1, then add a brand-new untracked nested file -> invalidated by snapshot mismatch
        (root / "tests/test_app.py").write_text(original_test + "# dirty pass v1\n", encoding="utf-8")
        (root / "tests/nested").mkdir()
        (root / "tests/nested/extra.py").write_text("X = 1\n", encoding="utf-8")
        st_untracked = json.loads(invoke_kit("status", root, "--plan", plan_path, "--receipt", rec4_path).stdout)
        self.assertEqual(st_untracked["state"], "APPLIED")
        self.assertIn("stale_receipt_snapshot_mismatch", st_untracked["invalidation_reasons"])

    def test_real_cli_nongit_and_generated_evidence_non_invalidation(self):
        # Non-Git target: redirected verify.py > receipt.json + in-root approval + caches do not invalidate READY
        root = self._make_python_cli_project(init_git=False)
        outside = self._make_dir("kit-lc-ng-out-")
        plan_path = outside / "plan.json"
        env = {"PYTHONPATH": str(root)}

        invoke_kit("plan", root, "--check", "pytest", "--plan-out", plan_path)
        invoke_kit("apply", root, "--plan", plan_path)
        plan_obj = json.loads(plan_path.read_text(encoding="utf-8"))

        # Redirect stdout directly into target/receipt.json
        in_root_receipt = root / "receipt.json"
        rec_redir = invoke_verify(root, code=0, env=env, stdout_path=in_root_receipt)
        self.assertIsNone(rec_redir["head"])
        self.assertIsNone(rec_redir["dirty"])

        # Write approval.json inside non-Git target AND add transient __pycache__ artifact
        in_root_approval = root / "approval.json"
        in_root_approval.write_text(
            json.dumps({
                "approved": True,
                "plan_digest": plan_obj["plan_digest"],
                "receipt_run_id": rec_redir["run"],
                "head": None,
            }),
            encoding="utf-8",
        )
        (root / "tests/__pycache__").mkdir(exist_ok=True)
        (root / "tests/__pycache__/test_app.cpython-312.pyc").write_bytes(b"\x00\x01cache")

        st_ng_redir = json.loads(
            invoke_kit(
                "status",
                root,
                "--plan",
                plan_path,
                "--receipt",
                in_root_receipt,
                "--approval",
                in_root_approval,
                "--require-approval",
            ).stdout
        )
        self.assertEqual(st_ng_redir["state"], "READY")

        # Non-Git target rejects non-null approval head binding
        in_root_approval.write_text(
            json.dumps({
                "approved": True,
                "plan_digest": plan_obj["plan_digest"],
                "receipt_run_id": rec_redir["run"],
                "head": "a" * 40,
            }),
            encoding="utf-8",
        )
        st_ng_bad_head = json.loads(
            invoke_kit(
                "status",
                root,
                "--plan",
                plan_path,
                "--receipt",
                in_root_receipt,
                "--approval",
                in_root_approval,
                "--require-approval",
            ).stdout
        )
        self.assertEqual(st_ng_bad_head["state"], "VERIFIED")
        self.assertIn("unrelated_approval_head_mismatch", st_ng_bad_head["invalidation_reasons"])

        # Post-verify write of receipt into non-Git target (captured via pipe, written after verify exits)
        in_root_receipt.unlink()
        in_root_approval.unlink()
        rec_pipe = invoke_verify(root, code=0, env=env)
        post_rec_path = root / ".agent-harness/last-receipt.json"
        post_rec_path.write_text(json.dumps(rec_pipe, indent=2), encoding="utf-8")
        st_ng_post = json.loads(
            invoke_kit("status", root, "--plan", plan_path, "--receipt", post_rec_path).stdout
        )
        self.assertEqual(st_ng_post["state"], "READY")

        # Overwriting a pre-existing hashed file in non-Git target with receipt JSON MUST STILL FAIL
        orig_test = (root / "tests/test_app.py").read_text(encoding="utf-8")
        (root / "tests/test_app.py").write_text(json.dumps(rec_pipe), encoding="utf-8")
        st_overwrite = json.loads(
            invoke_kit("status", root, "--plan", plan_path, "--receipt", root / "tests/test_app.py").stdout
        )
        self.assertEqual(st_overwrite["state"], "APPLIED")
        self.assertIn("stale_receipt_snapshot_mismatch", st_overwrite["invalidation_reasons"])

        # Restore file, verify nested untracked addition invalidates, then re-verify restores READY
        (root / "tests/test_app.py").write_text(orig_test, encoding="utf-8")
        post_rec_path.unlink()
        (root / "tests/new_case.py").write_text("VALUE = 42\n", encoding="utf-8")
        outside_rec = outside / "rec_pipe.json"
        outside_rec.write_text(json.dumps(rec_pipe), encoding="utf-8")
        st_ng_drift = json.loads(invoke_kit("status", root, "--plan", plan_path, "--receipt", outside_rec).stdout)
        self.assertEqual(st_ng_drift["state"], "APPLIED")
        self.assertIn("stale_receipt_snapshot_mismatch", st_ng_drift["invalidation_reasons"])

        rec_fresh = invoke_verify(root, code=0, env=env)
        outside_rec.write_text(json.dumps(rec_fresh), encoding="utf-8")
        self.assertEqual(
            json.loads(invoke_kit("status", root, "--plan", plan_path, "--receipt", outside_rec).stdout)["state"],
            "READY",
        )

        # Git target: verify.py > target/receipt.json + untracked approval.json stays clean (dirty=False) & READY,
        # while overwriting a tracked file with receipt JSON fails closed.
        groot = self._make_python_cli_project(init_git=True)
        gout = self._make_dir("kit-lc-g-out-")
        gplan = gout / "plan.json"
        invoke_kit("plan", groot, "--check", "pytest", "--plan-out", gplan)
        invoke_kit("apply", groot, "--plan", gplan)
        _git(groot, "add", ".agent-harness", "AGENTS.md")
        _git(groot, "commit", "-m", "commit harness")
        gplan_obj = json.loads(gplan.read_text(encoding="utf-8"))

        g_in_rec = groot / "receipt.json"
        g_rec = invoke_verify(groot, code=0, env={"PYTHONPATH": str(groot)}, stdout_path=g_in_rec)
        self.assertIs(g_rec["dirty"], False)
        g_in_app = groot / "approval.json"
        g_in_app.write_text(
            json.dumps({"approved": True, "plan_digest": gplan_obj["plan_digest"], "receipt_run_id": g_rec["run"]}),
            encoding="utf-8",
        )
        st_git_ev = json.loads(
            invoke_kit(
                "status",
                groot,
                "--plan",
                gplan,
                "--receipt",
                g_in_rec,
                "--approval",
                g_in_app,
                "--require-approval",
            ).stdout
        )
        self.assertEqual(st_git_ev["state"], "READY")

        # Overwriting tracked file with receipt JSON cannot hide dirty/snapshot mismatch in Git
        (groot / "tests/test_app.py").write_text(json.dumps(g_rec), encoding="utf-8")
        st_git_tracked_overwrite = json.loads(
            invoke_kit("status", groot, "--plan", gplan, "--receipt", groot / "tests/test_app.py").stdout
        )
        self.assertEqual(st_git_tracked_overwrite["state"], "APPLIED")
        self.assertIn("stale_receipt_dirty_mismatch", st_git_tracked_overwrite["invalidation_reasons"])
        self.assertIn("stale_receipt_snapshot_mismatch", st_git_tracked_overwrite["invalidation_reasons"])

    def test_mandatory_approval_bindings_policy_split_and_malformed_receipts(self):
        root = self._make_python_cli_project(init_git=True)
        outside = self._make_dir("kit-lc-app-out-")
        team_pol = outside / "team-policy.json"
        team_pol.write_text(
            json.dumps({
                "version": 1,
                "scope": "python-app",
                "owner": "team-a",
                "review_required": True,
                "mandatory_checks": [{"id": "pytest", "min_evidence": "command"}],
            }),
            encoding="utf-8",
        )
        other_team_pol = outside / "other-team-policy.json"
        other_team_pol.write_text(
            json.dumps({
                "version": 1,
                "scope": "python-app",
                "owner": "team-b",
                "review_required": True,
                "mandatory_checks": [{"id": "pytest", "min_evidence": "command"}],
            }),
            encoding="utf-8",
        )
        gate_pol = outside / "gate-policy.json"
        gate_pol.write_text(json.dumps({"version": 1, "mandatory_ids": ["pytest"]}), encoding="utf-8")

        plan_path = outside / "plan.json"
        invoke_kit("plan", root, "--check", "pytest", "--policy", team_pol, "--plan-out", plan_path)
        invoke_kit("apply", root, "--plan", plan_path, "--policy", team_pol)
        _git(root, "add", ".agent-harness", "AGENTS.md")
        _git(root, "commit", "-m", "commit harness")

        plan_obj = json.loads(plan_path.read_text(encoding="utf-8"))
        # Omitting --policy or substituting a legacy/different policy on a policy-bound checks.json fails closed
        rec_no_pol = invoke_verify(root, code=2, env={"PYTHONPATH": str(root)})
        self.assertEqual(rec_no_pol["status"], "NOT_RUN")
        rec_legacy_sub = invoke_verify(root, "--policy", gate_pol, code=2, env={"PYTHONPATH": str(root)})
        self.assertEqual(rec_legacy_sub["status"], "NOT_RUN")

        # Same reconciled team policy passes verify.py and emits matching policy_digest alongside distinct raw policy_sha256
        rec = invoke_verify(root, "--policy", team_pol, code=0, env={"PYTHONPATH": str(root)})
        rec_path = outside / "rec.json"
        rec_path.write_text(json.dumps(rec, indent=2), encoding="utf-8")
        self.assertEqual(rec["policy_digest"], plan_obj["policy_digest"])
        self.assertNotEqual(plan_obj["policy_digest"], rec["policy_sha256"])

        def _status_with(approval_obj, *, with_plan=True, with_policy=team_pol, require_flag=True):
            args = ["status", root, "--receipt", rec_path]
            if require_flag:
                args.append("--require-approval")
            if with_plan:
                args.extend(["--plan", plan_path])
            if with_policy is not None:
                args.extend(["--policy", with_policy])
            if approval_obj is not None:
                ap = outside / "app.json"
                ap.write_text(json.dumps(approval_obj), encoding="utf-8")
                args.extend(["--approval", ap])
            return json.loads(invoke_kit(*args).stdout)

        # 0. Omitting --policy on a policy-bound plan/gate fails closed (missing_required_policy)
        st_omit_pol = _status_with(
            {"approved": True, "plan_digest": plan_obj["plan_digest"], "receipt_run_id": rec["run"]},
            with_policy=None,
        )
        self.assertEqual(st_omit_pol["state"], "ASSESSED")
        self.assertIn("missing_required_policy", st_omit_pol["invalidation_reasons"])

        # 1. Missing approval -> VERIFIED (enforced even without --require-approval flag because review_required=true)
        st = _status_with(None, require_flag=False)
        self.assertEqual(st["state"], "VERIFIED")
        self.assertIn("missing_policy_approval", st["invalidation_reasons"])

        # 2. Unbound {"approved": true} -> VERIFIED with missing plan & receipt bindings
        st = _status_with({"approved": True})
        self.assertEqual(st["state"], "VERIFIED")
        self.assertIn("missing_approval_plan_binding", st["invalidation_reasons"])
        self.assertIn("missing_approval_receipt_binding", st["invalidation_reasons"])

        # 3. Missing --plan with --require-approval -> VERIFIED (missing_plan_for_approval)
        st = _status_with(
            {"approved": True, "plan_digest": plan_obj["plan_digest"], "receipt_run_id": rec["run"]},
            with_plan=False,
        )
        self.assertEqual(st["state"], "VERIFIED")
        self.assertIn("missing_plan_for_approval", st["invalidation_reasons"])

        # 4. Stale/wrong plan_digest and receipt_run_id collected together without short-circuiting
        st = _status_with({"approved": True, "plan_digest": "0" * 64, "receipt_run_id": "other-run"})
        self.assertEqual(st["state"], "VERIFIED")
        self.assertIn("stale_approval_plan_mismatch", st["invalidation_reasons"])
        self.assertIn("stale_approval_receipt_mismatch", st["invalidation_reasons"])

        # 5. Optional bindings checked strictly by key presence (blank, null, wrong values rejected)
        base_ok = {"approved": True, "plan_digest": plan_obj["plan_digest"], "receipt_run_id": rec["run"]}
        optional_negatives = [
            ("target_root_sha256", "", "unrelated_approval_target_mismatch"),
            ("target_root_sha256", None, "unrelated_approval_target_mismatch"),
            ("target_root_sha256", "0" * 64, "unrelated_approval_target_mismatch"),
            ("config_sha256", "", "unrelated_approval_config_mismatch"),
            ("config_sha256", "0" * 64, "unrelated_approval_config_mismatch"),
            ("input_snapshot_sha256", "", "unrelated_approval_snapshot_mismatch"),
            ("input_snapshot_sha256", "0" * 64, "unrelated_approval_snapshot_mismatch"),
            ("head", "", "unrelated_approval_head_mismatch"),
            ("head", None, "unrelated_approval_head_mismatch"),
            ("head", "f" * 40, "unrelated_approval_head_mismatch"),
            # Swapping team policy_digest and gate policy_sha256 fails closed
            ("policy_digest", rec["policy_sha256"], "unrelated_approval_policy_mismatch"),
            ("policy_sha256", plan_obj["policy_digest"], "unrelated_approval_policy_mismatch"),
            ("policy_digest", "", "unrelated_approval_policy_mismatch"),
            ("policy_sha256", None, "unrelated_approval_policy_mismatch"),
        ]
        for key, bad_val, expected_reason in optional_negatives:
            st = _status_with({**base_ok, key: bad_val}, with_policy=team_pol)
            self.assertEqual(st["state"], "VERIFIED", (key, bad_val, st))
            self.assertIn(expected_reason, st["invalidation_reasons"], (key, bad_val, st))

        # 6. Mismatched --policy passed to status invalidates plan
        st_bad_pol = _status_with(base_ok, with_policy=other_team_pol)
        self.assertEqual(st_bad_pol["state"], "ASSESSED")
        self.assertIn("plan_policy_mismatch", st_bad_pol["invalidation_reasons"])

        # 7. Exact matching full approval (including separated policy_digest and policy_sha256) -> READY
        full_ok = {
            **base_ok,
            "target_root_sha256": plan_obj["target_root_sha256"],
            "config_sha256": rec["config_sha256"],
            "input_snapshot_sha256": rec["input_snapshot_sha256"],
            "head": rec["head"],
            "policy_digest": plan_obj["policy_digest"],
            "policy_sha256": rec["policy_sha256"],
        }
        st_full = _status_with(full_ok, with_policy=team_pol)
        self.assertEqual(st_full["state"], "READY")
        self.assertEqual(st_full["invalidation_reasons"], [])

        # 8. Extra FAIL row alongside passing required check ID + bool tests_executed rejected
        eff_pol, eff_dig, eff_excs = resolve_effective_policy(team_pol.read_bytes())
        bad_extra_row = dict(rec, results=[{"id": "pytest", "status": "PASS"}, {"id": "extra", "status": "FAIL"}])
        st_extra = derive_adoption_state(
            root,
            plan=plan_obj,
            receipt=bad_extra_row,
            effective_policy=eff_pol,
            policy_digest=eff_dig,
            active_exceptions=eff_excs,
        )
        self.assertEqual(st_extra["state"], "APPLIED")
        self.assertIn("non_pass_result_entry", st_extra["invalidation_reasons"])

        bad_bool_junit = dict(
            rec,
            results=[{"id": "pytest", "kind": "junit", "status": "PASS", "tests_executed": True}],
        )
        st_bool = derive_adoption_state(
            root,
            plan=plan_obj,
            receipt=bad_bool_junit,
            effective_policy=eff_pol,
            policy_digest=eff_dig,
            active_exceptions=eff_excs,
        )
        self.assertEqual(st_bool["state"], "APPLIED")
        self.assertIn("junit_zero_executed_tests", st_bool["invalidation_reasons"])

