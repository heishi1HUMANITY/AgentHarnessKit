import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import mkdtemp
import unittest
from unittest import mock

import tools.installer as installer_mod
from tools.installer import inspect_harness_layout, inspect_skill_bundle
from tools.kit import _canonical_sha256, verify_plan_and_render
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

    def _make_python_project(self, prefix="bundle-py-"):
        proj = self._make_dir(prefix)
        (proj / "pyproject.toml").write_text("[project]\nname='sample'\n", encoding="utf-8")
        (proj / "tests").mkdir()
        (proj / "tests/test_ok.py").write_text(
            "import unittest\nclass Ok(unittest.TestCase):\n    def test_ok(self): self.assertTrue(True)\n",
            encoding="utf-8",
        )
        (proj / "pytest.py").write_text(
            "import sys, unittest\n"
            "res = unittest.TextTestRunner(verbosity=1).run(unittest.defaultTestLoader.discover('tests'))\n"
            "sys.exit(0 if res.wasSuccessful() else 1)\n",
            encoding="utf-8",
        )
        return proj

    def test_partial_adoption_ordering_bundle_then_gate_and_verify(self):
        proj = self._make_python_project("order1-")
        out_dir = self._make_dir("order1-out-")
        plan_path = out_dir / "plan.json"
        receipt_path = out_dir / "receipt.json"
        fake_receipt_path = out_dir / "fake-receipt.json"

        # 1. Bundle first -> valid partial adoption
        bundled = json.loads(invoke_kit("bundle", proj, "--apply").stdout)
        self.assertEqual(bundled["status"], "APPLIED")
        agents_before = (proj / "AGENTS.md").read_bytes()
        index_before = (proj / ".agent-harness/kit/INDEX.md").read_bytes()

        st_bundle = json.loads(invoke_kit("status", proj).stdout)
        self.assertEqual(st_bundle["state"], "ASSESSED")
        self.assertFalse(st_bundle["incomplete_install"])
        self.assertTrue(st_bundle["bundle_only"])
        self.assertTrue(st_bundle["skill_bundle_installed"])
        self.assertEqual(st_bundle["bundle_status"], "valid")
        self.assertEqual(st_bundle["adoption_mode"], "bundle_only")
        self.assertNotIn("incomplete_install", st_bundle["invalidation_reasons"])
        self.assertIn("verification_gate_not_installed", st_bundle["invalidation_reasons"])

        # READY remains unreachable for bundle-only even with a synthetic PASS receipt
        fake_receipt_path.write_text(
            json.dumps({"run": "fake-1", "status": "PASS", "results": [{"id": "pytest", "status": "PASS"}]}),
            encoding="utf-8",
        )
        st_fake = json.loads(invoke_kit("status", proj, "--receipt", fake_receipt_path).stdout)
        self.assertEqual(st_fake["state"], "ASSESSED")
        self.assertTrue(st_fake["bundle_only"])

        diag_bundle = json.loads(invoke_kit("diagnose", proj).stdout)
        self.assertEqual(diag_bundle["status"], "BUNDLE_ONLY")
        self.assertEqual(diag_bundle["adoption_mode"], "bundle_only")
        self.assertEqual(diag_bundle["bundle_status"], "valid")
        self.assertEqual(diag_bundle["issues"], [])
        self.assertTrue(diag_bundle["bundle_skills"])

        uplan_err = invoke_kit("upgrade-plan", proj, code=1)
        self.assertIn("BUNDLE_ONLY", uplan_err.stderr)

        # 2. Plan & apply verification gate alongside existing bundle
        plan_proc = invoke_kit("plan", proj, "--check", "pytest", "--plan-out", plan_path)
        self.assertIn("Existing .agent-harness/kit skill bundle preserved.", plan_proc.stdout)
        plan_data = json.loads(plan_path.read_text(encoding="utf-8"))
        self.assertEqual(plan_data["preserved_paths"], [".agent-harness/kit", "AGENTS.md"])

        st_planned = json.loads(invoke_kit("status", proj, "--plan", plan_path).stdout)
        self.assertEqual(st_planned["state"], "PLANNED")
        self.assertFalse(st_planned["incomplete_install"])
        self.assertTrue(st_planned["bundle_only"])
        self.assertEqual(st_planned["adoption_mode"], "bundle_only")

        apply_proc = invoke_kit("apply", proj, "--plan", plan_path)
        self.assertIn("Existing .agent-harness/kit skill bundle preserved.", apply_proc.stdout)
        self.assertEqual((proj / "AGENTS.md").read_bytes(), agents_before)
        self.assertEqual((proj / ".agent-harness/kit/INDEX.md").read_bytes(), index_before)
        self.assertTrue((proj / ".agent-harness/checks.json").is_file())
        self.assertTrue((proj / ".agent-harness/verify.py").is_file())
        self.assertTrue(verify_distributed_bundle(proj)["valid"])

        st_applied = json.loads(invoke_kit("status", proj, "--plan", plan_path).stdout)
        self.assertEqual(st_applied["state"], "APPLIED")
        self.assertFalse(st_applied["bundle_only"])
        self.assertTrue(st_applied["skill_bundle_installed"])
        self.assertEqual(st_applied["bundle_status"], "valid")
        self.assertEqual(st_applied["adoption_mode"], "gate_and_bundle")

        # 3. Execute verify.py -> PASS -> READY
        vproc = subprocess.run(
            [sys.executable, "-X", "utf8", str(proj / ".agent-harness/verify.py")],
            env=dict(os.environ, PYTHONPATH=str(proj)),
            capture_output=True,
            encoding="utf-8",
            errors="replace",
        )
        self.assertEqual(vproc.returncode, 0, (vproc.stdout, vproc.stderr))
        receipt = json.loads(vproc.stdout)
        self.assertEqual(receipt["status"], "PASS")
        receipt_path.write_text(vproc.stdout, encoding="utf-8")

        st_ready = json.loads(invoke_kit("status", proj, "--receipt", receipt_path).stdout)
        self.assertEqual(st_ready["state"], "READY")
        self.assertEqual(st_ready["adoption_mode"], "gate_and_bundle")
        self.assertFalse(st_ready["bundle_only"])
        self.assertTrue(st_ready["skill_bundle_installed"])
        self.assertEqual(st_ready["bundle_status"], "valid")
        self.assertEqual(st_ready["invalidation_reasons"], [])
        self.assertTrue(verify_distributed_bundle(proj)["valid"])

    def test_partial_adoption_ordering_gate_then_bundle_diagnose_and_upgrade(self):
        proj = self._make_python_project("order2-")
        out_dir = self._make_dir("order2-out-")
        plan_path = out_dir / "plan.json"
        uplan_path = out_dir / "uplan.json"

        invoke_kit("plan", proj, "--check", "pytest", "--plan-out", plan_path)
        invoke_kit("apply", proj, "--plan", plan_path)
        bundled = json.loads(invoke_kit("bundle", proj, "--apply").stdout)
        self.assertEqual(bundled["status"], "APPLIED")
        self.assertTrue(verify_distributed_bundle(proj)["valid"])

        # Fresh v2 install alongside bundle starts CURRENT
        diag_fresh = json.loads(invoke_kit("diagnose", proj).stdout)
        self.assertEqual(diag_fresh["status"], "CURRENT")
        self.assertEqual(diag_fresh["config_version"], 2)
        self.assertEqual(diag_fresh["adoption_mode"], "gate_and_bundle")
        self.assertEqual(diag_fresh["bundle_status"], "valid")
        self.assertEqual(json.loads(invoke_kit("upgrade-plan", proj).stdout)["status"], "ALREADY_CURRENT")

        # Existing legacy v1 checks.json alongside bundle diagnoses OUTDATED and upgrades cleanly to v2
        (proj / ".agent-harness/checks.json").write_text(
            json.dumps({"version": 1, "checks": [{"id": "pytest", "argv": ["{python}", "-m", "pytest"]}]}, indent=2) + "\n",
            encoding="utf-8",
        )
        diag1 = json.loads(invoke_kit("diagnose", proj).stdout)
        self.assertEqual(diag1["status"], "OUTDATED")
        self.assertEqual(diag1["adoption_mode"], "gate_and_bundle")
        self.assertEqual(diag1["bundle_status"], "valid")

        uplan = json.loads(invoke_kit("upgrade-plan", proj, "--plan-out", uplan_path).stdout)
        self.assertEqual(uplan["status"], "UPGRADE_PLANNED")
        self.assertEqual(uplan["conflicts"], [])

        up = json.loads(invoke_kit("upgrade", proj, "--plan", uplan_path, "--apply").stdout)
        self.assertEqual(up["status"], "UPGRADED")
        self.assertTrue(verify_distributed_bundle(proj)["valid"])

        diag2 = json.loads(invoke_kit("diagnose", proj).stdout)
        self.assertEqual(diag2["status"], "CURRENT")
        self.assertEqual(diag2["adoption_mode"], "gate_and_bundle")
        self.assertEqual(diag2["bundle_status"], "valid")

        uplan2 = json.loads(invoke_kit("upgrade-plan", proj).stdout)
        self.assertEqual(uplan2["status"], "ALREADY_CURRENT")
        self.assertEqual(uplan2["changes"], {})

    def test_valid_gate_with_invalid_bundle_reports_conflict_and_caps_lifecycle(self):
        proj = self._make_python_project("gate-bad-bundle-")
        out_dir = self._make_dir("gate-bad-bundle-out-")
        plan_path = out_dir / "plan.json"
        uplan_path = out_dir / "uplan.json"
        uplan_conflict_path = out_dir / "uplan-conflict.json"
        receipt_path = out_dir / "receipt.json"

        invoke_kit("plan", proj, "--check", "pytest", "--plan-out", plan_path)
        invoke_kit("apply", proj, "--plan", plan_path)
        invoke_kit("bundle", proj, "--apply")
        invoke_kit("upgrade-plan", proj, "--plan-out", uplan_path)
        invoke_kit("upgrade", proj, "--plan", uplan_path, "--apply")

        vproc = subprocess.run(
            [sys.executable, "-X", "utf8", str(proj / ".agent-harness/verify.py")],
            env=dict(os.environ, PYTHONPATH=str(proj)),
            capture_output=True,
            encoding="utf-8",
            errors="replace",
        )
        self.assertEqual(vproc.returncode, 0, (vproc.stdout, vproc.stderr))
        receipt_path.write_text(vproc.stdout, encoding="utf-8")

        st_ok = json.loads(invoke_kit("status", proj, "--receipt", receipt_path).stdout)
        self.assertEqual(st_ok["state"], "READY")
        self.assertEqual(st_ok["adoption_mode"], "gate_and_bundle")

        # Corrupt .agent-harness/kit/manifest.json while v2 gate remains intact
        (proj / ".agent-harness/kit/manifest.json").write_text("{corrupt", encoding="utf-8")

        st_bad = json.loads(invoke_kit("status", proj, "--receipt", receipt_path).stdout)
        self.assertEqual(st_bad["adoption_mode"], "gate_with_invalid_bundle")
        self.assertEqual(st_bad["bundle_status"], "invalid")
        self.assertFalse(st_bad["skill_bundle_installed"])
        self.assertFalse(st_bad["incomplete_install"])
        self.assertIn("invalid_skill_bundle", st_bad["invalidation_reasons"])
        self.assertEqual(st_bad["state"], "APPLIED")

        diag_bad = json.loads(invoke_kit("diagnose", proj).stdout)
        self.assertEqual(diag_bad["status"], "CONFLICT")
        self.assertEqual(diag_bad["adoption_mode"], "gate_with_invalid_bundle")
        self.assertEqual(diag_bad["bundle_status"], "invalid")

        uplan_bad = json.loads(invoke_kit("upgrade-plan", proj, "--plan-out", uplan_conflict_path).stdout)
        self.assertEqual(uplan_bad["status"], "CONFLICT")
        self.assertEqual(uplan_bad["conflicts"], [".agent-harness/kit"])

        up_bad = json.loads(invoke_kit("upgrade", proj, "--plan", uplan_conflict_path, "--apply", code=1).stdout)
        self.assertEqual(up_bad["status"], "CONFLICT")
        self.assertFalse(up_bad["mutated"])

    def test_negative_collisions_corrupt_bundles_symlinks_leaked_kit_path_and_plan_drift(self):
        # 1. Genuine checks.json collision (alone and alongside valid bundle)
        for with_bundle in (False, True):
            proj = self._make_python_project("neg-checks-")
            if with_bundle:
                invoke_kit("bundle", proj, "--apply")
            else:
                (proj / ".agent-harness").mkdir()
            (proj / ".agent-harness/checks.json").write_text("custom checks\n", encoding="utf-8")
            invoke_kit("plan", proj, "--check", "pytest", code=1)
            self.assertEqual((proj / ".agent-harness/checks.json").read_text(encoding="utf-8"), "custom checks\n")

        # 2. Existing verify.py collision alongside valid bundle
        proj_ver = self._make_python_project("neg-verify-")
        invoke_kit("bundle", proj_ver, "--apply")
        (proj_ver / ".agent-harness/verify.py").write_text("# existing verify\n", encoding="utf-8")
        invoke_kit("plan", proj_ver, "--check", "pytest", code=1)
        self.assertEqual((proj_ver / ".agent-harness/verify.py").read_text(encoding="utf-8"), "# existing verify\n")

        # 3. Unknown entry alongside valid bundle
        proj_unk = self._make_python_project("neg-unk-")
        invoke_kit("bundle", proj_unk, "--apply")
        (proj_unk / ".agent-harness/custom.txt").write_text("team custom\n", encoding="utf-8")
        invoke_kit("plan", proj_unk, "--check", "pytest", code=1)
        st_unk = json.loads(invoke_kit("status", proj_unk).stdout)
        self.assertTrue(st_unk["incomplete_install"])
        self.assertEqual(st_unk["adoption_mode"], "incomplete")
        self.assertEqual(json.loads(invoke_kit("diagnose", proj_unk).stdout)["status"], "INCOMPLETE")

        # 4. Empty .agent-harness directory refused and classified as incomplete
        proj_empty = self._make_python_project("neg-empty-")
        (proj_empty / ".agent-harness").mkdir()
        invoke_kit("plan", proj_empty, "--check", "pytest", code=1)
        self.assertTrue(json.loads(invoke_kit("status", proj_empty).stdout)["incomplete_install"])
        self.assertEqual(json.loads(invoke_kit("diagnose", proj_empty).stdout)["status"], "INCOMPLETE")

        # 5. Forged / corrupt bundles rejected uniformly
        def make_bundled():
            p = self._make_python_project("neg-bundle-")
            invoke_kit("bundle", p, "--skill", "verification-gate", "--apply")
            return p

        def assert_bundle_rejected(p):
            self.assertFalse(verify_distributed_bundle(p)["valid"])
            self.assertFalse(inspect_harness_layout(p)["can_install_gate"])
            invoke_kit("plan", p, "--check", "pytest", code=1)
            st = json.loads(invoke_kit("status", p).stdout)
            self.assertTrue(st["incomplete_install"])
            self.assertEqual(st["bundle_status"], "invalid")
            self.assertEqual(json.loads(invoke_kit("diagnose", p).stdout)["status"], "INCOMPLETE")

        # 5a. Escaping managed_files key
        p_esc = make_bundled()
        m_path = p_esc / ".agent-harness/kit/manifest.json"
        m = json.loads(m_path.read_text(encoding="utf-8"))
        m["managed_files"][".agent-harness/kit/../outside.txt"] = "a" * 64
        m_path.write_text(json.dumps(m), encoding="utf-8")
        assert_bundle_rejected(p_esc)

        # 5b. Non-64-hex digest
        p_hex = make_bundled()
        m_path = p_hex / ".agent-harness/kit/manifest.json"
        m = json.loads(m_path.read_text(encoding="utf-8"))
        m["managed_files"][".agent-harness/kit/INDEX.md"] = "not-a-sha256"
        m_path.write_text(json.dumps(m), encoding="utf-8")
        assert_bundle_rejected(p_hex)

        # 5c. Missing INDEX.md key in managed_files
        p_noidx_key = make_bundled()
        m_path = p_noidx_key / ".agent-harness/kit/manifest.json"
        m = json.loads(m_path.read_text(encoding="utf-8"))
        m["managed_files"].pop(".agent-harness/kit/INDEX.md")
        m_path.write_text(json.dumps(m), encoding="utf-8")
        assert_bundle_rejected(p_noidx_key)

        # 5d. Missing referenced managed file on disk
        p_ghost = make_bundled()
        m_path = p_ghost / ".agent-harness/kit/manifest.json"
        m = json.loads(m_path.read_text(encoding="utf-8"))
        m["managed_files"][".agent-harness/kit/ghost.md"] = "b" * 64
        m_path.write_text(json.dumps(m), encoding="utf-8")
        assert_bundle_rejected(p_ghost)

        # 5e. Missing INDEX.md on disk
        p_noidx = make_bundled()
        (p_noidx / ".agent-harness/kit/INDEX.md").unlink()
        assert_bundle_rejected(p_noidx)

        # 5f. Corrupt manifest.json
        p_badjson = make_bundled()
        (p_badjson / ".agent-harness/kit/manifest.json").write_text("{", encoding="utf-8")
        assert_bundle_rejected(p_badjson)

        # 5g. Empty skills list
        p_noskills = make_bundled()
        m_path = p_noskills / ".agent-harness/kit/manifest.json"
        m = json.loads(m_path.read_text(encoding="utf-8"))
        m["skills"] = []
        m_path.write_text(json.dumps(m), encoding="utf-8")
        assert_bundle_rejected(p_noskills)

        # 5h. Deleted SKILL.md
        p_noskill_file = make_bundled()
        (p_noskill_file / ".agent-harness/kit/skills/verification-gate/SKILL.md").unlink()
        assert_bundle_rejected(p_noskill_file)

        # 5i. kit as regular file
        p_kit_file = self._make_python_project("neg-kitfile-")
        (p_kit_file / ".agent-harness").mkdir()
        (p_kit_file / ".agent-harness/kit").write_text("not a dir\n", encoding="utf-8")
        assert_bundle_rejected(p_kit_file)

        # 6. Leaked absolute KIT path rejected identically across verify_distributed_bundle, status, diagnose, plan
        p_leak = make_bundled()
        idx_p = p_leak / ".agent-harness/kit/INDEX.md"
        idx_p.write_text(idx_p.read_text(encoding="utf-8") + f"\nLeaked: {KIT.resolve()}\n", encoding="utf-8")
        assert_bundle_rejected(p_leak)

        # 7. Deterministic symlink/reparse rejection + live OS symlink check when permitted
        p_sym = make_bundled()
        skills_dir = (p_sym / ".agent-harness/kit/skills").resolve()
        real_check = installer_mod._is_reparse_or_symlink
        with mock.patch.object(
            installer_mod,
            "_is_reparse_or_symlink",
            side_effect=lambda p: True if Path(p).resolve() == skills_dir else real_check(p),
        ):
            res_sym = inspect_skill_bundle(p_sym)
            self.assertFalse(res_sym["valid"])
            self.assertFalse(inspect_harness_layout(p_sym)["can_install_gate"])

        outside_dir = self._make_dir("neg-sym-outside-")
        (outside_dir / "secret.md").write_text("# outside\n", encoding="utf-8")
        sym_path = p_sym / ".agent-harness/kit/link-out"
        try:
            os.symlink(outside_dir, sym_path, target_is_directory=True)
        except OSError:
            pass
        else:
            self.assertFalse(inspect_skill_bundle(p_sym)["valid"])
            self.assertFalse(inspect_harness_layout(p_sym)["can_install_gate"])

        # 8. Plan created before bundle --apply fails closed after bundle --apply;
        #    tampered preserved_paths fails closed even with recomputed plan_digest
        p_drift = self._make_python_project("neg-drift-")
        out_dir = self._make_dir("neg-drift-out-")
        pre_plan = out_dir / "pre-plan.json"
        invoke_kit("plan", p_drift, "--check", "pytest", "--plan-out", pre_plan)
        invoke_kit("bundle", p_drift, "--apply")
        invoke_kit("apply", p_drift, "--plan", pre_plan, code=1)
        self.assertFalse((p_drift / ".agent-harness/checks.json").exists())

        post_plan_path = out_dir / "post-plan.json"
        invoke_kit("plan", p_drift, "--check", "pytest", "--plan-out", post_plan_path)
        tampered = json.loads(post_plan_path.read_text(encoding="utf-8"))
        tampered["preserved_paths"] = ["AGENTS.md"]
        tampered.pop("plan_digest")
        tampered["plan_digest"] = _canonical_sha256(tampered)
        with self.assertRaisesRegex(ValueError, "Preserved paths differ"):
            verify_plan_and_render(p_drift.resolve(), tampered)

    def test_self_contained_markdown_only_bundle_and_unimportable_py_and_tool_path_rejections(self):
        # 1. Default bundle and all-11-skills bundle emit zero .py files, rewrite links/commands, and verify clean
        p_def = self._make_python_project("bundle-default-clean-")
        applied = json.loads(invoke_kit("bundle", p_def, "--apply").stdout)
        self.assertEqual(applied["status"], "APPLIED")
        bundle_root = p_def / ".agent-harness/kit"
        self.assertEqual(list(bundle_root.rglob("*.py")), [])
        index_text = (bundle_root / "INDEX.md").read_text(encoding="utf-8")
        self.assertIn("<KIT>/tools/kit.py", index_text)
        self.assertIn("Python-free", index_text)
        boundary_text = (bundle_root / "examples/boundary.md").read_text(encoding="utf-8")
        self.assertIn('python "<KIT>/examples/demo.py"', boundary_text)
        audit_text = (bundle_root / "skills/harness-audit/SKILL.md").read_text(encoding="utf-8")
        self.assertIn("`<KIT>/tools/maintenance.py`", audit_text)
        self.assertNotIn("../../tools/maintenance.py", audit_text)
        self.assertEqual(verify_distributed_bundle(p_def), {"valid": True, "errors": []})

        p_all = self._make_python_project("bundle-all11-clean-")
        all_skills = sorted(p.parent.name for p in (KIT / "skills").glob("*/SKILL.md"))
        self.assertGreaterEqual(len(all_skills), 11)
        skill_args = [arg for name in all_skills for arg in ("--skill", name)]
        applied_all = json.loads(invoke_kit("bundle", p_all, *skill_args, "--apply").stdout)
        self.assertEqual(applied_all["status"], "APPLIED")
        self.assertEqual(list((p_all / ".agent-harness/kit").rglob("*.py")), [])
        self.assertEqual(verify_distributed_bundle(p_all), {"valid": True, "errors": []})

        def make_bundled(tag):
            p = self._make_python_project(f"bundle-{tag}-")
            invoke_kit("bundle", p, "--skill", "verification-gate", "--apply")
            return p

        def assert_rejected(p, expected_substr):
            ver = verify_distributed_bundle(p)
            self.assertFalse(ver["valid"], (expected_substr, ver))
            self.assertTrue(any(expected_substr in err for err in ver["errors"]), (expected_substr, ver["errors"]))
            self.assertFalse(inspect_harness_layout(p)["can_install_gate"])

        # 2. Unimportable bundled .py files are rejected statically without executing them
        unimportable_cases = [
            ("half-copied", "tools/maintenance.py", "from tools.installer import BUNDLE_DIR\n", "unresolved import"),
            ("dotted-missing", "tools/use_missing.py", "import tools.missing_mod\n", "unresolved import"),
            ("ns-star", "tools/star.py", "from tools import *\n", "unresolved import"),
            ("rel-stdlib-shadow", "tools/rel_os.py", "from .os import path\n", "unresolved relative import"),
            ("rel-escape", "tools/rel_esc.py", "from ... import outside\n", "escapes bundle root"),
            ("rel-root-nopkg", "tools/rel_root.py", "from .. import helper\n", "non-package bundle root"),
            ("syntax-err", "tools/broken.py", "def broken(:\n    pass\n", "syntax error"),
        ]
        for tag, rel_py, source, substr in unimportable_cases:
            p = make_bundled(tag)
            target_py = p / ".agent-harness/kit" / rel_py
            target_py.parent.mkdir(parents=True, exist_ok=True)
            target_py.write_text(source, encoding="utf-8")
            assert_rejected(p, substr)

        # 3. Positive controls: self-contained stdlib-only .py and valid relative symbol import both pass
        p_stdlib = make_bundled("ctrl-stdlib")
        (p_stdlib / ".agent-harness/kit/tools").mkdir(parents=True, exist_ok=True)
        (p_stdlib / ".agent-harness/kit/tools/self_contained.py").write_text(
            "import json\nfrom pathlib import Path\n\ndef ok():\n    return json.dumps({'ok': True})\n",
            encoding="utf-8",
        )
        self.assertEqual(verify_distributed_bundle(p_stdlib), {"valid": True, "errors": []})

        p_rel_ok = make_bundled("ctrl-rel-ok")
        pkg_dir = p_rel_ok / ".agent-harness/kit/tools"
        pkg_dir.mkdir(parents=True, exist_ok=True)
        (pkg_dir / "__init__.py").write_text("", encoding="utf-8")
        (pkg_dir / "helper.py").write_text("def func():\n    return 1\n", encoding="utf-8")
        (pkg_dir / "caller.py").write_text(
            "from .helper import func\nfrom . import helper\nimport tools.helper\n",
            encoding="utf-8",
        )
        self.assertEqual(verify_distributed_bundle(p_rel_ok), {"valid": True, "errors": []})

        # 4. Broken local tool paths in bundled Markdown are rejected; external <KIT> and target verify.py pass
        broken_tool_snippets = [
            ("local-tools", '\nRun `python tools/kit.py diagnose "<TARGET>"`.\n'),
            ("local-examples", "\nRun `python examples/demo.py`.\n"),
            ("local-bundle-py", '\nRun `python .agent-harness/kit/tools/kit.py assess "<TARGET>"`.\n'),
            ("direct-bundle-py", "\nInspect `.agent-harness/kit/tools/maintenance.py`.\n"),
            ("module-tools", '\nRun `python -m tools.kit assess "<TARGET>"`.\n'),
            ("dangling-py-link", "\nSee [maintenance.py](../../tools/maintenance.py).\n"),
        ]
        for tag, snippet in broken_tool_snippets:
            p = make_bundled(tag)
            idx = p / ".agent-harness/kit/INDEX.md"
            idx.write_text(idx.read_text(encoding="utf-8") + snippet, encoding="utf-8")
            ver = verify_distributed_bundle(p)
            self.assertFalse(ver["valid"], (tag, ver))
            self.assertFalse(inspect_harness_layout(p)["can_install_gate"])

        p_ok_md = make_bundled("ctrl-md-ok")
        idx_ok = p_ok_md / ".agent-harness/kit/INDEX.md"
        idx_ok.write_text(
            idx_ok.read_text(encoding="utf-8")
            + '\nRun `python "<KIT>/tools/kit.py" assess "<TARGET>"` and `python .agent-harness/verify.py`.\n',
            encoding="utf-8",
        )
        self.assertEqual(verify_distributed_bundle(p_ok_md), {"valid": True, "errors": []})

        # 5. JSON boolean version: true and transient '..' boundary escapes rejected
        p_bool_ver = make_bundled("bool-ver")
        m_path = p_bool_ver / ".agent-harness/kit/manifest.json"
        m = json.loads(m_path.read_text(encoding="utf-8"))
        m["version"] = True
        m_path.write_text(json.dumps(m), encoding="utf-8")
        assert_rejected(p_bool_ver, "version")

        p_hop1 = make_bundled("hop-index")
        idx_h1 = p_hop1 / ".agent-harness/kit/INDEX.md"
        idx_h1.write_text(idx_h1.read_text(encoding="utf-8") + "\n[hop](../kit/INDEX.md)\n", encoding="utf-8")
        assert_rejected(p_hop1, "Broken bundle link")

        p_hop2 = make_bundled("hop-skill")
        sk_h2 = p_hop2 / ".agent-harness/kit/skills/verification-gate/SKILL.md"
        sk_h2.write_text(sk_h2.read_text(encoding="utf-8") + "\n[hop](../../../kit/INDEX.md)\n", encoding="utf-8")
        assert_rejected(p_hop2, "Broken bundle link")
