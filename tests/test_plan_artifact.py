import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import mkdtemp
import unittest
from unittest import mock

import tools.kit as kit_mod
from tools.kit import compute_input_snapshot, compute_plan_digest
from tools.lifecycle import compute_workspace_evidence, derive_adoption_state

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

    def test_composer_lock_and_supported_discovery_input_drift_invalidates_plan_and_replan_succeeds(self):
        def make_laravel_fixture(tag, lock_content=None):
            proj = self._make_target(tag)
            (proj / "AGENTS.md").write_text("laravel rules\n", encoding="utf-8")
            (proj / "package.json").write_text(json.dumps({"scripts": {"build": "echo VITE_RAN > vite.ran"}}), encoding="utf-8")
            (proj / "package-lock.json").write_text("{}", encoding="utf-8")
            (proj / "composer.json").write_text(
                json.dumps({
                    "require": {"php": "^8.4", "laravel/framework": "^13.0"},
                    "scripts": {"test": "echo COMPOSER_RAN > comp.ran"},
                }),
                encoding="utf-8",
            )
            (proj / "artisan").write_text("#!/usr/bin/env php\n", encoding="utf-8")
            if lock_content is not None:
                (proj / "composer.lock").write_text(lock_content, encoding="utf-8")
            return proj

        # 1. Creation of composer.lock between plan and apply invalidates stale plan; replan succeeds
        p_create = make_laravel_fixture("composer-create", lock_content=None)
        plan_dir = self._make_target("composer-plans")
        stale_create = plan_dir / "create-stale.json"
        invoke_kit("plan", p_create, "--check", "composer-test", "--plan-out", stale_create)
        self.assertIsNone(json.loads(stale_create.read_text(encoding="utf-8"))["input_snapshot"]["composer.lock"])

        (p_create / "composer.lock").write_text('{"content-hash":"SECRET_LOCK_V1"}', encoding="utf-8")
        before_create = self._snapshot_files(p_create)
        invoke_kit("apply", p_create, "--plan", stale_create, code=1)
        self.assertEqual(self._snapshot_files(p_create), before_create)
        self.assertFalse((p_create / ".agent-harness").exists())
        self.assertFalse((p_create / "comp.ran").exists())

        fresh_create = plan_dir / "create-fresh.json"
        invoke_kit("plan", p_create, "--check", "composer-test", "--plan-out", fresh_create)
        raw_fresh = fresh_create.read_text(encoding="utf-8")
        self.assertNotIn("SECRET_LOCK_V1", raw_fresh)
        invoke_kit("apply", p_create, "--plan", fresh_create)
        self.assertTrue((p_create / ".agent-harness/checks.json").is_file())
        self.assertFalse((p_create / "comp.ran").exists())

        # 2. Modification of composer.lock between plan and apply invalidates stale plan; replan succeeds
        p_mod = make_laravel_fixture("composer-mod", lock_content='{"content-hash":"LOCK_V1"}')
        stale_mod = plan_dir / "mod-stale.json"
        invoke_kit("plan", p_mod, "--check", "composer-test", "--plan-out", stale_mod)
        (p_mod / "composer.lock").write_text('{"content-hash":"LOCK_V2"}', encoding="utf-8")
        before_mod = self._snapshot_files(p_mod)
        invoke_kit("apply", p_mod, "--plan", stale_mod, code=1)
        self.assertEqual(self._snapshot_files(p_mod), before_mod)
        self.assertFalse((p_mod / ".agent-harness").exists())

        fresh_mod = plan_dir / "mod-fresh.json"
        invoke_kit("plan", p_mod, "--check", "composer-test", "--plan-out", fresh_mod)
        invoke_kit("apply", p_mod, "--plan", fresh_mod)
        self.assertTrue((p_mod / ".agent-harness/checks.json").is_file())

        # 3. Deletion of composer.lock between plan and apply invalidates stale plan; replan succeeds
        p_del = make_laravel_fixture("composer-del", lock_content='{"content-hash":"LOCK_DEL"}')
        stale_del = plan_dir / "del-stale.json"
        invoke_kit("plan", p_del, "--check", "composer-test", "--plan-out", stale_del)
        (p_del / "composer.lock").unlink()
        before_del = self._snapshot_files(p_del)
        invoke_kit("apply", p_del, "--plan", stale_del, code=1)
        self.assertEqual(self._snapshot_files(p_del), before_del)
        self.assertFalse((p_del / ".agent-harness").exists())

        fresh_del = plan_dir / "del-fresh.json"
        invoke_kit("plan", p_del, "--check", "composer-test", "--plan-out", fresh_del)
        invoke_kit("apply", p_del, "--plan", fresh_del)
        self.assertTrue((p_del / ".agent-harness/checks.json").is_file())

        # 4. Other supported discovery inputs (uv.lock, poetry.lock, go.sum, mvnw, phpstan.neon, bootstrap/app.php,
        #    and first-level nested workspace backend/composer.lock) invalidate stale plans and allow fresh replan
        drift_cases = [
            ("uv-lock", {"pyproject.toml": "[project]\nname='a'\n", "pytest.ini": "[pytest]\n"}, "pytest", "uv.lock", "v1"),
            ("poetry-lock", {"pyproject.toml": "[project]\nname='a'\n", "pytest.ini": "[pytest]\n"}, "pytest", "poetry.lock", "v1"),
            ("go-sum", {"go.mod": "module example.com/a\n"}, "go-test", "go.sum", "h1:abc\n"),
            ("mvnw", {"pom.xml": "<project/>\n"}, "maven-test", "mvnw", "#!/bin/sh\n"),
            ("phpstan", {"composer.json": json.dumps({"scripts": {"test": "echo ok"}})}, "composer-test", "phpstan.neon", "parameters:\n"),
            ("bootstrap-app", {"composer.json": json.dumps({"scripts": {"test": "echo ok"}})}, "composer-test", "bootstrap/app.php", "<?php\n"),
            (
                "nested-composer-lock",
                {
                    "package.json": json.dumps({"scripts": {"test": "npm test"}}),
                    "package-lock.json": "{}",
                    "backend/composer.json": json.dumps({"require": {"laravel/framework": "^13.0"}}),
                },
                "node-test",
                "backend/composer.lock",
                '{"content-hash":"SUB_V1"}',
            ),
        ]
        for tag, initial_files, check_id, drift_rel, drift_body in drift_cases:
            proj = self._make_target(f"drift-{tag}")
            for rel, content in initial_files.items():
                dest = proj / rel
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_text(content, encoding="utf-8")
            stale_p = plan_dir / f"{tag}-stale.json"
            invoke_kit("plan", proj, "--check", check_id, "--plan-out", stale_p)

            drift_path = proj / drift_rel
            drift_path.parent.mkdir(parents=True, exist_ok=True)
            drift_path.write_text(drift_body, encoding="utf-8")
            snap_before = self._snapshot_files(proj)
            invoke_kit("apply", proj, "--plan", stale_p, code=1)
            self.assertEqual(self._snapshot_files(proj), snap_before, tag)
            self.assertFalse((proj / ".agent-harness").exists(), tag)

            fresh_p = plan_dir / f"{tag}-fresh.json"
            invoke_kit("plan", proj, "--check", check_id, "--plan-out", fresh_p)
            invoke_kit("apply", proj, "--plan", fresh_p)
            self.assertTrue((proj / ".agent-harness/checks.json").is_file(), tag)

        # 5. Edge-case safety: regular files named 'tests' and 'bootstrap' never raise NotADirectoryError,
        #    and symlinked files / symlinked parent dirs record 'OTHER' without reading outside target
        p_files = self._make_target("file-named-dirs")
        (p_files / "package.json").write_text(json.dumps({"scripts": {"test": "npm test"}}), encoding="utf-8")
        (p_files / "package-lock.json").write_text("{}", encoding="utf-8")
        (p_files / "tests").write_text("regular file named tests\n", encoding="utf-8")
        (p_files / "bootstrap").write_text("regular file named bootstrap\n", encoding="utf-8")
        snap_files = compute_input_snapshot(p_files)
        self.assertIsNone(snap_files["tests/Pest.php"])
        self.assertIsNone(snap_files["bootstrap/app.php"])
        self.assertEqual(len(snap_files["tests"]), 64)
        fp = plan_dir / "file-named-dirs.json"
        invoke_kit("plan", p_files, "--check", "node-test", "--plan-out", fp)
        invoke_kit("apply", p_files, "--plan", fp)
        self.assertTrue((p_files / ".agent-harness/checks.json").is_file())

        p_sym = make_laravel_fixture("sym-lock", lock_content='{"v":1}')
        with mock.patch.object(
            kit_mod,
            "_has_symlink_component",
            side_effect=lambda r, name: name in ("composer.lock", "bootstrap/app.php"),
        ):
            sym_snap = compute_input_snapshot(p_sym)
            self.assertEqual(sym_snap["composer.lock"], "OTHER")
            self.assertEqual(sym_snap["bootstrap/app.php"], "OTHER")

        outside = self._make_target("sym-outside")
        (outside / "app.php").write_text("OUTSIDE_SECRET\n", encoding="utf-8")
        (outside / "ext.lock").write_text("OUTSIDE_LOCK_SECRET\n", encoding="utf-8")
        p_live_sym = make_laravel_fixture("live-sym", lock_content=None)
        try:
            os.symlink(outside, p_live_sym / "bootstrap", target_is_directory=True)
            os.symlink(outside / "ext.lock", p_live_sym / "composer.lock", target_is_directory=False)
        except OSError:
            pass
        else:
            live_snap = compute_input_snapshot(p_live_sym)
            self.assertEqual(live_snap["bootstrap/app.php"], "OTHER")
            self.assertEqual(live_snap["composer.lock"], "OTHER")

    def test_status_shares_plan_digest_rejects_foreign_plan_tampered_outputs_and_malformed_types(self):
        target_a = self._make_target("foreign-a")
        target_b = self._make_target("foreign-b")
        for root in (target_a, target_b):
            (root / "package.json").write_text(
                json.dumps({"scripts": {"test": "node --test"}}),
                encoding="utf-8",
            )
            (root / "package-lock.json").write_text("{}", encoding="utf-8")
            (root / "test").mkdir()
            (root / "test/app.test.js").write_text("console.log('ok');\n", encoding="utf-8")

        plans = self._make_target("foreign-plans")
        plan_a_path = plans / "plan_a.json"
        plan_b_path = plans / "plan_b.json"
        invoke_kit("plan", target_a, "--check", "node-test", "--plan-out", plan_a_path)
        invoke_kit("plan", target_b, "--check", "node-test", "--plan-out", plan_b_path)
        plan_a = json.loads(plan_a_path.read_text(encoding="utf-8"))
        plan_b = json.loads(plan_b_path.read_text(encoding="utf-8"))

        # Canonical plan_digest matches emitted plan across plan and status
        self.assertEqual(plan_a["plan_digest"], compute_plan_digest(plan_a))
        st_planned = json.loads(invoke_kit("status", target_a, "--plan", plan_a_path).stdout)
        self.assertEqual(st_planned["state"], "PLANNED")
        self.assertEqual(st_planned["plan_digest"], plan_a["plan_digest"])

        # Apply plan_b to target_b and create a matching PASS receipt
        invoke_kit("apply", target_b, "--plan", plan_b_path)
        raw_cfg_b = (target_b / ".agent-harness/checks.json").read_bytes()
        head_b, dirty_b, snap_b = compute_workspace_evidence(target_b, raw_cfg_b)
        rec_b = {
            "run": "run-b",
            "head": head_b,
            "dirty": dirty_b,
            "input_snapshot_sha256": snap_b,
            "config_sha256": hashlib.sha256(raw_cfg_b).hexdigest(),
            "policy_sha256": None,
            "status": "PASS",
            "results": [{"id": "node-test", "status": "PASS"}],
            "missing_mandatory_ids": [],
            "scope_mismatch": False,
        }
        rec_b_path = plans / "rec_b.json"
        rec_b_path.write_text(json.dumps(rec_b), encoding="utf-8")

        # Matching plan_b reaches READY
        st_ok = json.loads(invoke_kit("status", target_b, "--plan", plan_b_path, "--receipt", rec_b_path).stdout)
        self.assertEqual(st_ok["state"], "READY")
        self.assertEqual(st_ok["plan_digest"], plan_b["plan_digest"])

        # Foreign plan_a (identical manifests and identical check ID 'node-test') MUST be rejected by status
        st_foreign = json.loads(invoke_kit("status", target_b, "--plan", plan_a_path, "--receipt", rec_b_path).stdout)
        self.assertEqual(st_foreign["state"], "ASSESSED")
        self.assertIsNone(st_foreign["plan_digest"])
        self.assertIn("plan_target_root_mismatch", st_foreign["invalidation_reasons"])

        # Tampering installed checks.json argv while keeping identical check ID 'node-test' MUST fail status
        orig_checks = (target_b / ".agent-harness/checks.json").read_bytes()
        tampered_cfg = json.dumps(
            {"version": 1, "checks": [{"id": "node-test", "argv": ["{python}", "-c", "pass"]}]},
            indent=2,
        ).encode("utf-8")
        (target_b / ".agent-harness/checks.json").write_bytes(tampered_cfg)
        t_head, t_dirty, t_snap = compute_workspace_evidence(target_b, tampered_cfg)
        t_rec_path = plans / "t_rec.json"
        t_rec_path.write_text(
            json.dumps(
                dict(
                    rec_b,
                    head=t_head,
                    dirty=t_dirty,
                    input_snapshot_sha256=t_snap,
                    config_sha256=hashlib.sha256(tampered_cfg).hexdigest(),
                )
            ),
            encoding="utf-8",
        )
        st_bad_argv = json.loads(invoke_kit("status", target_b, "--plan", plan_b_path, "--receipt", t_rec_path).stdout)
        self.assertEqual(st_bad_argv["state"], "PLANNED")
        self.assertIn("applied_checks_differ_from_plan", st_bad_argv["invalidation_reasons"])
        self.assertIn("applied_outputs_differ_from_plan", st_bad_argv["invalidation_reasons"])
        (target_b / ".agent-harness/checks.json").write_bytes(orig_checks)

        # Tampering installed verify.py MUST fail status even with recomputed receipt
        orig_verify = (target_b / ".agent-harness/verify.py").read_bytes()
        (target_b / ".agent-harness/verify.py").write_text("# tampered verifier\n", encoding="utf-8")
        v_head, v_dirty, v_snap = compute_workspace_evidence(target_b, orig_checks)
        v_rec_path = plans / "v_rec.json"
        v_rec_path.write_text(json.dumps(dict(rec_b, head=v_head, dirty=v_dirty, input_snapshot_sha256=v_snap)), encoding="utf-8")
        st_bad_verify = json.loads(invoke_kit("status", target_b, "--plan", plan_b_path, "--receipt", v_rec_path).stdout)
        self.assertEqual(st_bad_verify["state"], "PLANNED")
        self.assertIn("applied_outputs_differ_from_plan", st_bad_verify["invalidation_reasons"])
        (target_b / ".agent-harness/verify.py").write_bytes(orig_verify)

        # Tampering generated AGENTS.md MUST fail status
        orig_agents = (target_b / "AGENTS.md").read_bytes()
        (target_b / "AGENTS.md").write_text("# edited generated guide\n", encoding="utf-8")
        a_head, a_dirty, a_snap = compute_workspace_evidence(target_b, orig_checks)
        a_rec_path = plans / "a_rec.json"
        a_rec_path.write_text(json.dumps(dict(rec_b, head=a_head, dirty=a_dirty, input_snapshot_sha256=a_snap)), encoding="utf-8")
        st_bad_agents = json.loads(invoke_kit("status", target_b, "--plan", plan_b_path, "--receipt", a_rec_path).stdout)
        self.assertEqual(st_bad_agents["state"], "PLANNED")
        self.assertIn("applied_outputs_differ_from_plan", st_bad_agents["invalidation_reasons"])
        (target_b / "AGENTS.md").write_bytes(orig_agents)

        # Restored outputs return READY
        self.assertEqual(
            json.loads(invoke_kit("status", target_b, "--plan", plan_b_path, "--receipt", rec_b_path).stdout)["state"],
            "READY",
        )

        # Malformed plan types (bool-as-int version=True, int scaffold_only, bad check item, inconsistent preserved_paths)
        malformed_cases = []
        for mut in (
            {"version": True},
            {"scaffold_only": 0},
            {"checks": [{"id": "node-test"}]},
            {"preserved_paths": ["AGENTS.md"]},
        ):
            bad = dict(plan_a, **mut)
            bad["plan_digest"] = compute_plan_digest(bad)
            malformed_cases.append(bad)
        for idx, bad_plan in enumerate(malformed_cases):
            bp = plans / f"bad_{idx}.json"
            bp.write_text(json.dumps(bad_plan), encoding="utf-8")
            invoke_kit("apply", target_a, "--plan", bp, code=1)
            st_mal = json.loads(invoke_kit("status", target_a, "--plan", bp).stdout)
            self.assertEqual(st_mal["state"], "ASSESSED")
            self.assertIn("invalid_plan_artifact", st_mal["invalidation_reasons"])

    def test_bundle_coexistence_preserved_paths_bound_in_status_and_apply(self):
        # Plan created before a skill bundle appears: a later bundle-only install is drift, not an install
        target = self._make_target("bundle drift")
        (target / "package.json").write_text(json.dumps({"scripts": {"test": "echo t"}}), encoding="utf-8")
        (target / "package-lock.json").write_text("{}", encoding="utf-8")
        plans = self._make_target("bundle plans")
        pre = plans / "pre.json"
        invoke_kit("plan", target, "--check", "node-test", "--plan-out", pre)
        self.assertEqual(json.loads(invoke_kit("status", target, "--plan", pre).stdout)["state"], "PLANNED")
        invoke_kit("bundle", target, "--skill", "verification-gate", "--apply")
        st_drift = json.loads(invoke_kit("status", target, "--plan", pre).stdout)
        self.assertEqual(st_drift["state"], "ASSESSED")
        self.assertTrue(st_drift["bundle_only"])
        self.assertIn("stale_plan_inputs_changed", st_drift["invalidation_reasons"])
        invoke_kit("apply", target, "--plan", pre, code=1)
        self.assertFalse((target / ".agent-harness/checks.json").exists())

        # Plan created alongside the bundle preserves it and reaches APPLIED after apply
        post = plans / "post.json"
        invoke_kit("plan", target, "--check", "node-test", "--plan-out", post)
        post_plan = json.loads(post.read_text(encoding="utf-8"))
        self.assertEqual(post_plan["preserved_paths"], [".agent-harness/kit", "AGENTS.md"])
        self.assertEqual(json.loads(invoke_kit("status", target, "--plan", post).stdout)["state"], "PLANNED")

        # Tampered preserved_paths (bundle dropped, or non-canonical order) fail closed even with a recomputed digest
        for mutated in (["AGENTS.md"], ["AGENTS.md", ".agent-harness/kit"], [".agent-harness/kit", "AGENTS.md", "AGENTS.md"]):
            bad = dict(post_plan, preserved_paths=mutated)
            bad["plan_digest"] = compute_plan_digest(bad)
            bp = plans / "tampered.json"
            bp.write_text(json.dumps(bad), encoding="utf-8")
            invoke_kit("apply", target, "--plan", bp, code=1)
            st_bad = json.loads(invoke_kit("status", target, "--plan", bp).stdout)
            self.assertEqual(st_bad["state"], "ASSESSED")
            self.assertIn("invalid_plan_artifact", st_bad["invalidation_reasons"])
        self.assertFalse((target / ".agent-harness/checks.json").exists())

        invoke_kit("apply", target, "--plan", post)
        st_applied = json.loads(invoke_kit("status", target, "--plan", post).stdout)
        self.assertEqual(st_applied["state"], "APPLIED")
        self.assertEqual(st_applied["adoption_mode"], "gate_and_bundle")
        self.assertEqual(st_applied["plan_digest"], post_plan["plan_digest"])

