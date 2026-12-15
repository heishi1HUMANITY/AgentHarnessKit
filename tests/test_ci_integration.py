import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
from tempfile import mkdtemp
import unittest

from tools.ci_integration import (
    _minimal_workflow_yaml,
    evaluate_protected_changes,
    propose_ci_integration,
    validate_ci_policy,
)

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


def _base_manifest():
    return {
        "revision": "rev-base",
        "diff_digest": "diff-000",
        "policy_digest": "a" * 64,
        "surfaces": {
            "runner": "v1",
            "policy": {"mandatory": ["unit"]},
            "fixtures": ["f1"],
            "test_skips": 0,
            "model_bounds": {"steps": 4},
            "expected_ids": ["unit", "build"],
        },
    }


def _policy():
    return {
        "version": 1,
        "baseline_revision": "rev-base",
        "policy_digest": "a" * 64,
        "required_jobs": ["build", "unit-tests", "harness-gate"],
        "protected_surfaces": [
            "runner",
            "policy",
            "fixtures",
            "test_skips",
            "model_bounds",
            "expected_ids",
        ],
        "external_or_device_checks": ["device-smoke"],
        "owner_authority_source": "github-protected-review",
    }


class CIIntegrationTests(unittest.TestCase):
    def _make_dir(self, prefix="kit-ci-"):
        root = Path(mkdtemp(prefix=prefix))
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        return root

    def test_propose_preserves_existing_ci_read_only_and_offers_minimal_new_workflow(self):
        # Project with existing GitHub Actions + GitLab CI
        proj = self._make_dir("ci-exist-")
        wf_dir = proj / ".github" / "workflows"
        wf_dir.mkdir(parents=True)
        wf_file = wf_dir / "ci.yml"
        wf_content = "name: CI\non: [push]\njobs:\n  build:\n    runs-on: ubuntu-latest\n  unit-tests:\n    runs-on: ubuntu-latest\n"
        wf_file.write_text(wf_content, encoding="utf-8")

        before = wf_file.read_bytes()
        prop = json.loads(invoke_kit("ci-propose", proj).stdout)
        self.assertEqual(wf_file.read_bytes(), before)
        self.assertFalse(prop["mutated"])
        self.assertTrue(prop["opt_in_required"])
        self.assertTrue(prop["kit_ci_isolated"])
        self.assertEqual(prop["proposal_kind"], "existing_workflow_proposal")
        self.assertEqual(prop["preserved_jobs"], ["build", "unit-tests"])
        self.assertIn("harness-gate", prop["required_jobs"])

        # Project without existing CI -> minimal standalone example
        fresh = self._make_dir("ci-fresh-")
        prop_fresh = propose_ci_integration(fresh)
        self.assertEqual(prop_fresh["proposal_kind"], "minimal_new_workflow")
        self.assertTrue(prop_fresh["pinned_actions"])
        self.assertTrue(prop_fresh["policy_trust_boundary"]["never_read_pr_workspace_policy"])
        self.assertEqual(prop_fresh["policy_trust_boundary"]["gate_policy_schema"], "schemas/team-policy.schema.json")
        self.assertEqual(prop_fresh["policy_trust_boundary"]["protected_surface_policy_schema"], "schemas/ci-policy.schema.json")

        # Both generated workflow YAML and shipped minimal-gate-workflow.yml pin all actions to 40-char SHAs,
        # declare least-privilege permissions, and never feed PR-workspace policy/ci-policy files to verify.py
        example_wf = (KIT / "examples/ci-integration/minimal-gate-workflow.yml").read_text(encoding="utf-8")
        for label, wf_text in (("proposed", prop_fresh["proposed_workflow_yaml"]), ("example", example_wf)):
            self.assertNotIn("kit-ci.yml", wf_text, label)
            self.assertIn("permissions:\n  contents: read", wf_text, label)
            self.assertIn("- run: python .agent-harness/verify.py\n", wf_text, label)
            self.assertNotIn("--policy .agent-harness/ci-policy.json", wf_text, label)
            self.assertNotIn("--policy .agent-harness/policy.json", wf_text, label)
            uses_lines = re.findall(r"^\s*-\s*uses:\s*([^\s#]+)", wf_text, re.MULTILINE)
            self.assertGreaterEqual(len(uses_lines), 2, (label, uses_lines))
            for ref in uses_lines:
                self.assertRegex(ref, r"^[^@]+@[0-9a-f]{40}$", (label, ref))
                self.assertNotRegex(ref, r"@v\d+", (label, ref))

        # External trusted policy path accepted; PR-workspace, ci-policy, relative, and shell-injection paths rejected
        ext_yaml = _minimal_workflow_yaml("$RUNNER_TEMP/trusted-team-policy.json")
        self.assertIn("- run: python .agent-harness/verify.py --policy $RUNNER_TEMP/trusted-team-policy.json\n", ext_yaml)
        for bad_path in (
            ".agent-harness/ci-policy.json",
            ".agent-harness/policy.json",
            "$GITHUB_WORKSPACE/policy.json",
            "${GITHUB_WORKSPACE}/policy.json",
            "${{ github.workspace }}/policy.json",
            "relative/policy.json",
            "/etc/ci-policy.json",
            "$RUNNER_TEMP/../policy.json",
            "$RUNNER_TEMP/pol.json; echo pwned",
            "$RUNNER_TEMP/pol.json\n      - run: echo pwned",
            "$RUNNER_TEMP/$(whoami).json",
        ):
            with self.assertRaises(ValueError, msg=bad_path):
                _minimal_workflow_yaml(bad_path)

        # validate_ci_policy and propose_ci_integration reject bool version and malformed policies
        bad_bool_pol = dict(_policy(), version=True)
        with self.assertRaises(ValueError):
            validate_ci_policy(bad_bool_pol)
        with self.assertRaises(ValueError):
            propose_ci_integration(fresh, policy=bad_bool_pol)
        with self.assertRaises(ValueError):
            propose_ci_integration(fresh, policy={"version": 1})

    def test_blocks_self_digest_tamper_stale_receipt_skipped_job_post_approval_and_missing_external(self):
        base = _base_manifest()
        pol = _policy()

        cand = json.loads(json.dumps(base))
        cand["revision"] = "rev-2"
        cand["diff_digest"] = "diff-222"
        cand["surfaces"]["policy"] = {"mandatory": ["build"]}  # weakened rule

        valid_receipt = {
            "status": "PASS",
            "revision": "rev-2",
            "diff_digest": "diff-222",
            "policy_digest": "a" * 64,
            "ci_jobs": {"build": "pass", "unit-tests": "pass", "harness-gate": "pass"},
            "external_checks": {"device-smoke": "pass"},
        }
        valid_approval = {
            "decision": "approved",
            "reviewer_kind": "human_owner",
            "authority_source": "github-protected-review",
            "reviewed_revision": "rev-2",
            "reviewed_diff_digest": "diff-222",
            "approved_surfaces": ["policy"],
        }

        # 1. Candidate changing both rule and its own policy digest without owner approval -> blocked
        cand_self_digest = json.loads(json.dumps(cand))
        cand_self_digest["policy_digest"] = "b" * 64
        r1 = evaluate_protected_changes(base, cand_self_digest, valid_receipt, approval=None, policy=pol)
        self.assertEqual(r1["status"], "BLOCKED")
        self.assertFalse(r1["unqualified_pass"])
        self.assertIn("candidate_controlled_policy_digest", r1["reasons"])
        self.assertIn("missing_owner_approval", r1["reasons"])

        # 2. Reusing an older receipt -> blocked
        old_receipt = dict(valid_receipt, revision="rev-1", diff_digest="diff-111")
        r2 = evaluate_protected_changes(base, cand, old_receipt, approval=valid_approval, policy=pol)
        self.assertEqual(r2["status"], "BLOCKED")
        self.assertIn("stale_receipt_revision", r2["reasons"])
        self.assertIn("stale_receipt_diff", r2["reasons"])

        # 3. Skipping a required CI job -> blocked
        skipped_receipt = json.loads(json.dumps(valid_receipt))
        skipped_receipt["ci_jobs"]["unit-tests"] = "skipped"
        r3 = evaluate_protected_changes(base, cand, skipped_receipt, approval=valid_approval, policy=pol)
        self.assertEqual(r3["status"], "BLOCKED")
        self.assertIn("required_job_not_passed:unit-tests:skipped", r3["reasons"])

        # 4. Post-approval change -> blocked
        cand_post = json.loads(json.dumps(cand))
        cand_post["diff_digest"] = "diff-333"
        rec_post = dict(valid_receipt, diff_digest="diff-333")
        r4 = evaluate_protected_changes(base, cand_post, rec_post, approval=valid_approval, policy=pol)
        self.assertEqual(r4["status"], "BLOCKED")
        self.assertIn("post_approval_diff_change", r4["reasons"])

        # 5. Candidate-controlled approval authority -> blocked
        cand_auth = dict(valid_approval, authority_source="candidate_workspace")
        r5 = evaluate_protected_changes(base, cand, valid_receipt, approval=cand_auth, policy=pol)
        self.assertEqual(r5["status"], "BLOCKED")
        self.assertIn("candidate_controlled_approval_authority", r5["reasons"])

        # 6. Self-review -> SELF_REVIEW_ONLY, never unqualified PASS
        self_app = dict(valid_approval, reviewer_kind="self")
        r6 = evaluate_protected_changes(base, cand, valid_receipt, approval=self_app, policy=pol)
        self.assertEqual(r6["status"], "SELF_REVIEW_ONLY")
        self.assertTrue(r6["self_review"])
        self.assertFalse(r6["unqualified_pass"])

        # 7. Missing external/device check -> explicitly reported and blocked
        no_ext_receipt = json.loads(json.dumps(valid_receipt))
        no_ext_receipt["external_checks"] = {}
        r7 = evaluate_protected_changes(base, cand, no_ext_receipt, approval=valid_approval, policy=pol)
        self.assertEqual(r7["status"], "BLOCKED")
        self.assertEqual(r7["missing_external_checks"], ["device-smoke"])

    def test_owner_approved_change_passes_via_cli_with_auditable_summary(self):
        tmp = self._make_dir("ci-cli-")
        base = _base_manifest()
        cand = json.loads(json.dumps(base))
        cand["revision"] = "rev-2"
        cand["diff_digest"] = "diff-222"
        cand["surfaces"]["expected_ids"] = ["unit", "build", "lint"]

        receipt = {
            "status": "PASS",
            "revision": "rev-2",
            "diff_digest": "diff-222",
            "policy_digest": "a" * 64,
            "ci_jobs": {"build": "pass", "unit-tests": "pass", "harness-gate": "pass"},
            "external_checks": {"device-smoke": "pass"},
        }
        approval = {
            "decision": "approved",
            "reviewer_kind": "human_owner",
            "authority_source": "github-protected-review",
            "reviewed_revision": "rev-2",
            "reviewed_diff_digest": "diff-222",
            "approved_surfaces": ["expected_ids"],
        }
        for name, obj in (
            ("base.json", base),
            ("cand.json", cand),
            ("rec.json", receipt),
            ("app.json", approval),
            ("pol.json", _policy()),
        ):
            (tmp / name).write_text(json.dumps(obj), encoding="utf-8")

        out = json.loads(
            invoke_kit(
                "ci-verify",
                tmp,
                "--baseline",
                tmp / "base.json",
                "--candidate",
                tmp / "cand.json",
                "--receipt",
                tmp / "rec.json",
                "--approval",
                tmp / "app.json",
                "--policy",
                tmp / "pol.json",
            ).stdout
        )
        self.assertEqual(out["status"], "PASS")
        self.assertTrue(out["unqualified_pass"])
        self.assertFalse(out["self_review"])
        self.assertEqual([c["surface"] for c in out["protected_changes"]], ["expected_ids"])
        self.assertEqual(out["preserved_jobs"], ["build", "harness-gate", "unit-tests"])
        self.assertEqual(out["audit_summary"]["approval_diff_digest"], "diff-222")
