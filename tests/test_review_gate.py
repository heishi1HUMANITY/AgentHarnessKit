import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
from tempfile import mkdtemp
import unittest

from tools.review_gate import (
    capture_checkout_fingerprint,
    evaluate_review_gate,
    run_verification_loop,
    validate_review_result,
    verify_read_only_checkout,
)
from tools.review_packet import generate_review_packet

KIT = Path(__file__).resolve().parents[1]


def invoke_cli(*args, code=0):
    result = subprocess.run(
        [sys.executable, "-X", "utf8", str(KIT / "tools/ticket_flow.py"), *map(str, args)],
        capture_output=True,
        encoding="utf-8",
        errors="replace",
    )
    if result.returncode != code:
        raise AssertionError((result.returncode, result.stdout, result.stderr))
    return result


def _rmtree_readonly(path):
    def handle(func, target, _exc):
        os.chmod(target, stat.S_IWRITE)
        func(target)

    if Path(path).exists():
        shutil.rmtree(path, onerror=handle)


def _packet(kind="implementation", base_sha="base-1", plan_sha="plan-1", cand="cand-1", pkt="pkt-1", chk="chk-1"):
    return {
        "version": 1,
        "kind": kind,
        "base_sha": base_sha,
        "plan_sha256": plan_sha if kind == "design" else None,
        "candidate_digest": cand,
        "packet_digest": pkt,
        "checks_digest": chk,
    }


def _result(kind="implementation", disp="approved", **overrides):
    res = {
        "version": 1,
        "review_kind": kind,
        "disposition": disp,
        "reviewer": {
            "id": "rev-agent-2",
            "kind": "independent_agent",
            "context_id": "ctx-rev-2",
            "read_only": True,
            "capabilities": ["code_review", "test_verification"],
        },
        "binding": {
            "base_sha": "base-1",
            "plan_digest": "plan-1" if kind == "design" else None,
            "candidate_digest": "cand-1",
            "packet_digest": "pkt-1",
            "checks_digest": "chk-1",
        },
        "findings": [],
        "read_only_verified": True,
    }
    res.update(overrides)
    return res


def _finding(fid="F1", fp="fp-missing-check", severity="major", status="open"):
    return {
        "id": fid,
        "fingerprint": fp,
        "severity": severity,
        "path": "tools/review_gate.py",
        "line": 42,
        "evidence": "Observed failure in gate.",
        "trigger": "Call with empty checks",
        "required_action": "Reject empty checks",
        "status": status,
    }


class ReviewGateTests(unittest.TestCase):
    def test_clean_design_and_implementation_and_rejected_design(self):
        d_pkt = _packet(kind="design")
        d_ok = _result(kind="design", reviewer={"id": "des-rev", "kind": "independent_agent", "context_id": "ctx-d", "read_only": True, "capabilities": ["design"]})
        self.assertTrue(evaluate_review_gate(d_ok, d_pkt)["passed"])

        # Rejected design
        d_rej = _result(kind="design", disp="changes_requested", findings=[_finding()])
        gate_rej = evaluate_review_gate(d_rej, d_pkt)
        self.assertFalse(gate_rej["passed"])
        self.assertEqual(gate_rej["status"], "CHANGES_REQUESTED")

        # Clean implementation review independent of author & designer
        i_pkt = _packet(kind="implementation")
        i_ok = _result(kind="implementation")
        gate_ok = evaluate_review_gate(
            i_ok,
            i_pkt,
            author_id="author-1",
            author_context="ctx-a",
            designer_id="designer-1",
            designer_context="ctx-d",
        )
        self.assertTrue(gate_ok["passed"])

    def test_major_finding_fix_retest_approval_and_stalled_escalation(self):
        pkt_v1 = _packet(kind="implementation", cand="cand-v1", pkt="pkt-v1", chk="chk-v1")
        r1 = _result(
            kind="implementation",
            disp="changes_requested",
            binding={"base_sha": "base-1", "candidate_digest": "cand-v1", "packet_digest": "pkt-v1", "checks_digest": "chk-v1"},
            findings=[_finding(status="open")],
        )
        self.assertFalse(evaluate_review_gate(r1, pkt_v1)["passed"])

        # Repeated unresolved finding escalates
        pkt_v2 = _packet(kind="re-review", cand="cand-v2", pkt="pkt-v2", chk="chk-v2")
        r_stalled = _result(
            kind="re-review",
            disp="changes_requested",
            thread_id="thread-99",
            binding={"base_sha": "base-1", "candidate_digest": "cand-v2", "packet_digest": "pkt-v2", "checks_digest": "chk-v2"},
            findings=[_finding(status="open")],
        )
        esc = evaluate_review_gate(r_stalled, pkt_v2, prior_results=[r1], expected_thread_id="thread-99")
        self.assertEqual(esc["status"], "ESCALATE_STALLED_FINDING")
        self.assertEqual(esc["stalled_fingerprints"], ["fp-missing-check"])

        # Fixed + retested + approved on v2
        r2_ok = _result(
            kind="re-review",
            disp="approved",
            thread_id="thread-99",
            binding={"base_sha": "base-1", "candidate_digest": "cand-v2", "packet_digest": "pkt-v2", "checks_digest": "chk-v2"},
            findings=[_finding(status="resolved")],
        )
        self.assertTrue(evaluate_review_gate(r2_ok, pkt_v2, prior_results=[r1], expected_thread_id="thread-99")["passed"])

    def test_blocks_self_review_fabricated_empty_stale_and_ci_fix(self):
        pkt = _packet(kind="implementation", cand="cand-1", pkt="pkt-1", chk="chk-1")

        # Empty / fabricated result rejected
        self.assertFalse(validate_review_result({})["valid"])
        self.assertFalse(evaluate_review_gate({}, pkt)["passed"])

        # Self-review cannot pass independent gate
        self_rev = _result(reviewer={"id": "author-1", "kind": "self", "context_id": "ctx-a", "read_only": True, "capabilities": ["review"]})
        self.assertEqual(evaluate_review_gate(self_rev, pkt)["reason"], "self_review_not_independent")

        # Author or designer identity collision on first implementation review blocked
        same_author = _result()
        self.assertEqual(evaluate_review_gate(same_author, pkt, author_id="rev-agent-2")["reason"], "reviewer_same_as_author")
        self.assertEqual(evaluate_review_gate(same_author, pkt, designer_context="ctx-rev-2")["reason"], "reviewer_context_same_as_designer")

        # Changed plan invalidates design approval
        d_pkt_new = _packet(kind="design", plan_sha="plan-2")
        d_old = _result(kind="design")
        self.assertEqual(evaluate_review_gate(d_old, d_pkt_new)["reason"], "stale_plan_digest")

        # Post-approval CI fix changes candidate_digest -> stale
        pkt_after_ci_fix = _packet(kind="implementation", cand="cand-ci-fix", pkt="pkt-ci-fix", chk="chk-2")
        old_ok = _result(kind="implementation")
        self.assertEqual(evaluate_review_gate(old_ok, pkt_after_ci_fix)["reason"], "stale_candidate_digest")

        # Reviewer unavailable stop state
        unavail = {"version": 1, "review_kind": "design", "reviewer_status": "unavailable"}
        stopped = evaluate_review_gate(unavail, _packet(kind="design"))
        self.assertEqual(stopped["status"], "STOPPED")
        self.assertEqual(stopped["reason"], "reviewer_unavailable")

    def test_read_only_checkout_and_verification_loops_and_cli(self):
        root = Path(mkdtemp(prefix="kit-revgate-"))
        self.addCleanup(_rmtree_readonly, root)
        subprocess.run(["git", "init", "-b", "main"], cwd=str(root), capture_output=True, check=True)
        subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=str(root), capture_output=True, check=True)
        subprocess.run(["git", "config", "user.name", "Tester"], cwd=str(root), capture_output=True, check=True)
        (root / "tests").mkdir()
        (root / "tests" / "__init__.py").write_text("", encoding="utf-8")
        (root / "tests" / "test_sample.py").write_text(
            "import unittest\nclass T(unittest.TestCase):\n    def test_ok(self):\n        self.assertEqual(1, 1)\n",
            encoding="utf-8",
        )
        subprocess.run(["git", "add", "."], cwd=str(root), capture_output=True, check=True)
        subprocess.run(["git", "commit", "-m", "init"], cwd=str(root), capture_output=True, check=True)

        before = capture_checkout_fingerprint(root)
        aff = run_verification_loop(root, mode="affected", modules=["tests.test_sample"], base_ref="main")
        full = run_verification_loop(root, mode="full", base_ref="main")
        after = capture_checkout_fingerprint(root)
        self.assertEqual(aff["status"], "PASS")
        self.assertEqual(full["status"], "PASS")
        self.assertEqual(aff["candidate_digest"], full["candidate_digest"])
        self.assertTrue(verify_read_only_checkout(before, after))

        # CLI review validate
        pkt = generate_review_packet(root, issue_ids=[17], acceptance_criteria=["AC1"], kind="implementation", base_ref="main", checks={"status": "PASS", "results": []})
        pkt_path = root / "pkt.json"
        res_path = root / "res.json"
        pkt_path.write_text(json.dumps(pkt), encoding="utf-8")
        res = _result(
            kind="implementation",
            binding={
                "base_sha": pkt["base_sha"],
                "candidate_digest": pkt["candidate_digest"],
                "packet_digest": pkt["packet_digest"],
                "checks_digest": pkt["checks_digest"],
            },
        )
        res_path.write_text(json.dumps(res), encoding="utf-8")
        cli_out = json.loads(invoke_cli("review", "validate", "--result", res_path, "--packet", pkt_path).stdout)
        self.assertTrue(cli_out["passed"])

    def test_rejects_absent_or_blank_bindings_on_either_or_both_sides(self):
        # Exact regression: both packet and verdict missing candidate, packet, and checks digests
        null_pkt = {"version": 1, "kind": "implementation", "base_sha": "base-1"}
        null_res = _result(kind="implementation", binding={"base_sha": "base-1"})
        self.assertFalse(validate_review_result(null_res)["valid"])
        null_gate = evaluate_review_gate(null_res, null_pkt)
        self.assertFalse(null_gate["passed"])
        self.assertEqual(null_gate["status"], "BLOCKED")
        self.assertNotEqual(null_gate["status"], "APPROVED")

        # Absent or blank required bindings on verdict side only (valid packet)
        valid_impl_pkt = _packet(kind="implementation")
        for key in ("base_sha", "candidate_digest", "packet_digest", "checks_digest"):
            for bad_val in (None, "", "   "):
                binding = {
                    "base_sha": "base-1",
                    "candidate_digest": "cand-1",
                    "packet_digest": "pkt-1",
                    "checks_digest": "chk-1",
                }
                if bad_val is None:
                    binding.pop(key)
                else:
                    binding[key] = bad_val
                bad_res = _result(kind="implementation", binding=binding)
                self.assertFalse(validate_review_result(bad_res)["valid"], (key, bad_val))
                gate = evaluate_review_gate(bad_res, valid_impl_pkt)
                self.assertFalse(gate["passed"], (key, bad_val))
                self.assertEqual(gate["reason"], "invalid_review_result")

        # Absent or blank required bindings on packet side only (valid verdict)
        valid_impl_res = _result(kind="implementation")
        for key in ("base_sha", "candidate_digest", "packet_digest", "checks_digest"):
            for bad_val in (None, "", "   "):
                bad_pkt = _packet(kind="implementation")
                if bad_val is None:
                    bad_pkt.pop(key)
                else:
                    bad_pkt[key] = bad_val
                gate = evaluate_review_gate(valid_impl_res, bad_pkt)
                self.assertFalse(gate["passed"], (key, bad_val))
                self.assertEqual(gate["reason"], "invalid_review_packet")

        # Design packet missing/blank plan_sha256 rejected even when candidate_digest is populated
        valid_design_res = _result(kind="design")
        for bad_plan in (None, "", "   "):
            bad_dpkt = _packet(kind="design", plan_sha=bad_plan, cand="cand-1")
            gate = evaluate_review_gate(valid_design_res, bad_dpkt)
            self.assertFalse(gate["passed"], bad_plan)
            self.assertEqual(gate["reason"], "invalid_review_packet")

        # Design verdict missing/blank plan_digest rejected
        valid_design_pkt = _packet(kind="design")
        for bad_plan in (None, "", "   "):
            bad_dres = _result(kind="design", binding={"base_sha": "base-1", "plan_digest": bad_plan})
            self.assertFalse(validate_review_result(bad_dres)["valid"], bad_plan)
            self.assertFalse(evaluate_review_gate(bad_dres, valid_design_pkt)["passed"])

        # Initial packet with implementer_verdict_excluded not True or forbidden verdict key rejected
        for bad_excl in (False, None, 0, "true"):
            bad_pkt = dict(_packet(kind="implementation"), implementer_verdict_excluded=bad_excl)
            gate = evaluate_review_gate(valid_impl_res, bad_pkt)
            self.assertFalse(gate["passed"], bad_excl)
            self.assertEqual(gate["reason"], "implementer_verdict_not_excluded")
        verdict_pkt = dict(_packet(kind="implementation"), implementer_verdict="approved")
        self.assertEqual(evaluate_review_gate(valid_impl_res, verdict_pkt)["reason"], "implementer_verdict_present")

        # Legitimate re-review packet with implementer_verdict_excluded=False is preserved
        re_pkt = dict(_packet(kind="re-review"), implementer_verdict_excluded=False)
        re_res = _result(kind="re-review", thread_id="t-1")
        self.assertTrue(evaluate_review_gate(re_res, re_pkt, expected_thread_id="t-1")["passed"])

    def test_expected_kind_independence_across_kinds_and_live_packet_freshness(self):
        # expected_review_kind enforced for available AND unavailable payloads
        re_pkt = _packet(kind="re-review")
        re_res = _result(kind="re-review")
        mismatch = evaluate_review_gate(re_res, re_pkt, expected_review_kind="implementation")
        self.assertFalse(mismatch["passed"])
        self.assertEqual(mismatch["reason"], "review_kind_mismatch")

        unavail_impl = {"version": 1, "review_kind": "implementation", "reviewer_status": "unavailable"}
        unavail_mismatch = evaluate_review_gate(unavail_impl, None, expected_review_kind="design")
        self.assertFalse(unavail_mismatch["passed"])
        self.assertEqual(unavail_mismatch["reason"], "review_kind_mismatch")

        # Author and designer collisions (including whitespace padding) blocked across design, impl, re-review
        for kind in ("design", "implementation", "re-review"):
            pkt = _packet(kind=kind)
            res = _result(kind=kind)
            self.assertEqual(
                evaluate_review_gate(res, pkt, designer_context="  ctx-rev-2  ")["reason"],
                "reviewer_context_same_as_designer",
            )
            self.assertEqual(
                evaluate_review_gate(res, pkt, author_id=" rev-agent-2 ")["reason"],
                "reviewer_same_as_author",
            )

        # Live packet freshness via repo_root and CLI flags
        root = Path(mkdtemp(prefix="kit-revgate-fresh-"))
        self.addCleanup(_rmtree_readonly, root)
        subprocess.run(["git", "init", "-b", "main"], cwd=str(root), capture_output=True, check=True)
        subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=str(root), capture_output=True, check=True)
        subprocess.run(["git", "config", "user.name", "Tester"], cwd=str(root), capture_output=True, check=True)
        (root / "app.py").write_text("X = 1\n", encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=str(root), capture_output=True, check=True)
        subprocess.run(["git", "commit", "-m", "init"], cwd=str(root), capture_output=True, check=True)
        (root / "app.py").write_text("X = 2\n", encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=str(root), capture_output=True, check=True)
        subprocess.run(["git", "commit", "-m", "change"], cwd=str(root), capture_output=True, check=True)

        pkt = generate_review_packet(
            root, issue_ids=[38], acceptance_criteria=["AC1"], kind="implementation", base_ref="HEAD~1",
            checks={"status": "PASS", "results": []},
        )
        res = _result(
            kind="implementation",
            binding={
                "base_sha": pkt["base_sha"],
                "candidate_digest": pkt["candidate_digest"],
                "packet_digest": pkt["packet_digest"],
                "checks_digest": pkt["checks_digest"],
            },
        )
        # Write fixtures outside repo so repo stays clean
        out_dir = Path(mkdtemp(prefix="kit-revgate-out-"))
        self.addCleanup(_rmtree_readonly, out_dir)
        pkt_path = out_dir / "pkt.json"
        res_path = out_dir / "res.json"
        pkt_path.write_text(json.dumps(pkt), encoding="utf-8")
        res_path.write_text(json.dumps(res), encoding="utf-8")

        fresh_out = json.loads(
            invoke_cli("review", "validate", "--result", res_path, "--packet", pkt_path, "--repo-root", root, "--base", "HEAD~1").stdout
        )
        self.assertTrue(fresh_out["passed"])

        # Orphan --base without --repo-root fails fast
        invoke_cli("review", "validate", "--result", res_path, "--packet", pkt_path, "--base", "HEAD~1", code=1)

        # Mutate repo -> stale_packet detected by CLI review validate --repo-root
        (root / "app.py").write_text("X = 3\n", encoding="utf-8")
        stale_out = json.loads(
            invoke_cli(
                "review", "validate", "--result", res_path, "--packet", pkt_path, "--repo-root", root, "--base", "HEAD~1",
                code=1,
            ).stdout
        )
        self.assertFalse(stale_out["passed"])
        self.assertEqual(stale_out["reason"], "stale_packet")

    def test_malformed_open_blocking_finding_and_blank_identity_args(self):
        pkt = _packet(kind="implementation")

        # I2: missing or non-string finding id with disposition=='approved' returns valid=False / BLOCKED (no crash)
        for bad_finding in (
            {"severity": "major", "status": "open"},
            {"id": 42, "severity": "blocker", "status": "open"},
            {"id": "   ", "severity": "major", "status": "open"},
        ):
            bad_res = _result(kind="implementation", disp="approved", findings=[bad_finding])
            val = validate_review_result(bad_res)
            self.assertFalse(val["valid"])
            self.assertTrue(any("<missing-id>" in e for e in val["errors"]))
            gate = evaluate_review_gate(bad_res, pkt)
            self.assertFalse(gate["passed"])
            self.assertEqual(gate["reason"], "invalid_review_result")

        out_dir = Path(mkdtemp(prefix="kit-revgate-i2i3-"))
        self.addCleanup(_rmtree_readonly, out_dir)
        pkt_path = out_dir / "pkt.json"
        bad_res_path = out_dir / "bad_res.json"
        ok_res_path = out_dir / "ok_res.json"
        pkt_path.write_text(json.dumps(pkt), encoding="utf-8")
        bad_res_path.write_text(
            json.dumps(_result(kind="implementation", disp="approved", findings=[{"severity": "major", "status": "open"}])),
            encoding="utf-8",
        )
        ok_res_path.write_text(json.dumps(_result(kind="implementation")), encoding="utf-8")
        cli_bad = json.loads(invoke_cli("review", "validate", "--result", bad_res_path, "--packet", pkt_path, code=1).stdout)
        self.assertEqual(cli_bad["reason"], "invalid_review_result")

        # I3a: non-None blank or non-string identity arguments raise ValueError / CLI exit 1 consistently
        ok_res = _result(kind="implementation")
        for kw in ("author_id", "author_context", "designer_id", "designer_context"):
            for bad_val in ("", "   ", 123):
                with self.assertRaises(ValueError):
                    evaluate_review_gate(ok_res, pkt, **{kw: bad_val})
        for flag in ("--author-id", "--author-context", "--designer-id", "--designer-context"):
            invoke_cli("review", "validate", "--result", ok_res_path, "--packet", pkt_path, flag, "   ", code=1)
