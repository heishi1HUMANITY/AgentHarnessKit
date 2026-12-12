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
