import json
import os
from pathlib import Path
import platform
import re
import shutil
import stat
import subprocess
import sys
from tempfile import mkdtemp
import unittest

from tools.review_gate import (
    bind_review_approval_to_head,
    capture_checkout_fingerprint,
    evaluate_review_gate,
    run_verification_loop,
    validate_delivery_review_binding,
    validate_delivery_verification,
    validate_review_result,
    verify_read_only_checkout,
)
from tools.review_packet import (
    collect_git_snapshot,
    compute_committed_candidate_digest,
    generate_review_packet,
)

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


def _packet(kind="implementation", base_sha="base-1", plan_sha="plan-1", cand="cand-1", pkt="pkt-1", chk="chk-1", head_sha="head-1"):
    return {
        "version": 1,
        "kind": kind,
        "base_sha": base_sha,
        "head_sha": head_sha,
        "working_tree_dirty": False,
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

    def test_delivery_head_binding_working_tree_mapping_and_verification_contract(self):
        root = Path(mkdtemp(prefix="kit-revbind-"))
        self.addCleanup(_rmtree_readonly, root)
        out_dir = Path(mkdtemp(prefix="kit-revbind-out-"))
        self.addCleanup(_rmtree_readonly, out_dir)

        def git(*args):
            proc = subprocess.run(["git", *args], cwd=str(root), capture_output=True, encoding="utf-8", errors="replace")
            if proc.returncode != 0:
                raise AssertionError(f"git {args} failed: {proc.stderr}")
            return proc.stdout.strip()

        def git_objects_snapshot():
            obj_dir = root / ".git" / "objects"
            return sorted(p.relative_to(obj_dir).as_posix() for p in obj_dir.rglob("*") if p.is_file())

        git("init", "-b", "main")
        git("config", "user.email", "t@example.com")
        git("config", "user.name", "Tester")
        git("config", "core.autocrlf", "true")
        (root / "tests").mkdir()
        (root / "tests" / "__init__.py").write_text("", encoding="utf-8")
        (root / "tests" / "test_ok.py").write_text(
            "import unittest\nclass T(unittest.TestCase):\n    def test_ok(self):\n        self.assertTrue(True)\n",
            encoding="utf-8",
        )
        (root / "app.py").write_bytes(b"VAL = 1\r\n")
        git("add", ".")
        git("commit", "-m", "init")
        base_sha = git("rev-parse", "HEAD")

        # Create clean feature commit A
        git("checkout", "-b", "feat/issue-39")
        (root / "app.py").write_bytes(b"VAL = 2\r\n")
        git("add", "app.py")
        git("commit", "-m", "feat: commit A")
        head_a = git("rev-parse", "HEAD")

        # Snapshot .git/objects and checkout before read-only packet/binding operations
        objects_before = git_objects_snapshot()
        fp_before = capture_checkout_fingerprint(root)

        verif_a = run_verification_loop(root, mode="full", base_ref="main")
        self.assertEqual(verif_a["status"], "PASS")
        self.assertEqual(verif_a["base_sha"], base_sha)
        self.assertEqual(verif_a["head_sha"], head_a)
        self.assertFalse(verif_a["working_tree_dirty"])
        self.assertTrue(verif_a["candidate_tree_digest"])

        pkt_a = generate_review_packet(root, [39], ["AC1"], kind="implementation", base_ref="main", checks=verif_a)
        self.assertEqual(pkt_a["candidate_digest"], verif_a["candidate_digest"])
        self.assertEqual(pkt_a["candidate_tree_digest"], verif_a["candidate_tree_digest"])

        # D3a: compute_committed_candidate_digest resolves short SHAs and symbolic refs to full SHAs
        self.assertEqual(compute_committed_candidate_digest(root, base_sha[:7], head_a[:7]), pkt_a["candidate_digest"])
        self.assertEqual(compute_committed_candidate_digest(root, "main", "HEAD"), pkt_a["candidate_digest"])

        res_a = _result(
            kind="implementation",
            binding={
                "base_sha": pkt_a["base_sha"],
                "candidate_digest": pkt_a["candidate_digest"],
                "packet_digest": pkt_a["packet_digest"],
                "checks_digest": pkt_a["checks_digest"],
            },
        )
        gate_a = evaluate_review_gate(res_a, pkt_a, author_id="author-1", author_context="ctx-author")
        self.assertTrue(gate_a["passed"])
        self.assertEqual(gate_a["head_sha"], head_a)
        self.assertEqual(gate_a["reviewed_head_sha"], head_a)
        self.assertFalse(gate_a["working_tree_dirty"])
        self.assertEqual(gate_a["checks_status"], "PASS")
        self.assertEqual(gate_a["head_binding"]["mode"], "committed_head")
        self.assertIsNone(gate_a["head_binding"]["committed_tree_sha"])
        self.assertTrue(validate_delivery_review_binding(gate_a, head_a, repo_root=root)["valid"])
        self.assertTrue(validate_delivery_verification(verif_a, gate_a, head_a)["valid"])

        # Clean-commit bind_review_approval_to_head enriches committed_tree_sha and stays valid
        bound_a = bind_review_approval_to_head(root, gate_a, head_a)
        self.assertTrue(bound_a["head_binding"]["committed_tree_sha"])
        self.assertTrue(validate_delivery_review_binding(bound_a, head_a, repo_root=root)["valid"])

        # Read-only check: zero .git/objects or checkout mutations
        self.assertEqual(git_objects_snapshot(), objects_before)
        self.assertTrue(verify_read_only_checkout(fp_before, capture_checkout_fingerprint(root)))

        # D3e: forged committed_tree_sha with recomputed binding_digest fails live repo_root validation
        from tools.review_gate import _compute_head_binding_digest

        forged_tree = json.loads(json.dumps(bound_a))
        forged_tree["head_binding"]["committed_tree_sha"] = "0" * 40
        forged_tree["head_binding"]["binding_digest"] = _compute_head_binding_digest(forged_tree["head_binding"])
        self.assertEqual(
            validate_delivery_review_binding(forged_tree, head_a, repo_root=root)["reason"],
            "head_tree_mismatch",
        )

        # D2: malformed packet.checks rejected by evaluate_review_gate; MISSING/FAIL rejected by delivery binding
        for bad_checks in ({}, {"status": None}, {"status": "   "}, "PASS", None):
            bad_pkt = dict(pkt_a, checks=bad_checks)
            bad_gate = evaluate_review_gate(res_a, bad_pkt)
            self.assertFalse(bad_gate["passed"], bad_checks)
            self.assertEqual(bad_gate["reason"], "invalid_review_packet")

        for non_pass in ("MISSING", "FAIL"):
            np_pkt = dict(pkt_a, checks={"status": non_pass, "results": []})
            np_gate = evaluate_review_gate(res_a, np_pkt)
            self.assertTrue(np_gate["passed"])
            self.assertEqual(np_gate["checks_status"], non_pass)
            self.assertEqual(
                validate_delivery_review_binding(np_gate, head_a)["reason"],
                "review_checks_not_passing",
            )
            with self.assertRaises(ValueError):
                bind_review_approval_to_head(root, np_gate, head_a)

        # Synthetic packet without head_sha cannot pass delivery binding
        no_head_pkt = _packet(kind="implementation", head_sha=None)
        no_head_gate = evaluate_review_gate(_result(kind="implementation"), no_head_pkt)
        self.assertIsNone(no_head_gate["head_sha"])
        self.assertIsNone(no_head_gate["head_binding"])
        self.assertEqual(validate_delivery_review_binding(no_head_gate, "head-1")["reason"], "missing_head_binding")

        # Malformed optional packet fields rejected
        for bad_override in (
            {"head_sha": "   "},
            {"working_tree_dirty": "true"},
            {"candidate_tree_digest": ""},
            {"working_tree_dirty": True, "candidate_tree_digest": None},
        ):
            bad_opt_pkt = dict(_packet(kind="implementation"), **bad_override)
            self.assertEqual(evaluate_review_gate(_result(kind="implementation"), bad_opt_pkt)["reason"], "invalid_review_packet")

        # Working-tree review (with CRLF under autocrlf=true + untracked file) -> bind to exact commit H
        (root / "app.py").write_bytes(b"VAL = 3\r\n")
        (root / "extra.py").write_bytes(b"EXTRA = 'ok'\r\n")
        verif_wt = run_verification_loop(root, mode="full", base_ref="main")
        self.assertTrue(verif_wt["working_tree_dirty"])
        pkt_wt = generate_review_packet(root, [39], ["AC1"], kind="re-review", base_ref="main", checks=verif_wt)
        self.assertTrue(pkt_wt["working_tree_dirty"])
        self.assertEqual(pkt_wt["candidate_digest"], verif_wt["candidate_digest"])
        res_wt = _result(
            kind="re-review",
            binding={
                "base_sha": pkt_wt["base_sha"],
                "candidate_digest": pkt_wt["candidate_digest"],
                "packet_digest": pkt_wt["packet_digest"],
                "checks_digest": pkt_wt["checks_digest"],
            },
        )
        gate_wt = evaluate_review_gate(res_wt, pkt_wt, author_id="author-1", author_context="ctx-author")
        self.assertTrue(gate_wt["passed"])
        self.assertTrue(gate_wt["working_tree_dirty"])
        self.assertIsNone(gate_wt["head_sha"])
        self.assertIsNone(gate_wt["head_binding"])
        self.assertEqual(validate_delivery_review_binding(gate_wt, head_a)["reason"], "working_tree_review_unmapped")

        # Omitting reviewed untracked file before commit -> rejected (head_tree_mismatch)
        git("checkout", "-b", "feat/partial")
        git("add", "app.py")
        git("commit", "-m", "partial commit missing extra.py")
        head_partial = git("rev-parse", "HEAD")
        with self.assertRaises(ValueError) as ctx_partial:
            bind_review_approval_to_head(root, gate_wt, head_partial)
        self.assertIn("head_tree_mismatch", str(ctx_partial.exception))

        # Modifying reviewed file before commit -> rejected (head_tree_mismatch)
        git("checkout", "feat/issue-39")
        git("checkout", "-b", "feat/modified")
        (root / "app.py").write_bytes(b"VAL = 3\r\n")
        (root / "extra.py").write_bytes(b"EXTRA = 'tampered'\r\n")
        git("add", "app.py", "extra.py")
        git("commit", "-m", "modified commit")
        head_modified = git("rev-parse", "HEAD")
        with self.assertRaises(ValueError) as ctx_mod:
            bind_review_approval_to_head(root, gate_wt, head_modified)
        self.assertIn("head_tree_mismatch", str(ctx_mod.exception))

        # Unrelated orphan branch (base_sha not ancestor) -> rejected (base_sha_not_ancestor)
        git("checkout", "--orphan", "orphan-branch")
        git("rm", "-rf", "--cached", ".")
        (root / "orphan.txt").write_text("unrelated\n", encoding="utf-8")
        git("add", "orphan.txt")
        git("commit", "-m", "orphan")
        head_orphan = git("rev-parse", "HEAD")
        with self.assertRaises(ValueError) as ctx_orphan:
            bind_review_approval_to_head(root, gate_wt, head_orphan)
        self.assertIn("base_sha_not_ancestor", str(ctx_orphan.exception))
        (root / "orphan.txt").unlink(missing_ok=True)

        # Clean review gate_a cannot be bound to a different commit head_modified
        with self.assertRaises(ValueError) as ctx_remap:
            bind_review_approval_to_head(root, gate_a, head_modified)
        self.assertIn("review_head_sha_mismatch", str(ctx_remap.exception))

        # Exact working-tree commit -> succeeds and validates live against repo_root
        git("checkout", "-f", "feat/issue-39")
        (root / "app.py").write_bytes(b"VAL = 3\r\n")
        (root / "extra.py").write_bytes(b"EXTRA = 'ok'\r\n")
        git("add", "app.py", "extra.py")
        git("commit", "-m", "exact reviewed working tree")
        head_exact = git("rev-parse", "HEAD")

        bound_wt = bind_review_approval_to_head(root, gate_wt, head_exact)
        self.assertEqual(bound_wt["head_sha"], head_exact)
        self.assertEqual(bound_wt["head_binding"]["mode"], "working_tree_to_commit")
        self.assertTrue(validate_delivery_review_binding(bound_wt, head_exact, repo_root=root)["valid"])
        self.assertEqual(validate_delivery_review_binding(bound_wt, head_modified, repo_root=root)["reason"], "review_head_sha_mismatch")

        # Verification accepts both working-tree receipt and fresh clean-commit receipt on head_exact
        verif_exact = run_verification_loop(root, mode="full", base_ref="main")
        self.assertTrue(validate_delivery_verification(verif_wt, bound_wt, head_exact)["valid"])
        self.assertTrue(validate_delivery_verification(verif_exact, bound_wt, head_exact)["valid"])

        # D3c: verification negative cases (exit_code, non-bool dirty, blank fields, dirty-branch mismatch)
        self.assertEqual(
            validate_delivery_verification(dict(verif_exact, exit_code=1), bound_wt, head_exact)["reason"],
            "verification_not_passing",
        )
        self.assertEqual(
            validate_delivery_verification(dict(verif_exact, working_tree_dirty="no"), bound_wt, head_exact)["reason"],
            "invalid_verification_field",
        )
        for opt_k in ("head_sha", "base_sha", "checks_digest", "candidate_tree_digest"):
            self.assertEqual(
                validate_delivery_verification(dict(verif_exact, **{opt_k: "   "}), bound_wt, head_exact)["reason"],
                "invalid_verification_field",
                opt_k,
            )
        self.assertEqual(
            validate_delivery_verification(dict(verif_wt, working_tree_dirty=False), bound_wt, head_exact)["reason"],
            "verification_working_tree_mismatch",
        )
        self.assertEqual(
            validate_delivery_verification(dict(verif_exact, working_tree_dirty=True), bound_wt, head_exact)["reason"],
            "verification_working_tree_dirty",
        )

        # I3: non-dict review_approval and blank/missing expected_head_sha return structured errors
        for bad_approval in (None, "bad", 123, []):
            res_bad_appr = validate_delivery_verification(verif_exact, bad_approval, head_exact)
            self.assertFalse(res_bad_appr["valid"], bad_approval)
            self.assertEqual(res_bad_appr["reason"], "review_approval_required")
        for bad_head in ("", "   ", None, 42):
            res_bad_head = validate_delivery_verification(
                {"status": "PASS", "candidate_digest": pkt_a["candidate_digest"]}, gate_a, bad_head
            )
            self.assertFalse(res_bad_head["valid"], bad_head)
            self.assertEqual(res_bad_head["reason"], "expected_head_sha_required")

        # CLI review bind-head positive & negative
        wt_approval_path = out_dir / "gate-wt.json"
        bound_out_path = out_dir / "bound-wt.json"
        wt_approval_path.write_text(json.dumps(gate_wt), encoding="utf-8")
        invoke_cli("review", "bind-head", "--approval", wt_approval_path, "--repo-root", root, "--head", head_exact, "--out", bound_out_path)
        cli_bound = json.loads(bound_out_path.read_text(encoding="utf-8"))
        self.assertEqual(cli_bound["head_sha"], head_exact)
        self.assertEqual(cli_bound["head_binding"]["mode"], "working_tree_to_commit")
        invoke_cli("review", "bind-head", "--approval", wt_approval_path, "--repo-root", root, "--head", head_modified, code=1)

    def test_verification_loop_unittest_counts_skips_setup_errors_missing_tool_build_only_and_cli(self):
        root = Path(mkdtemp(prefix="kit-revver-"))
        self.addCleanup(_rmtree_readonly, root)
        subprocess.run(["git", "init", "-b", "main"], cwd=str(root), capture_output=True, check=True)
        subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=str(root), capture_output=True, check=True)
        subprocess.run(["git", "config", "user.name", "Tester"], cwd=str(root), capture_output=True, check=True)
        (root / "tests").mkdir()
        (root / "tests" / "__init__.py").write_text("", encoding="utf-8")
        (root / "README.md").write_text("demo\n", encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=str(root), capture_output=True, check=True)
        subprocess.run(["git", "commit", "-m", "init"], cwd=str(root), capture_output=True, check=True)

        # 1. Empty test discovery (full mode) -> FAIL / zero_tests_discovered
        empty_full = run_verification_loop(root, mode="full", base_ref="main")
        self.assertEqual(empty_full["status"], "FAIL")
        self.assertEqual(empty_full["reason"], "zero_tests_discovered")
        self.assertEqual(empty_full["reporter"], "python_unittest")
        self.assertEqual(empty_full["tests_discovered"], 0)
        self.assertEqual(empty_full["tests_executed"], 0)

        # Empty affected module -> FAIL / zero_tests_discovered
        (root / "tests" / "test_empty.py").write_text("import unittest\n", encoding="utf-8")
        empty_aff = run_verification_loop(root, mode="affected", modules=["tests.test_empty"], base_ref="main")
        self.assertEqual(empty_aff["status"], "FAIL")
        self.assertEqual(empty_aff["reason"], "zero_tests_discovered")
        self.assertEqual(empty_aff["tests_discovered"], 0)
        self.assertEqual(empty_aff["tests_executed"], 0)

        # 2. Passing suite (plus stream separation with stdout lacking trailing newline)
        (root / "tests" / "test_pass.py").write_text(
            "import sys, unittest\n"
            "class T(unittest.TestCase):\n"
            "    def test_ok(self):\n"
            "        sys.stdout.write('stdout-without-newline')\n"
            "        sys.stdout.flush()\n"
            "        self.assertEqual(1, 1)\n",
            encoding="utf-8",
        )
        ok_aff = run_verification_loop(root, mode="affected", modules=["tests.test_pass"], base_ref="main")
        self.assertEqual(ok_aff["status"], "PASS")
        self.assertIsNone(ok_aff["reason"])
        self.assertEqual(ok_aff["reporter"], "python_unittest")
        self.assertEqual(ok_aff["tests_discovered"], 1)
        self.assertEqual(ok_aff["tests_executed"], 1)
        self.assertEqual(ok_aff["tests_skipped"], 0)
        self.assertEqual(ok_aff["tests_failed"], 0)
        self.assertEqual(ok_aff["tests_errored"], 0)
        self.assertFalse(ok_aff["partial_skips"])

        # 3. All-skipped via @unittest.skip, runtime self.skipTest, and setUpClass SkipTest
        (root / "tests" / "test_skip_dec.py").write_text(
            "import unittest\nclass T(unittest.TestCase):\n"
            "    @unittest.skip('always skipped')\n    def test_s(self): pass\n",
            encoding="utf-8",
        )
        (root / "tests" / "test_skip_rt.py").write_text(
            "import unittest\nclass T(unittest.TestCase):\n"
            "    def test_s(self): self.skipTest('runtime skip')\n",
            encoding="utf-8",
        )
        (root / "tests" / "test_skip_cls.py").write_text(
            "import unittest\nclass T(unittest.TestCase):\n"
            "    @classmethod\n    def setUpClass(cls): raise unittest.SkipTest('class skip')\n"
            "    def test_s(self): self.assertTrue(True)\n",
            encoding="utf-8",
        )
        for mod in ("tests.test_skip_dec", "tests.test_skip_rt", "tests.test_skip_cls"):
            for sp in ("forbid", "allow_partial"):
                res = run_verification_loop(root, mode="affected", modules=[mod], base_ref="main", skip_policy=sp)
                self.assertEqual(res["status"], "FAIL", (mod, sp, res))
                self.assertEqual(res["reason"], "all_tests_skipped", (mod, sp, res))
                self.assertEqual(res["tests_discovered"], 1, (mod, sp, res))
                self.assertEqual(res["tests_executed"], 0, (mod, sp, res))
                self.assertEqual(res["tests_skipped"], 1, (mod, sp, res))
                self.assertFalse(res["partial_skips"], (mod, sp, res))

        # CLI also rejects all-skipped with exit 1 even under --skip-policy allow_partial
        cli_skip = json.loads(
            invoke_cli(
                "review", "verify", "--mode", "affected", "--module", "tests.test_skip_dec",
                "--repo-root", root, "--base", "main", "--skip-policy", "allow_partial", code=1,
            ).stdout
        )
        self.assertEqual(cli_skip["reason"], "all_tests_skipped")

        # 4. setUpClass error -> FAIL / test_failures (NEVER zero_tests_discovered)
        (root / "tests" / "test_setup_err.py").write_text(
            "import unittest\nclass T(unittest.TestCase):\n"
            "    @classmethod\n    def setUpClass(cls): raise RuntimeError('setup boom')\n"
            "    def test_never(self): self.assertTrue(True)\n",
            encoding="utf-8",
        )
        setup_err = run_verification_loop(root, mode="affected", modules=["tests.test_setup_err"], base_ref="main")
        self.assertEqual(setup_err["status"], "FAIL")
        self.assertEqual(setup_err["reason"], "test_failures")
        self.assertEqual(setup_err["tests_errored"], 1)
        self.assertEqual(setup_err["tests_discovered"], 1)
        self.assertEqual(setup_err["tests_executed"], 1)

        # 5. Partial skips: forbid fails, allow_partial passes (API and CLI)
        (root / "tests" / "test_partial.py").write_text(
            "import unittest\nclass T(unittest.TestCase):\n"
            "    def test_ok(self): self.assertEqual(2, 2)\n"
            "    @unittest.skip('optional')\n    def test_sk(self): pass\n",
            encoding="utf-8",
        )
        p_forbid = run_verification_loop(root, mode="affected", modules=["tests.test_partial"], base_ref="main", skip_policy="forbid")
        self.assertEqual(p_forbid["status"], "FAIL")
        self.assertEqual(p_forbid["reason"], "skipped_tests_forbidden")
        self.assertTrue(p_forbid["partial_skips"])
        self.assertEqual(p_forbid["tests_discovered"], 2)
        self.assertEqual(p_forbid["tests_executed"], 1)
        self.assertEqual(p_forbid["tests_skipped"], 1)

        p_allow = run_verification_loop(root, mode="affected", modules=["tests.test_partial"], base_ref="main", skip_policy="allow_partial")
        self.assertEqual(p_allow["status"], "PASS")
        self.assertIsNone(p_allow["reason"])
        self.assertTrue(p_allow["partial_skips"])
        self.assertEqual(p_allow["tests_discovered"], 2)
        self.assertEqual(p_allow["tests_executed"], 1)
        self.assertEqual(p_allow["tests_skipped"], 1)

        cli_partial_ok = json.loads(
            invoke_cli(
                "review", "verify", "--mode", "affected", "--module", "tests.test_partial",
                "--repo-root", root, "--base", "main", "--skip-policy", "allow_partial", code=0,
            ).stdout
        )
        self.assertEqual(cli_partial_ok["status"], "PASS")
        self.assertTrue(cli_partial_ok["partial_skips"])

        # 6. Assertion failure and import error -> FAIL / test_failures
        (root / "tests" / "test_fail.py").write_text(
            "import unittest\nclass T(unittest.TestCase):\n    def test_bad(self): self.assertEqual(1, 2)\n",
            encoding="utf-8",
        )
        (root / "tests" / "test_err.py").write_text("import nonexistent_module_xyz_123\n", encoding="utf-8")
        fail_rec = run_verification_loop(root, mode="affected", modules=["tests.test_fail"], base_ref="main")
        self.assertEqual(fail_rec["status"], "FAIL")
        self.assertEqual(fail_rec["reason"], "test_failures")
        self.assertEqual(fail_rec["tests_failed"], 1)

        err_rec = run_verification_loop(root, mode="affected", modules=["tests.test_err"], base_ref="main")
        self.assertEqual(err_rec["status"], "FAIL")
        self.assertEqual(err_rec["reason"], "test_failures")
        self.assertGreaterEqual(err_rec["tests_errored"], 1)

        # 7. Missing tool -> NOT_RUN / missing_tool, CLI exit 2
        missing_rec = run_verification_loop(
            root, base_ref="main", command=["nonexistent-review-tool-xyz", "--version"]
        )
        self.assertEqual(missing_rec["status"], "NOT_RUN")
        self.assertEqual(missing_rec["reason"], "missing_tool")
        self.assertEqual(missing_rec["error"], "FileNotFoundError")
        self.assertIsNone(missing_rec["exit_code"])

        cli_missing = json.loads(
            invoke_cli(
                "review", "verify", "--repo-root", root, "--base", "main",
                "--command", "nonexistent-review-tool-xyz", code=2,
            ).stdout
        )
        self.assertEqual(cli_missing["status"], "NOT_RUN")
        self.assertEqual(cli_missing["reason"], "missing_tool")

        # 8. Build-only command (API & CLI) and argument-validation negative cases
        build_ok = run_verification_loop(
            root, mode="affected", base_ref="main",
            command=[sys.executable, "-c", "print('built artifact')"],
            require_executed_tests=False,
        )
        self.assertEqual(build_ok["status"], "PASS")
        self.assertFalse(build_ok["require_executed_tests"])
        self.assertIsNone(build_ok["tests_executed"])

        build_fail = run_verification_loop(
            root, base_ref="main",
            command=[sys.executable, "-c", "raise SystemExit(2)"],
            require_executed_tests=False,
        )
        self.assertEqual(build_fail["status"], "FAIL")
        self.assertEqual(build_fail["reason"], "nonzero_exit")

        cli_build = json.loads(
            invoke_cli(
                "review", "verify", "--mode", "affected", "--repo-root", root, "--base", "main",
                "--build-only", "--command", sys.executable, "--command=-c", "--command", "print('compiled')",
                code=0,
            ).stdout
        )
        self.assertEqual(cli_build["status"], "PASS")
        self.assertFalse(cli_build["require_executed_tests"])

        with self.assertRaises(ValueError):
            run_verification_loop(root, base_ref="main", modules=["tests.test_pass"], command=[sys.executable, "-c", "print('x')"])
        with self.assertRaises(ValueError):
            run_verification_loop(root, base_ref="main", require_executed_tests=False)
        invoke_cli(
            "review", "verify", "--repo-root", root, "--base", "main",
            "--module", "tests.test_pass", "--command", sys.executable, code=1,
        )
        invoke_cli("review", "verify", "--repo-root", root, "--base", "main", "--build-only", code=1)

        # 9. Nonzero exit with passing summary text -> FAIL / nonzero_exit; unknown output on exit 0 -> FAIL / unknown_test_output
        nonzero_pass_text = run_verification_loop(
            root,
            base_ref="main",
            command=[
                sys.executable, "-c",
                "import sys; sys.stderr.write('----------\\nRan 2 tests in 0.001s\\n\\nOK\\n'); raise SystemExit(1)",
            ],
        )
        self.assertEqual(nonzero_pass_text["status"], "FAIL")
        self.assertEqual(nonzero_pass_text["reason"], "nonzero_exit")
        self.assertEqual(nonzero_pass_text["tests_executed"], 2)

        unknown_out = run_verification_loop(
            root,
            base_ref="main",
            command=[sys.executable, "-c", "print('all good maybe')"],
        )
        self.assertEqual(unknown_out["status"], "FAIL")
        self.assertEqual(unknown_out["reason"], "unknown_test_output")
        self.assertIsNone(unknown_out["tests_discovered"])
        self.assertIsNone(unknown_out["tests_executed"])

        # 10. Real Node via run_verification_loop & CLI when Node >= v20 is available
        node_bin = shutil.which("node")
        node_ver = None
        node_major = None
        if node_bin:
            vp = subprocess.run([node_bin, "--version"], capture_output=True, encoding="utf-8", errors="replace", timeout=10)
            if vp.returncode == 0:
                node_ver = vp.stdout.strip()
                m = re.match(r"^v(\d+)\.", node_ver)
                node_major = int(m.group(1)) if m else None
        sys.stderr.write(f"[test_review_gate] runtimes: python={platform.python_version()}, node={node_ver or 'unavailable'}\n")
        if node_bin and node_major is not None and node_major >= 20:
            (root / "ok.test.mjs").write_text(
                "import test from 'node:test';\nimport assert from 'node:assert/strict';\n"
                "test('ok', () => assert.equal(1, 1));\n",
                encoding="utf-8",
            )
            (root / "zero.test.mjs").write_text(
                "import { describe } from 'node:test';\ndescribe('empty', () => {});\n",
                encoding="utf-8",
            )
            (root / "skip.test.mjs").write_text(
                "import test from 'node:test';\ntest('sk', { skip: true }, () => {});\n",
                encoding="utf-8",
            )
            # Spec pinned explicitly: Node 20-22 default to TAP when stdout is not a TTY, Node 23+ default to spec.
            node_ok = run_verification_loop(root, base_ref="main", command=[node_bin, "--test", "--test-reporter=spec", "ok.test.mjs"])
            self.assertEqual(node_ok["status"], "PASS")
            self.assertEqual(node_ok["reporter"], "node_spec")
            self.assertEqual(node_ok["tests_executed"], 1)

            node_zero = run_verification_loop(root, base_ref="main", command=[node_bin, "--test", "zero.test.mjs"])
            self.assertEqual(node_zero["status"], "FAIL")
            self.assertEqual(node_zero["reason"], "zero_tests_discovered")
            self.assertIn(node_zero["reporter"], ("node_spec", "node_tap"))

            node_skip = run_verification_loop(root, base_ref="main", command=[node_bin, "--test", "--test-reporter=tap", "skip.test.mjs"])
            self.assertEqual(node_skip["status"], "FAIL")
            self.assertEqual(node_skip["reporter"], "node_tap")
            self.assertEqual(node_skip["reason"], "all_tests_skipped")

            cli_node_ok = json.loads(
                invoke_cli(
                    "review", "verify", "--repo-root", root, "--base", "main",
                    "--command", node_bin, "--command=--test", "--command", "ok.test.mjs", code=0,
                ).stdout
            )
            self.assertEqual(cli_node_ok["status"], "PASS")
            self.assertEqual(cli_node_ok["tests_executed"], 1)
            # Default reporter differs by Node version; either summary format must be counted.
            self.assertIn(cli_node_ok["reporter"], ("node_spec", "node_tap"))
        else:
            sys.stderr.write("[test_review_gate] explicit gap: Node >= v20 unavailable; skipped live node --test command check.\n")

    def test_validate_delivery_verification_hardened_counts_and_policies(self):
        pkt = _packet(kind="implementation")
        gate = evaluate_review_gate(_result(kind="implementation"), pkt)
        base_verif = {
            "status": "PASS",
            "exit_code": 0,
            "candidate_digest": pkt["candidate_digest"],
            "head_sha": pkt["head_sha"],
            "base_sha": pkt["base_sha"],
            "checks_digest": pkt["checks_digest"],
            "working_tree_dirty": False,
        }

        # Legacy receipt omitting counts/policies and valid build-only receipt still pass
        self.assertTrue(validate_delivery_verification(base_verif, gate, pkt["head_sha"])["valid"])
        self.assertTrue(
            validate_delivery_verification(
                dict(base_verif, require_executed_tests=False, tests_discovered=None, tests_executed=None),
                gate,
                pkt["head_sha"],
            )["valid"]
        )
        # Valid partial skips under allow_partial pass
        self.assertTrue(
            validate_delivery_verification(
                dict(
                    base_verif,
                    require_executed_tests=True,
                    skip_policy="allow_partial",
                    partial_skips=True,
                    tests_discovered=2,
                    tests_executed=1,
                    tests_skipped=1,
                    tests_failed=0,
                    tests_errored=0,
                ),
                gate,
                pkt["head_sha"],
            )["valid"]
        )

        # Invalid field types (including bool counts) -> invalid_verification_field
        for bad_override in (
            {"tests_executed": True},
            {"tests_discovered": False},
            {"tests_skipped": True},
            {"tests_executed": -1},
            {"tests_discovered": "1"},
            {"require_executed_tests": "true"},
            {"skip_policy": "ignore"},
            {"partial_skips": "yes"},
        ):
            res = validate_delivery_verification(dict(base_verif, **bad_override), gate, pkt["head_sha"])
            self.assertFalse(res["valid"], bad_override)
            self.assertEqual(res["reason"], "invalid_verification_field", bad_override)

        # Zero discovery, zero executed, missing count on test-bearing receipt, failures, forbidden skips
        semantic_negatives = [
            ({"tests_discovered": 0, "tests_executed": 0}, "verification_zero_tests_discovered"),
            ({"tests_discovered": 1, "tests_executed": 0, "tests_skipped": 1}, "verification_zero_tests_executed"),
            ({"require_executed_tests": True}, "verification_zero_tests_executed"),
            ({"require_executed_tests": True, "tests_executed": None}, "verification_zero_tests_executed"),
            ({"tests_discovered": 1, "tests_executed": 1, "tests_failed": 1}, "verification_not_passing"),
            ({"tests_discovered": 1, "tests_executed": 1, "tests_errored": 1}, "verification_not_passing"),
            ({"require_executed_tests": False, "tests_failed": 1}, "verification_not_passing"),
            (
                {"require_executed_tests": True, "skip_policy": "forbid", "tests_discovered": 2, "tests_executed": 1, "tests_skipped": 1},
                "verification_skipped_tests_forbidden",
            ),
            (
                {"tests_discovered": 2, "tests_executed": 1, "tests_skipped": 1},
                "verification_skipped_tests_forbidden",
            ),
            (
                {"require_executed_tests": True, "skip_policy": "allow_partial", "tests_discovered": 2, "tests_executed": 0, "tests_skipped": 2},
                "verification_zero_tests_executed",
            ),
        ]
        for bad_override, exp_reason in semantic_negatives:
            res = validate_delivery_verification(dict(base_verif, **bad_override), gate, pkt["head_sha"])
            self.assertFalse(res["valid"], (bad_override, res))
            self.assertEqual(res["reason"], exp_reason, (bad_override, res))

    def test_tracker_free_review_packets_and_non_python_review_verify(self):
        def _git(cwd, *args):
            subprocess.run(["git", *args], cwd=str(cwd), capture_output=True, check=True)

        root = Path(mkdtemp(prefix="kit-standalone-rev-"))
        self.addCleanup(_rmtree_readonly, root)
        _git(root, "init")
        _git(root, "checkout", "-b", "main")
        _git(root, "config", "user.email", "t@example.com")
        _git(root, "config", "user.name", "Tester")
        (root / "app.txt").write_text("v1\n", encoding="utf-8")
        _git(root, "add", "app.txt")
        _git(root, "commit", "-m", "init")
        (root / "app.txt").write_text("v2\n", encoding="utf-8")
        _git(root, "add", "app.txt")
        _git(root, "commit", "-m", "change")

        out_dir = Path(mkdtemp(prefix="kit-standalone-out-"))
        self.addCleanup(_rmtree_readonly, out_dir)

        # 1. Tracker-free packet without --issue or --ref
        pkt_no_ref_path = out_dir / "pkt-free.json"
        invoke_cli(
            "packet", "--repo-root", root, "--base", "main",
            "--criteria", "Standalone change works",
            "--out", pkt_no_ref_path,
        )
        pkt_free = json.loads(pkt_no_ref_path.read_text(encoding="utf-8"))
        self.assertEqual(pkt_free["issue_ids"], [])
        self.assertNotIn("work_refs", pkt_free)
        chk_free = json.loads(invoke_cli("packet-check", "--packet", pkt_no_ref_path, "--repo-root", root, "--base", "main").stdout)
        self.assertTrue(chk_free["fresh"])

        rev_free = {
            "version": 1,
            "review_kind": "implementation",
            "disposition": "approved",
            "reviewer": {
                "id": "rev-free",
                "kind": "independent_agent",
                "context_id": "ctx-rev-free",
                "read_only": True,
                "capabilities": ["review"],
            },
            "binding": {
                "base_sha": pkt_free["base_sha"],
                "candidate_digest": pkt_free["candidate_digest"],
                "packet_digest": pkt_free["packet_digest"],
                "checks_digest": pkt_free["checks_digest"],
            },
            "findings": [],
            "read_only_verified": True,
        }
        rev_free_path = out_dir / "rev-free.json"
        rev_free_path.write_text(json.dumps(rev_free), encoding="utf-8")
        val_free = json.loads(
            invoke_cli(
                "review", "validate", "--result", rev_free_path, "--packet", pkt_no_ref_path,
                "--author-id", "author-1", "--author-context", "ctx-a",
                "--repo-root", root, "--base", "main",
            ).stdout
        )
        self.assertTrue(val_free["passed"])

        # 2. Tracker-neutral --ref work_refs: valid, validated, strict rejection of blank/non-str, tampering detected
        for bad_refs in ([""], ["   "], [123], "JIRA-1"):
            with self.assertRaises(ValueError):
                generate_review_packet(root, acceptance_criteria=["AC"], base_ref="main", work_refs=bad_refs)

        pkt_ref_path = out_dir / "pkt-ref.json"
        invoke_cli(
            "packet", "--repo-root", root, "--base", "main",
            "--ref", "JIRA-42", "--ref", "ENG-7",
            "--criteria", "External tracker ref works",
            "--out", pkt_ref_path,
        )
        pkt_ref = json.loads(pkt_ref_path.read_text(encoding="utf-8"))
        self.assertEqual(pkt_ref["issue_ids"], [])
        self.assertEqual(pkt_ref["work_refs"], ["ENG-7", "JIRA-42"])
        self.assertTrue(
            json.loads(invoke_cli("packet-check", "--packet", pkt_ref_path, "--repo-root", root, "--base", "main").stdout)["fresh"]
        )
        rev_ref = json.loads(json.dumps(rev_free))
        rev_ref["binding"]["packet_digest"] = pkt_ref["packet_digest"]
        self.assertTrue(evaluate_review_gate(rev_ref, pkt_ref, author_id="author-1", author_context="ctx-a", repo_root=root, base_ref="main")["passed"])

        tampered_pkt = json.loads(json.dumps(pkt_ref))
        tampered_pkt["work_refs"] = ["JIRA-999"]
        tampered_path = out_dir / "pkt-tampered.json"
        tampered_path.write_text(json.dumps(tampered_pkt), encoding="utf-8")
        stale = json.loads(invoke_cli("packet-check", "--packet", tampered_path, "--repo-root", root, "--base", "main", code=1).stdout)
        self.assertFalse(stale["fresh"])
        self.assertIn("packet_digest mismatch", stale["reasons"])

        # 3. Auto-detected .agent-harness/verify.py across PASS, all-skipped, zero, build-only, NOT_RUN, malformed
        gate_dir = root / ".agent-harness"
        gate_dir.mkdir()
        verify_script = gate_dir / "verify.py"

        def _write_gate(receipt_obj, exit_code=0):
            verify_script.write_text(
                f"import json, sys\nprint(json.dumps({receipt_obj!r}))\nsys.exit({exit_code})\n",
                encoding="utf-8",
            )

        _write_gate({
            "version": 1,
            "status": "PASS",
            "results": [{
                "id": "node-test",
                "status": "PASS",
                "tests_discovered": 2,
                "tests_executed": 2,
                "tests_skipped": 0,
                "tests_failed": 0,
                "tests_errored": 0,
            }],
        }, exit_code=0)
        v_pass = json.loads(invoke_cli("review", "verify", "--repo-root", root, "--base", "main").stdout)
        self.assertEqual(v_pass["status"], "PASS")
        self.assertEqual(v_pass["reporter"], "harness_verify")
        self.assertEqual(v_pass["tests_executed"], 2)

        # All-skipped gate receipt -> FAIL / all_tests_skipped
        _write_gate({
            "version": 1,
            "status": "PASS",
            "results": [{
                "id": "node-test",
                "status": "PASS",
                "tests_discovered": 2,
                "tests_executed": 0,
                "tests_skipped": 2,
                "tests_failed": 0,
                "tests_errored": 0,
            }],
        }, exit_code=0)
        v_skip = json.loads(invoke_cli("review", "verify", "--repo-root", root, "--base", "main", code=1).stdout)
        self.assertEqual(v_skip["status"], "FAIL")
        self.assertEqual(v_skip["reason"], "all_tests_skipped")

        # Zero discovered -> FAIL / zero_tests_discovered
        _write_gate({
            "version": 1,
            "status": "PASS",
            "results": [{
                "id": "node-test",
                "status": "PASS",
                "tests_discovered": 0,
                "tests_executed": 0,
                "tests_skipped": 0,
                "tests_failed": 0,
                "tests_errored": 0,
            }],
        }, exit_code=0)
        v_zero = json.loads(invoke_cli("review", "verify", "--repo-root", root, "--base", "main", code=1).stdout)
        self.assertEqual(v_zero["reason"], "zero_tests_discovered")

        # Uncounted build-only gate receipt fails when require_executed_tests=True, passes with --build-only
        _write_gate({
            "version": 1,
            "status": "PASS",
            "results": [{"id": "build", "status": "PASS"}],
        }, exit_code=0)
        v_uncounted = json.loads(invoke_cli("review", "verify", "--repo-root", root, "--base", "main", code=1).stdout)
        self.assertEqual(v_uncounted["reason"], "unknown_test_output")
        v_build_ok = json.loads(invoke_cli("review", "verify", "--repo-root", root, "--base", "main", "--build-only", code=0).stdout)
        self.assertEqual(v_build_ok["status"], "PASS")
        self.assertFalse(v_build_ok["require_executed_tests"])

        # NOT_RUN receipt -> exit 2 NOT_RUN
        _write_gate({
            "version": 1,
            "status": "NOT_RUN",
            "results": [{"id": "node-test", "status": "NOT_RUN", "reason": "missing_tool"}],
        }, exit_code=2)
        v_nr = json.loads(invoke_cli("review", "verify", "--repo-root", root, "--base", "main", code=2).stdout)
        self.assertEqual(v_nr["status"], "NOT_RUN")
        self.assertEqual(v_nr["reason"], "missing_tool")

        # Receipt invariant violations: missing_mandatory_ids, scope_mismatch, bool count, empty results
        for bad_receipt in (
            {"version": 1, "status": "PASS", "results": [{"id": "t", "status": "PASS", "tests_discovered": 1, "tests_executed": 1}], "missing_mandatory_ids": ["lint"]},
            {"version": 1, "status": "PASS", "results": [{"id": "t", "status": "PASS", "tests_discovered": 1, "tests_executed": 1}], "scope_mismatch": True},
            {"version": 1, "status": "PASS", "results": [{"id": "t", "status": "PASS", "tests_discovered": True, "tests_executed": 1}]},
            {"version": 1, "status": "PASS", "results": []},
        ):
            _write_gate(bad_receipt, exit_code=0)
            v_bad = json.loads(invoke_cli("review", "verify", "--repo-root", root, "--base", "main", code=1).stdout)
            self.assertEqual(v_bad["status"], "FAIL", bad_receipt)

        # 4. Configured verification.command & affected_command via --config
        cfg_only_full = out_dir / "wf-full.json"
        cfg_only_full.write_text(
            json.dumps({
                "version": 1,
                "verification": {
                    "command": ["{python}", "-c", "print('test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;')"],
                },
            }),
            encoding="utf-8",
        )
        v_cfg_full = json.loads(invoke_cli("review", "verify", "--repo-root", root, "--base", "main", "--config", cfg_only_full).stdout)
        self.assertEqual(v_cfg_full["status"], "PASS")
        self.assertEqual(v_cfg_full["reporter"], "cargo_test")
        self.assertEqual(v_cfg_full["tests_executed"], 3)

        # --mode affected without affected_command must fail closed (never silently run full command)
        invoke_cli("review", "verify", "--repo-root", root, "--base", "main", "--mode", "affected", "--config", cfg_only_full, code=1)

        cfg_aff = out_dir / "wf-aff.json"
        cfg_aff.write_text(
            json.dumps({
                "version": 1,
                "verification": {
                    "affected_command": ["{python}", "-c", "print('test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;')"],
                },
            }),
            encoding="utf-8",
        )
        v_cfg_aff = json.loads(invoke_cli("review", "verify", "--repo-root", root, "--base", "main", "--mode", "affected", "--config", cfg_aff).stdout)
        self.assertEqual(v_cfg_aff["status"], "PASS")
        self.assertEqual(v_cfg_aff["tests_executed"], 1)

        # 5. Auto-discovered .agent-harness/ticket-flow.json overrides .agent-harness/verify.py cleanly
        (gate_dir / "ticket-flow.json").write_text(
            json.dumps({
                "version": 1,
                "verification": {
                    "command": ["{python}", "-c", "print('test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;')"],
                },
            }),
            encoding="utf-8",
        )
        v_autodisc = json.loads(invoke_cli("review", "verify", "--repo-root", root, "--base", "main").stdout)
        self.assertEqual(v_autodisc["status"], "PASS")
        self.assertEqual(v_autodisc["reporter"], "cargo_test")
        self.assertEqual(v_autodisc["tests_executed"], 4)
