import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
from tempfile import mkdtemp
import unittest

from tools.board import InMemoryBoardAdapter
from tools.delivery import (
    FakeDeliveryAdapter,
    GitHubDeliveryAdapter,
    HeadShaMismatchError,
    bind_review_approval_to_head,
    check_git_preflight,
    create_scoped_branch,
    execute_authorized_merge,
    prepare_or_open_pr,
    render_pr_body,
    safe_post_merge_cleanup,
    stage_intended_paths,
    wait_for_required_ci,
)
from tools.review_gate import evaluate_review_gate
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


def _git(cwd, *args):
    proc = subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        capture_output=True,
        encoding="utf-8",
        errors="replace",
    )
    if proc.returncode != 0:
        raise AssertionError(f"git {args} failed: {proc.stderr}")
    return proc.stdout.strip()


class DeliveryTests(unittest.TestCase):
    def _make_repo_with_remote(self):
        base = Path(mkdtemp(prefix="kit-deliv-"))
        self.addCleanup(_rmtree_readonly, base)
        bare = base / "remote.git"
        work = base / "work"
        _git(base, "init", "--bare", str(bare))
        _git(base, "clone", str(bare), str(work))
        _git(work, "checkout", "-b", "main")
        _git(work, "config", "user.email", "t@example.com")
        _git(work, "config", "user.name", "Tester")
        (work / "README.md").write_text("init\n", encoding="utf-8")
        _git(work, "add", "README.md")
        _git(work, "commit", "-m", "init")
        _git(work, "push", "-u", "origin", "main")
        return bare, work

    def test_full_delivery_dirty_preserve_existing_pr_and_safe_cleanup(self):
        bare, work = self._make_repo_with_remote()

        # Cannot branch before design approval
        with self.assertRaises(ValueError):
            create_scoped_branch(work, [18], "delivery", design_approved=False)

        # Create scoped branch after design approval, preserving unrelated dirty file
        (work / "unrelated_notes.txt").write_text("user local note\n", encoding="utf-8")
        branch = create_scoped_branch(work, [18], "delivery", design_approved=True)
        self.assertEqual(branch, "feat/issue-18-delivery")
        (work / "feature.py").write_text("x = 1\n", encoding="utf-8")
        staged = stage_intended_paths(work, ["feature.py"])
        self.assertEqual(staged["staged"], ["feature.py"])
        self.assertIn("unrelated_notes.txt", staged["preserved_unstaged"])
        _git(work, "commit", "-m", "feat(#18): add feature")
        head_sha = _git(work, "rev-parse", "HEAD")

        # Generate real clean-commit packet, verification, and independent approval for head_sha
        saved_note = (work / "unrelated_notes.txt").read_text(encoding="utf-8")
        (work / "unrelated_notes.txt").unlink()
        pkt = generate_review_packet(
            work, [18], ["AC1 passed"], kind="implementation", base_ref="main",
            checks={"status": "PASS", "results": []},
        )
        verif = {
            "mode": "full",
            "status": "PASS",
            "exit_code": 0,
            "base_sha": pkt["base_sha"],
            "head_sha": head_sha,
            "working_tree_dirty": False,
            "candidate_tree_digest": pkt["candidate_tree_digest"],
            "candidate_digest": pkt["candidate_digest"],
        }
        review_res = {
            "version": 1,
            "review_kind": "implementation",
            "disposition": "approved",
            "reviewer": {
                "id": "rev-18",
                "kind": "independent_agent",
                "context_id": "ctx-rev-18",
                "read_only": True,
                "capabilities": ["review"],
            },
            "binding": {
                "base_sha": pkt["base_sha"],
                "candidate_digest": pkt["candidate_digest"],
                "packet_digest": pkt["packet_digest"],
                "checks_digest": pkt["checks_digest"],
            },
            "findings": [],
            "read_only_verified": True,
        }
        approval = evaluate_review_gate(review_res, pkt, author_id="author-1", author_context="ctx-a")
        self.assertTrue(approval["passed"])
        (work / "unrelated_notes.txt").write_text(saved_note, encoding="utf-8")

        # Dry run PR preparation produces no mutations
        tracker = FakeDeliveryAdapter(issues={18: {"id": 18, "state": "OPEN"}})
        body = render_pr_body([18], ["AC1 passed"], {"status": "PASS", "command": ["unittest"]}, "approved")
        self.assertIn("Closes #18", body)
        prev = prepare_or_open_pr(tracker, branch, "main", head_sha, "feat(#18)", body, apply=False)
        self.assertEqual(prev["status"], "PREVIEW")
        self.assertEqual(tracker.mutation_log, [])

        # Open PR, then retry reuses existing PR without duplication
        opened = prepare_or_open_pr(tracker, branch, "main", head_sha, "feat(#18)", body, apply=True)
        self.assertEqual(opened["status"], "CREATED")
        retried = prepare_or_open_pr(tracker, branch, "main", head_sha, "feat(#18)", body, apply=True)
        self.assertEqual(retried["status"], "REUSED")
        self.assertEqual(retried["number"], opened["number"])

        # Changed head_sha blocks PR reuse and blocks merge
        with self.assertRaises(ValueError):
            prepare_or_open_pr(tracker, branch, "main", "other-sha", "feat(#18)", body, apply=True)

        # Delayed CI registration succeeds on poll 3
        def delayed_ci(_pr, attempt):
            if attempt == 1:
                return {"head_sha": head_sha, "checks": []}
            if attempt == 2:
                return {"head_sha": head_sha, "checks": [{"name": "unit", "status": "PENDING"}]}
            return {"head_sha": head_sha, "checks": [{"name": "unit", "status": "PASS"}]}

        ci = wait_for_required_ci(delayed_ci, opened["number"], head_sha, required_checks=["unit"], max_polls=4)
        self.assertEqual(ci["status"], "PASS")
        self.assertEqual(ci["passed_checks"], ["unit"])

        # Denied merge without merge authority
        denied = execute_authorized_merge(
            tracker, opened["number"], head_sha, approval, ci,
            authorization="implement", issue_ids=[18], verification=verif, repo_root=work, required_checks=["unit"],
        )
        self.assertEqual(denied["status"], "BLOCKED")
        self.assertEqual(denied["reason"], "merge_authority_required")

        # Authorized merge confirms closure and updates board Done
        board_cfg = {
            "version": 1,
            "mode": "github_projects",
            "project": {"owner": "org", "number": 1, "status_field": "Status", "status_mapping": {"todo": "Todo", "in_progress": "In Progress", "done": "Done"}},
        }
        board = InMemoryBoardAdapter(items={18: {"status": "in_progress", "owner": "agent-1"}})
        merged = execute_authorized_merge(
            tracker, opened["number"], head_sha, approval, ci,
            authorization="merge", issue_ids=[18], board_config=board_cfg, board_adapter=board, actor="agent-1",
            verification=verif, repo_root=work, required_checks=["unit"],
        )
        self.assertEqual(merged["status"], "MERGED_AND_CLOSED")
        self.assertEqual(merged["reviewer_id"], "rev-18")
        self.assertEqual(merged["candidate_digest"], pkt["candidate_digest"])
        self.assertEqual(merged["head_sha"], head_sha)
        self.assertEqual(board.items[18]["status"], "done")

        # Dirty checkout skips cleanup without deleting unrelated_notes.txt
        dirty_clean = safe_post_merge_cleanup(work, "main", branch, owned_branches=[branch], apply=True)
        self.assertFalse(dirty_clean["base_synced"])
        self.assertEqual(dirty_clean["skipped"][0]["reason"], "dirty_checkout")
        self.assertTrue((work / "unrelated_notes.txt").exists())

        # Remove unrelated file, simulate remote fast-forward merge, then cleanup deletes owned branch
        (work / "unrelated_notes.txt").unlink()
        _git(work, "push", "origin", f"{branch}:main")
        unowned = safe_post_merge_cleanup(work, "main", branch, owned_branches=[], apply=True)
        self.assertEqual(unowned["skipped"][0]["reason"], "unowned_branch")
        _git(work, "checkout", branch)
        ok_clean = safe_post_merge_cleanup(work, "main", branch, owned_branches=[branch], apply=True)
        self.assertTrue(ok_clean["base_synced"])
        self.assertEqual(ok_clean["deleted_branches"], [branch])

    def test_ci_failure_modes_and_cli(self):
        # Failed, cancelled, timed out, missing, and head mismatch CI
        self.assertEqual(
            wait_for_required_ci(lambda _p, _a: {"head_sha": "h1", "checks": [{"name": "u", "status": "FAILURE"}]}, 1, "h1")["next_stage"],
            "fix_reverify",
        )
        self.assertEqual(
            wait_for_required_ci(lambda _p, _a: {"head_sha": "h1", "checks": [{"name": "u", "status": "CANCELLED"}]}, 1, "h1")["status"],
            "CANCELLED",
        )
        self.assertEqual(
            wait_for_required_ci(lambda _p, _a: {"head_sha": "h1", "checks": [{"name": "u", "status": "TIMED_OUT"}]}, 1, "h1")["status"],
            "TIMED_OUT",
        )
        self.assertEqual(
            wait_for_required_ci(lambda _p, _a: {"head_sha": "other", "checks": [{"name": "u", "status": "PASS"}]}, 1, "h1")["status"],
            "HEAD_SHA_MISMATCH",
        )
        self.assertEqual(
            wait_for_required_ci(lambda _p, _a: {"head_sha": "h1", "checks": [{"name": "other", "status": "PASS"}]}, 1, "h1", required_checks=["u"], max_polls=2)["status"],
            "MISSING_REQUIRED_CHECKS",
        )

        # CLI deliver preflight and pr-body
        pre = json.loads(invoke_cli("deliver", "preflight", "--repo-root", KIT, "--base", "HEAD").stdout)
        self.assertEqual(pre["base_ref"], "HEAD")
        pr_body = invoke_cli("deliver", "pr-body", "--issue", "18", "--criteria", "AC1").stdout
        self.assertIn("Closes #18", pr_body)

    def _approve_packet(self, work, pkt, kind="implementation", reviewer_id="rev-39", reviewer_ctx="ctx-rev-39"):
        res = {
            "version": 1,
            "review_kind": kind,
            "disposition": "approved",
            "reviewer": {
                "id": reviewer_id,
                "kind": "independent_agent",
                "context_id": reviewer_ctx,
                "read_only": True,
                "capabilities": ["review"],
            },
            "binding": {
                "base_sha": pkt["base_sha"],
                "candidate_digest": pkt["candidate_digest"],
                "packet_digest": pkt["packet_digest"],
                "checks_digest": pkt["checks_digest"],
            },
            "findings": [],
            "read_only_verified": True,
        }
        gate = evaluate_review_gate(res, pkt, author_id="dev-1", author_context="ctx-dev-1")
        self.assertTrue(gate["passed"], gate)
        return gate

    def _make_verif(self, pkt, status="PASS", exit_code=0):
        return {
            "mode": "full",
            "status": status,
            "exit_code": exit_code,
            "base_sha": pkt["base_sha"],
            "head_sha": pkt["head_sha"],
            "working_tree_dirty": pkt["working_tree_dirty"],
            "candidate_tree_digest": pkt["candidate_tree_digest"],
            "candidate_digest": pkt["candidate_digest"],
        }

    def test_ac3_head_binding_matrix_zero_mutations_and_single_merge_success(self):
        _bare, work = self._make_repo_with_remote()
        branch = create_scoped_branch(work, [39], "head-binding", design_approved=True)

        # Commit A
        (work / "mod.py").write_text("VER = 'A'\n", encoding="utf-8")
        stage_intended_paths(work, ["mod.py"])
        _git(work, "commit", "-m", "feat(#39): commit A")
        head_a = _git(work, "rev-parse", "HEAD")

        pkt_a = generate_review_packet(work, [39], ["AC1"], kind="implementation", base_ref="main", checks={"status": "PASS", "results": []})
        verif_a = self._make_verif(pkt_a)
        gate_a = self._approve_packet(work, pkt_a, kind="implementation")

        board_cfg = {
            "version": 1,
            "mode": "github_projects",
            "project": {"owner": "org", "number": 1, "status_field": "Status", "status_mapping": {"todo": "Todo", "in_progress": "In Progress", "done": "Done"}},
        }

        def assert_rejected_zero_mutations(res, expected_reason, tracker, pr_num, issue_id, board, log_before, updates_before):
            self.assertEqual(res["status"], "BLOCKED", res)
            self.assertEqual(res["reason"], expected_reason, res)
            self.assertFalse(res["merged"])
            self.assertEqual(tracker.get_pr(pr_num)["state"], "OPEN")
            self.assertEqual(tracker.mutation_log, log_before)
            self.assertEqual(tracker.get_issue(issue_id)["state"], "OPEN")
            self.assertEqual(board.items[issue_id]["status"], "in_progress")
            self.assertEqual(board.mutation_log, updates_before)
            clean_res = safe_post_merge_cleanup(work, "main", branch, [branch], apply=True, merge_result=res)
            self.assertFalse(clean_res["base_synced"])
            self.assertEqual(clean_res["deleted_branches"], [])
            self.assertEqual(clean_res["skipped"][0]["reason"], "merge_not_confirmed")
            self.assertIn(branch, _git(work, "for-each-ref", "--format=%(refname:short)", "refs/heads").splitlines())

        # --- Scenario 1 & 3: A -> B + CI fix loop -> fresh review & CI on B succeeds ONCE ---
        tracker = FakeDeliveryAdapter(issues={39: {"id": 39, "state": "OPEN"}})
        board = InMemoryBoardAdapter(items={39: {"status": "in_progress", "owner": "dev-1"}})
        body = render_pr_body([39], ["AC1"], {"status": "PASS", "command": ["unittest"]}, "approved")
        pr = prepare_or_open_pr(tracker, branch, "main", head_a, "feat(#39)", body, apply=True)
        pr_num = pr["number"]

        # CI fails on A -> commit CI fix B -> advance PR to B -> CI passes on B
        ci_fail_a = wait_for_required_ci(lambda _p, _a: {"head_sha": head_a, "checks": [{"name": "unit", "status": "FAILURE"}]}, pr_num, head_a, required_checks=["unit"])
        self.assertEqual(ci_fail_a["next_stage"], "fix_reverify")

        (work / "mod.py").write_text("VER = 'B'\n", encoding="utf-8")
        stage_intended_paths(work, ["mod.py"])
        _git(work, "commit", "-m", "fix(#39): CI fix B")
        head_b = _git(work, "rev-parse", "HEAD")
        tracker.advance_pr_head(pr_num, head_b)

        ci_a = wait_for_required_ci(lambda _p, _a: {"head_sha": head_a, "checks": [{"name": "unit", "status": "PASS"}]}, pr_num, head_a, required_checks=["unit"])
        ci_b = wait_for_required_ci(lambda _p, _a: {"head_sha": head_b, "checks": [{"name": "unit", "status": "PASS"}]}, pr_num, head_b, required_checks=["unit"])

        log_snap = list(tracker.mutation_log)
        upd_snap = list(board.mutation_log)

        # A -> B: original gate_a passed for head B with passing CI on B -> rejected (review_head_sha_mismatch)
        res_ab = execute_authorized_merge(
            tracker, pr_num, head_b, gate_a, ci_b, authorization="merge", issue_ids=[39],
            board_config=board_cfg, board_adapter=board, actor="dev-1", verification=verif_a, repo_root=work, required_checks=["unit"],
        )
        assert_rejected_zero_mutations(res_ab, "review_head_sha_mismatch", tracker, pr_num, 39, board, log_snap, upd_snap)

        # Trying to merge old head A while PR has already moved to head B -> rejected (pr_head_sha_mismatch)
        res_stale_pr = execute_authorized_merge(
            tracker, pr_num, head_a, gate_a, ci_a, authorization="merge", issue_ids=[39],
            board_config=board_cfg, board_adapter=board, actor="dev-1", verification=verif_a, repo_root=work, required_checks=["unit"],
        )
        assert_rejected_zero_mutations(res_stale_pr, "pr_head_sha_mismatch", tracker, pr_num, 39, board, log_snap, upd_snap)

        # Fresh re-review on B
        pkt_b = generate_review_packet(work, [39], ["AC1"], kind="re-review", base_ref="main", checks={"status": "PASS", "results": []})
        verif_b = self._make_verif(pkt_b)
        gate_b = self._approve_packet(work, pkt_b, kind="re-review")

        # Stale verification A with fresh review B -> rejected
        res_stale_v = execute_authorized_merge(
            tracker, pr_num, head_b, gate_b, ci_b, authorization="merge", issue_ids=[39],
            board_config=board_cfg, board_adapter=board, actor="dev-1", verification=verif_a, repo_root=work, required_checks=["unit"],
        )
        assert_rejected_zero_mutations(res_stale_v, "verification_candidate_mismatch", tracker, pr_num, 39, board, log_snap, upd_snap)

        # Stale CI A with fresh review B & verif B -> rejected
        res_stale_ci = execute_authorized_merge(
            tracker, pr_num, head_b, gate_b, ci_a, authorization="merge", issue_ids=[39],
            board_config=board_cfg, board_adapter=board, actor="dev-1", verification=verif_b, repo_root=work, required_checks=["unit"],
        )
        assert_rejected_zero_mutations(res_stale_ci, "ci_head_sha_mismatch", tracker, pr_num, 39, board, log_snap, upd_snap)

        # Missing required CI check -> rejected
        res_miss_ci = execute_authorized_merge(
            tracker, pr_num, head_b, gate_b, ci_b, authorization="merge", issue_ids=[39],
            board_config=board_cfg, board_adapter=board, actor="dev-1", verification=verif_b, repo_root=work, required_checks=["unit", "lint"],
        )
        assert_rejected_zero_mutations(res_miss_ci, "missing_required_ci_checks", tracker, pr_num, 39, board, log_snap, upd_snap)

        # Explicit merge authorization guard preserved
        res_no_auth = execute_authorized_merge(
            tracker, pr_num, head_b, gate_b, ci_b, authorization="implement", issue_ids=[39],
            board_config=board_cfg, board_adapter=board, actor="dev-1", verification=verif_b, repo_root=work, required_checks=["unit"],
        )
        assert_rejected_zero_mutations(res_no_auth, "merge_authority_required", tracker, pr_num, 39, board, log_snap, upd_snap)

        # --- Scenario 5: Missing evidence variants ---
        design_gate = {"status": "APPROVED", "review_kind": "design", "reviewer_id": "r", "reviewer_context": "c", "passed": True}
        tampered_hb = json.loads(json.dumps(gate_b))
        tampered_hb["head_binding"]["binding_digest"] = "0" * 64
        missing_checks_gate = dict(gate_b, checks_status="MISSING")

        missing_cases = [
            ("review_approval_required", None, verif_b, ci_b),
            ("review_approval_required", {"passed": True, "head_sha": head_b}, verif_b, ci_b),
            ("invalid_review_kind", design_gate, verif_b, ci_b),
            ("invalid_head_binding", tampered_hb, verif_b, ci_b),
            ("review_checks_not_passing", missing_checks_gate, verif_b, ci_b),
            ("verification_required", gate_b, None, ci_b),
            ("verification_not_passing", gate_b, self._make_verif(pkt_b, status="FAIL", exit_code=1), ci_b),
            ("ci_not_passing:MISSING", gate_b, verif_b, None),
            ("ci_not_passing:FAIL", gate_b, verif_b, ci_fail_a),
        ]
        for expected_reason, rev_arg, verif_arg, ci_arg in missing_cases:
            res_m = execute_authorized_merge(
                tracker, pr_num, head_b, rev_arg, ci_arg, authorization="merge", issue_ids=[39],
                board_config=board_cfg, board_adapter=board, actor="dev-1", verification=verif_arg, repo_root=work,
            )
            assert_rejected_zero_mutations(res_m, expected_reason, tracker, pr_num, 39, board, log_snap, upd_snap)

        # Fresh review, verification, and CI on B succeeds ONCE
        merged_b = execute_authorized_merge(
            tracker, pr_num, head_b, gate_b, ci_b, authorization="merge", issue_ids=[39],
            board_config=board_cfg, board_adapter=board, actor="dev-1", verification=verif_b, repo_root=work, required_checks=["unit"],
        )
        self.assertEqual(merged_b["status"], "MERGED_AND_CLOSED")
        self.assertEqual(merged_b["head_sha"], head_b)
        self.assertEqual(tracker.get_pr(pr_num)["state"], "MERGED")
        self.assertEqual(tracker.get_issue(39)["state"], "CLOSED")
        self.assertEqual(board.items[39]["status"], "done")
        post_merge_log = list(tracker.mutation_log)
        post_merge_updates = list(board.mutation_log)

        # Second merge call on already-merged PR is blocked with zero duplicate mutations
        merged_again = execute_authorized_merge(
            tracker, pr_num, head_b, gate_b, ci_b, authorization="merge", issue_ids=[39],
            board_config=board_cfg, board_adapter=board, actor="dev-1", verification=verif_b, repo_root=work, required_checks=["unit"],
        )
        self.assertEqual(merged_again["status"], "BLOCKED")
        self.assertEqual(merged_again["reason"], "pr_not_open:MERGED")
        self.assertEqual(tracker.mutation_log, post_merge_log)
        self.assertEqual(board.mutation_log, post_merge_updates)

        # --- Scenario 2: Working-tree review & changed files after review ---
        (work / "mod.py").write_text("VER = 'WT'\n", encoding="utf-8")
        (work / "added.py").write_text("ADDED = 1\n", encoding="utf-8")
        pkt_wt = generate_review_packet(work, [40], ["AC1"], kind="implementation", base_ref="main", checks={"status": "PASS", "results": []})
        verif_wt = self._make_verif(pkt_wt)
        gate_wt = self._approve_packet(work, pkt_wt, kind="implementation")
        self.assertTrue(gate_wt["working_tree_dirty"])
        self.assertIsNone(gate_wt["head_sha"])

        # Change file after working-tree review and commit -> cannot bind
        (work / "added.py").write_text("ADDED = 999\n", encoding="utf-8")
        _git(work, "checkout", "-b", "feat/issue-40-bad")
        _git(work, "add", "mod.py", "added.py")
        _git(work, "commit", "-m", "changed after review")
        head_bad = _git(work, "rev-parse", "HEAD")
        with self.assertRaises(ValueError):
            bind_review_approval_to_head(work, gate_wt, head_bad)

        tracker_wt = FakeDeliveryAdapter(issues={40: {"id": 40, "state": "OPEN"}})
        board_wt = InMemoryBoardAdapter(items={40: {"status": "in_progress", "owner": "dev-1"}})
        body_40 = render_pr_body([40], ["AC1"], {"status": "PASS"}, "approved")
        pr_wt = prepare_or_open_pr(tracker_wt, "feat/issue-40-bad", "main", head_bad, "feat(#40)", body_40, apply=True)
        ci_bad = wait_for_required_ci(lambda _p, _a: {"head_sha": head_bad, "checks": [{"name": "unit", "status": "PASS"}]}, pr_wt["number"], head_bad)
        wt_log_before = list(tracker_wt.mutation_log)
        wt_upd_before = list(board_wt.mutation_log)
        res_unmapped = execute_authorized_merge(
            tracker_wt, pr_wt["number"], head_bad, gate_wt, ci_bad, authorization="merge", issue_ids=[40],
            board_config=board_cfg, board_adapter=board_wt, actor="dev-1", verification=verif_wt, repo_root=work,
        )
        assert_rejected_zero_mutations(
            res_unmapped, "working_tree_review_unmapped", tracker_wt, pr_wt["number"], 40, board_wt,
            wt_log_before, wt_upd_before,
        )

        # Commit exact reviewed working tree -> bind succeeds -> merge succeeds once
        _git(work, "checkout", branch)
        _git(work, "checkout", "-b", "feat/issue-40-exact")
        (work / "mod.py").write_text("VER = 'WT'\n", encoding="utf-8")
        (work / "added.py").write_text("ADDED = 1\n", encoding="utf-8")
        _git(work, "add", "mod.py", "added.py")
        _git(work, "commit", "-m", "exact working tree")
        head_exact = _git(work, "rev-parse", "HEAD")
        bound_wt = bind_review_approval_to_head(work, gate_wt, head_exact)
        tracker_wt.advance_pr_head(pr_wt["number"], head_exact)
        ci_exact = wait_for_required_ci(lambda _p, _a: {"head_sha": head_exact, "checks": [{"name": "unit", "status": "PASS"}]}, pr_wt["number"], head_exact)
        merged_wt = execute_authorized_merge(
            tracker_wt, pr_wt["number"], head_exact, bound_wt, ci_exact, authorization="merge", issue_ids=[40],
            board_config=board_cfg, board_adapter=board_wt, actor="dev-1", verification=verif_wt, repo_root=work,
        )
        self.assertEqual(merged_wt["status"], "MERGED_AND_CLOSED")
        self.assertEqual(merged_wt["head_binding"]["mode"], "working_tree_to_commit")
        self.assertEqual(board_wt.items[40]["status"], "done")

        # --- Scenario 4: Head change DURING merge (race between get_pr and merge_pr) ---
        _git(work, "checkout", branch)
        tracker_race = FakeDeliveryAdapter(issues={41: {"id": 41, "state": "OPEN"}})
        board_race = InMemoryBoardAdapter(items={41: {"status": "in_progress", "owner": "dev-1"}})
        body_41 = render_pr_body([41], ["AC1"], {"status": "PASS"}, "approved")
        pr_race = prepare_or_open_pr(tracker_race, branch, "main", head_a, "feat(#41)", body_41, apply=True)
        # Simulate concurrent push A -> B right when merge_pr begins
        tracker_race.on_before_merge = lambda adapter, pnum, _exp: adapter.advance_pr_head(pnum, head_b)

        race_log_before = list(tracker_race.mutation_log)
        race_upd_before = list(board_race.mutation_log)
        res_race = execute_authorized_merge(
            tracker_race, pr_race["number"], head_a, gate_a, ci_a, authorization="merge", issue_ids=[41],
            board_config=board_cfg, board_adapter=board_race, actor="dev-1", verification=verif_a, repo_root=work,
        )
        assert_rejected_zero_mutations(
            res_race, "head_changed_during_merge", tracker_race, pr_race["number"], 41, board_race,
            race_log_before, race_upd_before,
        )
        self.assertEqual(tracker_race.get_pr(pr_race["number"])["head_sha"], head_b)

        # Fresh review, verification, and CI on B now succeeds once
        merged_after_race = execute_authorized_merge(
            tracker_race, pr_race["number"], head_b, gate_b, ci_b, authorization="merge", issue_ids=[41],
            board_config=board_cfg, board_adapter=board_race, actor="dev-1", verification=verif_b, repo_root=work,
        )
        self.assertEqual(merged_after_race["status"], "MERGED_AND_CLOSED")
        self.assertEqual(board_race.items[41]["status"], "done")

        # --- D2: Post-merge get_pr missing/null/blank/mismatched head_sha returns INCOMPLETE without syncing board ---
        for bad_post_head in ("<omit>", None, "", "   ", head_a):
            class _BadPostMergeAdapter(FakeDeliveryAdapter):
                def get_pr(self, pr_number):
                    pr_obj = super().get_pr(pr_number)
                    if pr_obj and pr_obj.get("state") == "MERGED":
                        if bad_post_head == "<omit>":
                            pr_obj.pop("head_sha", None)
                        else:
                            pr_obj["head_sha"] = bad_post_head
                    return pr_obj

            t_post = _BadPostMergeAdapter(issues={42: {"id": 42, "state": "OPEN"}})
            b_post = InMemoryBoardAdapter(items={42: {"status": "in_progress", "owner": "dev-1"}})
            p_post = prepare_or_open_pr(t_post, branch, "main", head_b, "feat(#42)", render_pr_body([42], ["AC1"], {"status": "PASS"}, "approved"), apply=True)
            res_post = execute_authorized_merge(
                t_post, p_post["number"], head_b, gate_b, ci_b, authorization="merge", issue_ids=[42],
                board_config=board_cfg, board_adapter=b_post, actor="dev-1", verification=verif_b, repo_root=work,
            )
            self.assertEqual(res_post["status"], "INCOMPLETE", bad_post_head)
            self.assertEqual(res_post["reason"], "merge_head_sha_mismatch", bad_post_head)
            self.assertEqual(b_post.items[42]["status"], "in_progress")
            self.assertEqual(b_post.mutation_log, [])

    def test_github_delivery_adapter_head_recheck_and_merge_errors(self):
        # get_pr fetches headRefOid -> head_sha; merge_pr rechecks get_pr before calling gh pr merge
        calls = []

        class _StubGH(GitHubDeliveryAdapter):
            def __init__(self, responses):
                super().__init__("org/repo")
                self._responses = list(responses)

            def _gh(self, args):
                calls.append(list(args))
                nxt = self._responses.pop(0)
                if isinstance(nxt, Exception):
                    raise nxt
                return nxt

        # 1. get_pr returns normalized head_sha from headRefOid
        gh1 = _StubGH([json.dumps({"number": 7, "state": "OPEN", "url": "https://example/7", "headRefOid": "sha-a"})])
        pr_info = gh1.get_pr(7)
        self.assertEqual(pr_info["head_sha"], "sha-a")
        self.assertIn("headRefOid", calls[-1][-1])

        # 2. merge_pr aborts with HeadShaMismatchError without calling gh pr merge when head moved
        calls.clear()
        gh2 = _StubGH([json.dumps({"number": 7, "state": "OPEN", "url": "https://example/7", "headRefOid": "sha-b"})])
        with self.assertRaises(HeadShaMismatchError):
            gh2.merge_pr(7, "sha-a")
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][:2], ["pr", "view"])

        # 3. merge_pr aborts with HeadShaMismatchError when PR is not OPEN
        calls.clear()
        gh3 = _StubGH([json.dumps({"number": 7, "state": "MERGED", "url": "https://example/7", "headRefOid": "sha-a"})])
        with self.assertRaises(HeadShaMismatchError):
            gh3.merge_pr(7, "sha-a")
        self.assertEqual(len(calls), 1)

        # 4. merge_pr succeeds when head matches and passes --match-head-commit
        calls.clear()
        gh4 = _StubGH([
            json.dumps({"number": 7, "state": "OPEN", "url": "https://example/7", "headRefOid": "sha-a"}),
            "",
        ])
        gh4.merge_pr(7, "sha-a")
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[1][:2], ["pr", "merge"])
        self.assertIn("--match-head-commit", calls[1])
        self.assertIn("sha-a", calls[1])

        # 5. merge_pr translates GitHub merge-time race error into HeadShaMismatchError
        calls.clear()
        gh5 = _StubGH([
            json.dumps({"number": 7, "state": "OPEN", "url": "https://example/7", "headRefOid": "sha-a"}),
            RuntimeError("Head branch was modified. Review and try the merge again."),
        ])
        with self.assertRaises(HeadShaMismatchError):
            gh5.merge_pr(7, "sha-a")
