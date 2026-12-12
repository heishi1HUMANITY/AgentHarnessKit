import os
from pathlib import Path
import shutil
import stat
import subprocess
import unittest
from tempfile import mkdtemp

from tools.backlog import analyze_backlog, select_named, select_next
from tools.board import InMemoryBoardAdapter, sync_board_status
from tools.delivery import (
    FakeDeliveryAdapter,
    create_scoped_branch,
    execute_authorized_merge,
    prepare_or_open_pr,
    render_pr_body,
    safe_post_merge_cleanup,
    stage_intended_paths,
    wait_for_required_ci,
)
from tools.review_gate import evaluate_review_gate
from tools.review_packet import generate_review_packet, verify_packet_freshness
from tools.triage import evaluate_unlocks_after_close
from tools.workflow import advance_stage, init_run, resume_run, validate_run_state

KIT = Path(__file__).resolve().parents[1]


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


class Phase0CheckpointTests(unittest.TestCase):
    def _make_repo(self):
        base = Path(mkdtemp(prefix="kit-cp-"))
        self.addCleanup(_rmtree_readonly, base)
        bare = base / "remote.git"
        work = base / "work"
        _git(base, "init", "--bare", str(bare))
        _git(base, "clone", str(bare), str(work))
        _git(work, "checkout", "-b", "main")
        _git(work, "config", "user.email", "t@example.com")
        _git(work, "config", "user.name", "Tester")
        (work / "README.md").write_text("clean\n", encoding="utf-8")
        _git(work, "add", "README.md")
        _git(work, "commit", "-m", "init")
        _git(work, "push", "-u", "origin", "main")
        return work

    def test_fresh_session_discovery_and_synthetic_checkpoint_unlock(self):
        agents_md = (KIT / "AGENTS.md").read_text(encoding="utf-8")
        self.assertIn("skills/issue-driven-development/SKILL.md", agents_md)
        self.assertIn("skills/issue-triage/SKILL.md", agents_md)
        self.assertIn("skills/independent-review/SKILL.md", agents_md)

        snap = {
            "version": 1,
            "source": "fixture",
            "complete": True,
            "issues": [
                {"id": 1, "title": "[Roadmap]", "state": "open", "labels": ["tracking"], "sub_issues_count": 4},
                {"id": 19, "title": "[P0][Phase 0][Checkpoint] Prove E2E", "state": "open", "priority": "P0", "milestone": {"number": 4, "title": "Phase 0"}, "is_checkpoint": True},
                {"id": 2, "title": "[P0][Lifecycle] Readiness", "state": "open", "priority": "P0", "milestone": {"number": 1, "title": "Phase 1"}, "blocked_by": [19]},
                {"id": 6, "title": "[P0][PHP] Identify PHP", "state": "open", "priority": "P0", "milestone": {"number": 1, "title": "Phase 1"}, "blocked_by": [19]},
                {"id": 8, "title": "[P0][Kit CI] Single verify", "state": "open", "priority": "P0", "milestone": {"number": 1, "title": "Phase 1"}, "blocked_by": [19]},
                {"id": 3, "title": "[P0][Plan] Plan", "state": "open", "priority": "P0", "milestone": {"number": 1, "title": "Phase 1"}, "blocked_by": [2]},
            ],
        }
        analysis = analyze_backlog(snap)
        self.assertEqual(select_next(analysis)["selected"]["id"], 19)
        self.assertEqual(select_named(analysis, 2)["status"], "BLOCKED")

        # Synthetic closure of #19 unlocks #2, #6, and #8 (not #3)
        unlocks = evaluate_unlocks_after_close(snap, 19)
        self.assertEqual(unlocks["newly_unlocked"], [2, 6, 8])

    def _design_pair(self, base_sha, plan_digest):
        pkt = {
            "version": 1,
            "kind": "design",
            "base_sha": base_sha,
            "plan_sha256": plan_digest,
            "packet_digest": f"dpkt-{plan_digest[:12]}",
            "implementer_verdict_excluded": True,
        }
        res = {
            "version": 1,
            "review_kind": "design",
            "disposition": "approved",
            "reviewer": {"id": "rev-design", "kind": "independent_agent", "context_id": "ctx-design-rev", "read_only": True, "capabilities": ["review"]},
            "binding": {"base_sha": base_sha, "plan_digest": plan_digest, "packet_digest": pkt["packet_digest"]},
            "findings": [],
            "read_only_verified": True,
        }
        return {"review_result": res, "review_packet": pkt}

    def test_end_to_end_delivery_with_fix_loop_recovery_and_auth_stops(self):
        work = self._make_repo()
        base_sha = _git(work, "rev-parse", "HEAD")

        # Missing authorizations stop cleanly (register_only, plan_only, implement)
        st_reg = init_run([19], mode="next", authorization="register_only")
        advance_stage(st_reg, "select", {"eligible": True})
        self.assertEqual(st_reg["stop_reason"], "register_only_complete")

        st_plan = init_run([19], mode="plan_only", authorization="plan_only", designer_id="designer-1", designer_context="ctx-1")
        advance_stage(st_plan, "select", {"eligible": True})
        advance_stage(st_plan, "preflight", {"base_sha": base_sha, "acceptance_criteria": ["AC1"], "baseline_checks": {"status": "PASS"}, "verification_plan": "unittest"})
        advance_stage(st_plan, "design_review", self._design_pair(base_sha, st_plan["stages"]["preflight"]["plan_digest"]))
        self.assertEqual(st_plan["stop_reason"], "plan_only_complete")

        st_impl_auth = init_run([19], mode="named", authorization="implement", designer_id="designer-1", designer_context="ctx-1", author_id="author-1", author_context="ctx-1")
        advance_stage(st_impl_auth, "select", {"eligible": True})
        advance_stage(st_impl_auth, "preflight", {"base_sha": base_sha, "acceptance_criteria": ["AC1"], "baseline_checks": {"status": "PASS"}, "verification_plan": "unittest"})
        advance_stage(st_impl_auth, "design_review", self._design_pair(base_sha, st_impl_auth["stages"]["preflight"]["plan_digest"]))
        advance_stage(st_impl_auth, "implement", {"eligibility_rechecked": True, "branch": "feat/issue-19-auth", "candidate_digest": "c1", "verification": {"status": "PASS", "candidate_digest": "c1"}})
        auth_pkt = {"version": 1, "kind": "implementation", "base_sha": base_sha, "head_sha": "h99", "working_tree_dirty": False, "candidate_digest": "c1", "packet_digest": "p1", "checks_digest": "chk1", "implementer_verdict_excluded": True}
        auth_res = {
            "version": 1,
            "review_kind": "implementation",
            "disposition": "approved",
            "reviewer": {"id": "rev-2", "kind": "independent_agent", "context_id": "ctx-2", "read_only": True, "capabilities": ["review"]},
            "binding": {"base_sha": base_sha, "candidate_digest": "c1", "packet_digest": "p1", "checks_digest": "chk1"},
            "findings": [],
            "read_only_verified": True,
        }
        advance_stage(st_impl_auth, "impl_review", {"review_result": auth_res, "review_packet": auth_pkt})
        advance_stage(st_impl_auth, "pr_ci_merge", {"pr_number": 99, "head_sha": "h99", "ci_status": "PASS", "ci_head_sha": "h99", "merged": False})
        self.assertEqual(st_impl_auth["stop_reason"], "awaiting_merge_authority")
        self.assertTrue(validate_run_state(st_impl_auth)["valid"])

        # Full authorized run with reviewer_unavailable recovery, fix loop, dirty file preserve, and merge
        st = init_run([19], mode="named", authorization="merge", run_id="cp-run-1", designer_id="designer-1", designer_context="ctx-1", author_id="author-1", author_context="ctx-1")
        advance_stage(st, "select", {"eligible": True})
        advance_stage(st, "preflight", {"base_sha": base_sha, "acceptance_criteria": ["AC1"], "baseline_checks": {"status": "PASS"}, "verification_plan": "unittest"})
        plan_digest = st["stages"]["preflight"]["plan_digest"]
        advance_stage(st, "design_review", {"reviewer_status": "unavailable"})
        self.assertEqual(st["stop_reason"], "reviewer_unavailable")
        advance_stage(st, "design_review", self._design_pair(base_sha, plan_digest))

        # Unrelated dirty file preserved across branch, stage, and cleanup
        (work / "dirty_user_note.txt").write_text("keep me\n", encoding="utf-8")
        branch = create_scoped_branch(work, [19], "checkpoint", design_approved=True)
        (work / "impl.py").write_text("VAL = 1\n", encoding="utf-8")
        staged = stage_intended_paths(work, ["impl.py"])
        self.assertIn("dirty_user_note.txt", staged["preserved_unstaged"])
        _git(work, "commit", "-m", "feat(#19): initial")

        pkt_v1 = generate_review_packet(work, [19], ["AC1"], kind="implementation", base_ref="main", checks={"status": "PASS", "results": []})
        advance_stage(st, "implement", {
            "eligibility_rechecked": True,
            "branch": branch,
            "candidate_digest": pkt_v1["candidate_digest"],
            "verification": {"status": "PASS", "candidate_digest": pkt_v1["candidate_digest"]},
        })

        # Resume after interruption reuses existing claim without double-claiming
        resumed = resume_run(st)
        self.assertEqual(resumed["claim_action"], "reused")

        # Major finding -> fix -> stale check -> re-review
        rev_v1 = {
            "version": 1,
            "review_kind": "implementation",
            "disposition": "changes_requested",
            "reviewer": {"id": "rev-2", "kind": "independent_agent", "context_id": "ctx-2", "read_only": True, "capabilities": ["review"]},
            "binding": {"base_sha": pkt_v1["base_sha"], "candidate_digest": pkt_v1["candidate_digest"], "packet_digest": pkt_v1["packet_digest"], "checks_digest": pkt_v1["checks_digest"]},
            "findings": [{"id": "F1", "fingerprint": "fp-1", "severity": "major", "path": "impl.py", "evidence": "VAL=1", "trigger": "check", "required_action": "set VAL=2", "status": "open"}],
            "read_only_verified": True,
            "thread_id": "cp-thread-19",
        }
        self.assertFalse(evaluate_review_gate(rev_v1, pkt_v1, author_id="author-1", author_context="ctx-1")["passed"])
        advance_stage(st, "impl_review", {"review_result": rev_v1, "review_packet": pkt_v1})

        (work / "impl.py").write_text("VAL = 2\n", encoding="utf-8")
        stage_intended_paths(work, ["impl.py"])
        _git(work, "commit", "-m", "fix(#19): address F1")
        self.assertFalse(verify_packet_freshness(pkt_v1, work)["fresh"])

        pkt_v2 = generate_review_packet(work, [19], ["AC1"], kind="re-review", base_ref="main", checks={"status": "PASS", "results": []})
        # Stale approval on pkt_v1 is rejected against pkt_v2
        stale_rev = {
            "version": 1,
            "review_kind": "re-review",
            "disposition": "approved",
            "reviewer": {"id": "rev-2", "kind": "independent_agent", "context_id": "ctx-2", "read_only": True, "capabilities": ["review"]},
            "binding": {"base_sha": pkt_v1["base_sha"], "candidate_digest": pkt_v1["candidate_digest"], "packet_digest": pkt_v1["packet_digest"], "checks_digest": pkt_v1["checks_digest"]},
            "findings": [],
            "read_only_verified": True,
            "thread_id": "cp-thread-19",
        }
        self.assertEqual(evaluate_review_gate(stale_rev, pkt_v2)["reason"], "stale_candidate_digest")
        advance_stage(st, "fix_reverify", {
            "addressed_findings": ["F1"],
            "candidate_digest": pkt_v2["candidate_digest"],
            "verification": {"status": "PASS", "candidate_digest": pkt_v2["candidate_digest"]},
        })
        rev_v2 = {
            "version": 1,
            "review_kind": "re-review",
            "disposition": "approved",
            "reviewer": {"id": "rev-2", "kind": "independent_agent", "context_id": "ctx-2", "read_only": True, "capabilities": ["review"]},
            "binding": {"base_sha": pkt_v2["base_sha"], "candidate_digest": pkt_v2["candidate_digest"], "packet_digest": pkt_v2["packet_digest"], "checks_digest": pkt_v2["checks_digest"]},
            "findings": [{"id": "F1", "fingerprint": "fp-1", "severity": "major", "path": "impl.py", "evidence": "VAL=2", "trigger": "check", "required_action": "set VAL=2", "status": "resolved"}],
            "read_only_verified": True,
            "thread_id": "cp-thread-19",
        }
        gate_v2 = evaluate_review_gate(
            rev_v2,
            pkt_v2,
            author_id="author-1",
            author_context="ctx-1",
            designer_id="designer-1",
            designer_context="ctx-1",
            prior_results=[rev_v1],
        )
        self.assertTrue(gate_v2["passed"])
        self.assertTrue(gate_v2["working_tree_dirty"])
        self.assertIsNone(gate_v2["head_sha"])
        advance_stage(st, "re_review", {"review_result": rev_v2, "review_packet": pkt_v2})

        # PR, CI failure -> Stage 6/7 loop, then CI pass -> merge authority check -> Stage 8/9 completion
        head_sha = _git(work, "rev-parse", "HEAD")
        ci_fail = wait_for_required_ci(lambda _p, _a: {"head_sha": head_sha, "checks": [{"name": "u", "status": "FAILURE"}]}, 1, head_sha)
        self.assertEqual(ci_fail["next_stage"], "fix_reverify")

        tracker = FakeDeliveryAdapter(issues={19: {"id": 19, "state": "OPEN"}})
        board_cfg = {
            "version": 1,
            "mode": "github_projects",
            "project": {"owner": "org", "number": 1, "status_field": "Status", "status_mapping": {"todo": "Todo", "in_progress": "In Progress", "done": "Done"}},
        }
        board = InMemoryBoardAdapter(items={19: {"status": "todo", "owner": None}})
        sync_board_status(board_cfg, 19, "in_progress", actor="agent-1", adapter=board, apply=True)

        body = render_pr_body([19], ["AC1"], {"status": "PASS", "command": ["unittest"]}, "approved")
        pr = prepare_or_open_pr(tracker, branch, "main", head_sha, "feat(#19)", body, apply=True)

        # Unmapped working-tree approval (dirty_user_note.txt not in commit) cannot merge
        ci_pass_old = wait_for_required_ci(lambda _p, _a: {"head_sha": head_sha, "checks": [{"name": "u", "status": "PASS"}]}, pr["number"], head_sha)
        blocked_dirty = execute_authorized_merge(
            tracker,
            pr["number"],
            head_sha,
            gate_v2,
            ci_pass_old,
            authorization="merge",
            issue_ids=[19],
            verification={"status": "PASS", "candidate_digest": pkt_v2["candidate_digest"]},
            repo_root=work,
            required_checks=["u"],
            board_config=board_cfg,
            board_adapter=board,
            actor="agent-1",
        )
        self.assertEqual(blocked_dirty["status"], "BLOCKED")
        self.assertEqual(tracker.get_pr(pr["number"])["state"], "OPEN")
        self.assertEqual(tracker.get_issue(19)["state"], "OPEN")
        self.assertEqual(board.items[19]["status"], "in_progress")

        # Workflow state handles CI failure -> fix_reverify -> re_review -> pr_ci_merge -> reconcile_close
        advance_stage(st, "pr_ci_merge", {"pr_number": pr["number"], "head_sha": head_sha, "ci_fix_required": True, "ci_status": "FAIL"})
        saved_dirty = (work / "dirty_user_note.txt").read_text(encoding="utf-8")
        (work / "dirty_user_note.txt").unlink()
        (work / "impl.py").write_text("VAL = 3\n", encoding="utf-8")
        stage_intended_paths(work, ["impl.py"])
        _git(work, "commit", "-m", "fix(#19): CI fix")
        head_sha_v3 = _git(work, "rev-parse", "HEAD")
        tracker.advance_pr_head(pr["number"], head_sha_v3)

        pkt_v3 = generate_review_packet(work, [19], ["AC1"], kind="re-review", base_ref="main", checks={"status": "PASS", "results": []})
        ver_v3 = {
            "status": "PASS",
            "candidate_digest": pkt_v3["candidate_digest"],
            "head_sha": head_sha_v3,
            "working_tree_dirty": False,
            "candidate_tree_digest": pkt_v3["candidate_tree_digest"],
        }
        advance_stage(st, "fix_reverify", {"addressed_findings": ["CI fix"], "candidate_digest": pkt_v3["candidate_digest"], "verification": ver_v3})
        rev_v3 = {
            "version": 1,
            "review_kind": "re-review",
            "disposition": "approved",
            "reviewer": {"id": "rev-2", "kind": "independent_agent", "context_id": "ctx-2", "read_only": True, "capabilities": ["review"]},
            "binding": {"base_sha": pkt_v3["base_sha"], "candidate_digest": pkt_v3["candidate_digest"], "packet_digest": pkt_v3["packet_digest"], "checks_digest": pkt_v3["checks_digest"]},
            "findings": [{"id": "F1", "fingerprint": "fp-1", "severity": "major", "path": "impl.py", "evidence": "VAL=3", "trigger": "check", "required_action": "set VAL=2", "status": "resolved"}],
            "read_only_verified": True,
            "thread_id": "cp-thread-19",
        }
        gate_v3 = evaluate_review_gate(
            rev_v3,
            pkt_v3,
            author_id="author-1",
            author_context="ctx-1",
            designer_id="designer-1",
            designer_context="ctx-1",
            prior_results=[rev_v1, rev_v2],
        )
        self.assertTrue(gate_v3["passed"])
        advance_stage(st, "re_review", {"review_result": rev_v3, "review_packet": pkt_v3})

        ci_pass = wait_for_required_ci(lambda _p, _a: {"head_sha": head_sha_v3, "checks": [{"name": "u", "status": "PASS"}]}, pr["number"], head_sha_v3)
        self.assertEqual(
            execute_authorized_merge(
                tracker,
                pr["number"],
                head_sha_v3,
                gate_v3,
                ci_pass,
                authorization="implement",
                issue_ids=[19],
                verification=ver_v3,
                repo_root=work,
                required_checks=["u"],
            )["status"],
            "BLOCKED",
        )
        merged = execute_authorized_merge(
            tracker,
            pr["number"],
            head_sha_v3,
            gate_v3,
            ci_pass,
            authorization="merge",
            issue_ids=[19],
            verification=ver_v3,
            repo_root=work,
            required_checks=["u"],
            board_config=board_cfg,
            board_adapter=board,
            actor="agent-1",
        )
        self.assertEqual(merged["status"], "MERGED_AND_CLOSED")
        self.assertEqual(merged["head_sha"], head_sha_v3)
        self.assertEqual(board.items[19]["status"], "done")

        advance_stage(st, "pr_ci_merge", {
            "pr_number": pr["number"],
            "head_sha": head_sha_v3,
            "pr_head_sha": head_sha_v3,
            "ci_required": True,
            "ci_status": "PASS",
            "ci_head_sha": head_sha_v3,
            "ci_result": ci_pass,
            "required_checks": ["u"],
            "merged": True,
            "merged_head_sha": head_sha_v3,
            "merge_result": merged,
            "repo_root": str(work),
        })

        # Cleanup refuses unconfirmed merge, skips while dirty_user_note.txt exists, then succeeds once clean
        (work / "dirty_user_note.txt").write_text(saved_dirty, encoding="utf-8")
        self.assertEqual(
            safe_post_merge_cleanup(work, "main", branch, [branch], apply=True, merge_result={"status": "BLOCKED"})["skipped"][0]["reason"],
            "merge_not_confirmed",
        )
        self.assertEqual(safe_post_merge_cleanup(work, "main", branch, [branch], apply=True, merge_result=merged)["skipped"][0]["reason"], "dirty_checkout")
        self.assertTrue((work / "dirty_user_note.txt").exists())
        (work / "dirty_user_note.txt").unlink()
        _git(work, "push", "origin", f"{branch}:main")
        cleaned = safe_post_merge_cleanup(work, "main", branch, [branch], apply=True, merge_result=merged)
        self.assertTrue(cleaned["base_synced"])
        self.assertEqual(cleaned["deleted_branches"], [branch])

        advance_stage(st, "reconcile_close", {
            "merge_confirmed": True,
            "issues_closed": True,
            "base_synced": cleaned["base_synced"],
            "cleanup_status": "deleted " + branch,
            "board_status": merged["board_status"],
            "next_ready": [2, 6, 8],
        })
        self.assertEqual(st["current_stage"], "completed")
        self.assertEqual(st["status"], "completed")
        self.assertTrue(validate_run_state(st)["valid"])
