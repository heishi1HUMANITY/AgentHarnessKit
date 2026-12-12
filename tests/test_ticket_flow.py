import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
from tempfile import mkdtemp
import unittest

from tools.backlog import (
    analyze_backlog,
    fetch_github_backlog,
    select_named,
    select_next,
    select_wave,
)
from tools.review_packet import generate_review_packet, verify_packet_freshness
from tools.workflow import advance_stage, init_run, resume_run, validate_run_state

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
    def handle_remove_readonly(func, target, _exc):
        os.chmod(target, stat.S_IWRITE)
        func(target)

    if Path(path).exists():
        shutil.rmtree(path, onerror=handle_remove_readonly)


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


def _base_issue(issue_id, title, **kwargs):
    item = {
        "id": issue_id,
        "title": title,
        "state": "open",
        "labels": [],
        "priority": None,
        "milestone": None,
        "phase": None,
        "assignees": [],
        "status": None,
        "is_tracking": False,
        "is_checkpoint": False,
        "sub_issues_count": 0,
        "blocked_by": [],
        "linked_open_prs": [],
        "already_implemented": False,
        "group": None,
    }
    item.update(kwargs)
    return item


class BacklogTests(unittest.TestCase):
    def test_diamond_graph_metrics_closed_and_phase_order(self):
        # Phase 0 has milestone number 4, Phase 1 has milestone number 1 (out of order!)
        # Diamond: 10 -> {11, 12} -> 13. Issue 10 has distinct_downstream_count == 3 (not 4).
        # Issue 20 has milestone 1 (Phase 1) and must lose to Phase 0 issues even if P0.
        # Issue 9 is closed prerequisite for 10, so 10 is ready.
        snapshot = {
            "version": 1,
            "source": "fixture",
            "complete": True,
            "issues": [
                _base_issue(1, "[Roadmap]", is_tracking=True, sub_issues_count=6, milestone={"number": 4, "title": "Phase 0"}),
                _base_issue(9, "Closed prereq", state="closed", milestone={"number": 4, "title": "Phase 0"}, priority="P0"),
                _base_issue(10, "Root A", milestone={"number": 4, "title": "Phase 0"}, priority="P1", blocked_by=[9]),
                _base_issue(11, "Left B", milestone={"number": 4, "title": "Phase 0"}, priority="P1", blocked_by=[10]),
                _base_issue(12, "Right C", milestone={"number": 4, "title": "Phase 0"}, priority="P1", blocked_by=[10]),
                _base_issue(13, "Join D", milestone={"number": 4, "title": "Phase 0"}, priority="P1", blocked_by=[11, 12]),
                _base_issue(14, "Shorter ready", milestone={"number": 4, "title": "Phase 0"}, priority="P1"),
                _base_issue(20, "Later phase", milestone={"number": 1, "title": "Phase 1"}, priority="P0"),
            ],
        }
        analysis = analyze_backlog(snapshot)
        self.assertEqual(analysis["status"], "OK")
        self.assertEqual(analysis["issues"][10]["longest_remaining_path"], 2)
        self.assertEqual(analysis["issues"][10]["distinct_downstream_count"], 3)
        nxt = select_next(analysis)
        self.assertEqual(nxt["status"], "READY")
        self.assertEqual(nxt["selected"]["id"], 10)
        self.assertEqual(nxt["selected"]["phase"], "Phase 0")

        # Named blocked issue reports open blocker and ready prereq
        named = select_named(analysis, 13)
        self.assertEqual(named["status"], "BLOCKED")
        self.assertEqual(named["blockers"]["open"], [11, 12])
        self.assertIn("#10", named["next_action"])

        # Custom phase order overrides default
        custom = analyze_backlog(snapshot, phase_order=["Phase 1", "Phase 0"])
        self.assertEqual(select_next(custom)["selected"]["id"], 20)

    def test_exclusions_in_progress_missing_blocker_open_pr_and_checkpoint_gating(self):
        snapshot = {
            "version": 1,
            "source": "fixture",
            "complete": True,
            "issues": [
                _base_issue(1, "Tracker", labels=["tracking"], milestone={"number": 4, "title": "Phase 0"}),
                _base_issue(2, "Open PR", priority="P0", milestone={"number": 4, "title": "Phase 0"}, linked_open_prs=[{"number": 99}]),
                _base_issue(3, "Claimed", priority="P0", milestone={"number": 4, "title": "Phase 0"}, assignees=["alice"]),
                _base_issue(4, "Blocked by missing", priority="P0", milestone={"number": 4, "title": "Phase 0"}, blocked_by=[999]),
                _base_issue(5, "Blocked by in-progress", priority="P0", milestone={"number": 4, "title": "Phase 0"}, blocked_by=[3]),
                _base_issue(6, "[Checkpoint] Phase 0 gate", priority="P0", milestone={"number": 4, "title": "Phase 0"}, is_checkpoint=True),
                _base_issue(7, "Phase 1 work", priority="P0", milestone={"number": 1, "title": "Phase 1"}),
            ],
        }
        analysis = analyze_backlog(snapshot)
        self.assertEqual(analysis["issues"][1]["eligibility"], "EXCLUDED_TRACKING")
        self.assertEqual(analysis["issues"][2]["eligibility"], "IN_FLIGHT_PR")
        self.assertEqual(analysis["issues"][3]["eligibility"], "CLAIMED")
        self.assertEqual(analysis["issues"][4]["eligibility"], "BLOCKED")
        self.assertEqual(analysis["issues"][4]["missing_blockers"], [{"id": 999, "repo": None}])
        self.assertEqual(analysis["issues"][5]["in_progress_blockers"], [3])
        self.assertEqual(analysis["issues"][7]["eligibility"], "BLOCKED")
        self.assertEqual(analysis["issues"][7]["checkpoint_blockers"], [6])
        self.assertEqual(select_next(analysis)["selected"]["id"], 6)
        self.assertEqual(select_named(analysis, 2)["status"], "IN_FLIGHT")
        self.assertEqual(select_named(analysis, 3)["status"], "CLAIMED")

    def test_cycle_and_incomplete_data_fail_safely(self):
        cyclic = {
            "version": 1,
            "source": "fixture",
            "complete": True,
            "issues": [
                _base_issue(1, "A", blocked_by=[2]),
                _base_issue(2, "B", blocked_by=[1]),
            ],
        }
        c_res = analyze_backlog(cyclic)
        self.assertEqual(c_res["status"], "INVALID_GRAPH")
        self.assertTrue(c_res["cycles"])
        self.assertIsNone(select_next(c_res)["selected"])

        incomplete = {
            "version": 1,
            "source": "fixture",
            "complete": False,
            "incomplete_reasons": ["network truncated"],
            "issues": [_base_issue(1, "A")],
        }
        i_res = analyze_backlog(incomplete)
        self.assertEqual(i_res["status"], "INCOMPLETE_DATA")
        self.assertIsNone(select_next(i_res)["selected"])

    def test_p2_wave_rules(self):
        # Only related ready non-checkpoint P2 items in same phase can form a wave (2-4 items)
        snapshot = {
            "version": 1,
            "source": "fixture",
            "complete": True,
            "issues": [
                _base_issue(1, "[P0] High", priority="P0", phase="Phase 2", group="adapters"),
                _base_issue(2, "[P2][Checkpoint] Gate", priority="P2", phase="Phase 2", group="adapters", is_checkpoint=True),
                _base_issue(3, "[P2][Adapters] A", priority="P2", phase="Phase 2", group="adapters"),
                _base_issue(4, "[P2][Adapters] B", priority="P2", phase="Phase 2", group="adapters"),
                _base_issue(5, "[P2][Adapters] C", priority="P2", phase="Phase 2", group="adapters"),
                _base_issue(6, "[P2][Adapters] D", priority="P2", phase="Phase 2", group="adapters"),
                _base_issue(7, "[P2][Adapters] E", priority="P2", phase="Phase 2", group="adapters"),
                _base_issue(8, "[P2][Docs] Solo", priority="P2", phase="Phase 2", group="docs"),
            ],
        }
        wave = select_wave(analyze_backlog(snapshot))
        self.assertEqual(wave["status"], "READY")
        self.assertEqual([i["id"] for i in wave["selected"]], [3, 4, 5, 6])

        # Unrelated solo P2 items cannot form a wave
        solo_snap = {
            "version": 1,
            "source": "fixture",
            "complete": True,
            "issues": [
                _base_issue(10, "[P2][Docs] One", priority="P2", phase="Phase 2", group="docs"),
                _base_issue(11, "[P2][CI] Two", priority="P2", phase="Phase 2", group="ci"),
            ],
        }
        self.assertEqual(select_wave(analyze_backlog(solo_snap))["status"], "WAVE_INELIGIBLE")

    def test_paginated_github_reader_mocked(self):
        calls = []

        def fake_runner(query, variables):
            calls.append(variables)
            if "issues(first:100" in query:
                if variables.get("cursor") is None:
                    return {
                        "data": {
                            "repository": {
                                "issues": {
                                    "pageInfo": {"hasNextPage": True, "endCursor": "c1"},
                                    "nodes": [
                                        {
                                            "number": 13,
                                            "title": "[P0][Phase 0] Ready",
                                            "state": "OPEN",
                                            "labels": {"pageInfo": {"hasNextPage": False}, "nodes": [{"name": "priority:p0"}]},
                                            "assignees": {"pageInfo": {"hasNextPage": False}, "nodes": []},
                                            "milestone": {"number": 4, "title": "Phase 0"},
                                            "subIssuesSummary": {"total": 0, "completed": 0},
                                            "blockedBy": {"pageInfo": {"hasNextPage": False, "endCursor": None}, "nodes": []},
                                        }
                                    ],
                                }
                            }
                        }
                    }
                return {
                    "data": {
                        "repository": {
                            "issues": {
                                "pageInfo": {"hasNextPage": False, "endCursor": None},
                                "nodes": [
                                    {
                                        "number": 16,
                                        "title": "[P0][Phase 0] Blocked",
                                        "state": "OPEN",
                                        "labels": {"pageInfo": {"hasNextPage": False}, "nodes": [{"name": "priority:p0"}]},
                                        "assignees": {"pageInfo": {"hasNextPage": False}, "nodes": []},
                                        "milestone": {"number": 4, "title": "Phase 0"},
                                        "subIssuesSummary": {"total": 0, "completed": 0},
                                        "blockedBy": {
                                            "pageInfo": {"hasNextPage": True, "endCursor": "b1"},
                                            "nodes": [{"number": 13, "state": "OPEN", "repository": {"nameWithOwner": "org/repo"}}],
                                        },
                                    },
                                    {
                                        "number": 17,
                                        "title": "[P0][Phase 0] In-flight PR",
                                        "state": "OPEN",
                                        "labels": {"pageInfo": {"hasNextPage": False}, "nodes": [{"name": "priority:p0"}]},
                                        "assignees": {"pageInfo": {"hasNextPage": False}, "nodes": []},
                                        "milestone": {"number": 4, "title": "Phase 0"},
                                        "subIssuesSummary": {"total": 0, "completed": 0},
                                        "blockedBy": {"pageInfo": {"hasNextPage": False, "endCursor": None}, "nodes": []},
                                    },
                                ],
                            }
                        }
                    }
                }
            if "issue(number:$number)" in query:
                return {
                    "data": {
                        "repository": {
                            "issue": {
                                "blockedBy": {
                                    "pageInfo": {"hasNextPage": False, "endCursor": None},
                                    "nodes": [{"number": 17, "state": "OPEN", "repository": {"nameWithOwner": "org/repo"}}],
                                }
                            }
                        }
                    }
                }
            if "pullRequests(" in query:
                return {
                    "data": {
                        "repository": {
                            "pullRequests": {
                                "pageInfo": {"hasNextPage": False, "endCursor": None},
                                "nodes": [
                                    {
                                        "number": 50,
                                        "title": "WIP",
                                        "headRefName": "feat/17",
                                        "isDraft": True,
                                        "closingIssuesReferences": {
                                            "pageInfo": {"hasNextPage": False, "endCursor": None},
                                            "nodes": [{"number": 17, "repository": {"nameWithOwner": "org/repo"}}],
                                        },
                                    }
                                ],
                            }
                        }
                    }
                }
            raise AssertionError(f"Unexpected query: {query}")

        snap = fetch_github_backlog(repo="org/repo", runner=fake_runner)
        self.assertTrue(snap["complete"])
        self.assertEqual(len(calls), 4)
        analysis = analyze_backlog(snap)
        self.assertEqual(select_next(analysis)["selected"]["id"], 13)
        self.assertEqual(analysis["issues"][16]["open_blockers"], [13, 17])
        self.assertEqual(analysis["issues"][16]["in_progress_blockers"], [17])
        self.assertEqual(analysis["issues"][17]["eligibility"], "IN_FLIGHT_PR")

        # GraphQL error marks snapshot incomplete
        err_snap = fetch_github_backlog(repo="org/repo", runner=lambda _q, _v: {"errors": [{"message": "rate limit"}]})
        self.assertFalse(err_snap["complete"])
        self.assertEqual(analyze_backlog(err_snap)["status"], "INCOMPLETE_DATA")


class WorkflowContractTests(unittest.TestCase):
    def _to_stage4(self, authorization="merge"):
        st = init_run([13], mode="next", authorization=authorization, run_id="run-1")
        advance_stage(st, "select", {"eligible": True})
        advance_stage(st, "preflight", {
            "base_sha": "abc123",
            "acceptance_criteria": ["AC1"],
            "baseline_checks": {"status": "PASS"},
            "verification_plan": "Run unittest",
        })
        plan_digest = st["stages"]["preflight"]["plan_digest"]
        advance_stage(st, "design_review", {
            "reviewer_type": "independent",
            "plan_digest": plan_digest,
            "verdict": "approved",
        })
        advance_stage(st, "implement", {
            "eligibility_rechecked": True,
            "branch": "feat/issue-13",
            "candidate_digest": "cand-v1",
            "verification": {"status": "PASS", "candidate_digest": "cand-v1"},
        })
        return st

    def test_happy_path_and_fix_loop_to_completion(self):
        # Clean path: Stage 5 approved -> Stage 8 -> Stage 9
        st = self._to_stage4(authorization="merge")
        advance_stage(st, "impl_review", {
            "reviewer_type": "independent",
            "author_context": "author-1",
            "reviewer_context": "reviewer-2",
            "implementer_verdict_excluded": True,
            "candidate_digest": "cand-v1",
            "packet_digest": "pkt-v1",
            "verdict": "approved",
            "blocking_findings": 0,
        })
        self.assertEqual(st["stages"]["fix_reverify"]["status"], "not_needed")
        advance_stage(st, "pr_ci_merge", {
            "pr_number": 101,
            "head_sha": "head-1",
            "ci_required": True,
            "ci_status": "PASS",
            "ci_head_sha": "head-1",
            "merged": True,
        })
        advance_stage(st, "reconcile_close", {
            "merge_confirmed": True,
            "issues_closed": True,
            "base_synced": True,
            "cleanup_status": "deleted feat/issue-13",
            "board_status": "manual follow-up",
            "next_ready": [16, 17],
        })
        self.assertEqual(st["status"], "completed")
        self.assertEqual(st["current_stage"], "completed")
        self.assertTrue(validate_run_state(st)["valid"])

        # Fix loop path: Stage 5 changes_requested -> Stage 6 -> Stage 7 -> Stage 8
        st2 = self._to_stage4(authorization="merge")
        advance_stage(st2, "impl_review", {
            "reviewer_type": "independent",
            "author_context": "author-1",
            "reviewer_context": "reviewer-2",
            "implementer_verdict_excluded": True,
            "candidate_digest": "cand-v1",
            "packet_digest": "pkt-v1",
            "verdict": "changes_requested",
            "blocking_findings": 1,
        })
        advance_stage(st2, "fix_reverify", {
            "addressed_findings": ["Fixed edge case"],
            "candidate_digest": "cand-v2",
            "verification": {"status": "PASS", "candidate_digest": "cand-v2"},
        })
        advance_stage(st2, "re_review", {
            "reviewer_type": "independent",
            "candidate_digest": "cand-v2",
            "packet_digest": "pkt-v2",
            "verdict": "approved",
            "blocking_findings": 0,
        })
        advance_stage(st2, "pr_ci_merge", {
            "pr_number": 102,
            "head_sha": "head-2",
            "ci_required": True,
            "ci_status": "PASS",
            "ci_head_sha": "head-2",
            "merged": True,
        })
        self.assertEqual(st2["stages"]["pr_ci_merge"]["merged"], True)

    def test_gate_blocks_bypass_self_review_stale_diff_and_skipped_ci(self):
        # Cannot skip Stage 3 design review
        st = init_run([13], authorization="implement")
        advance_stage(st, "select", {"eligible": True})
        advance_stage(st, "preflight", {
            "base_sha": "abc",
            "acceptance_criteria": ["AC1"],
            "baseline_checks": {"status": "PASS"},
            "verification_plan": "Run unittest",
        })
        with self.assertRaises(ValueError):
            advance_stage(st, "implement", {
                "eligibility_rechecked": True,
                "branch": "feat/13",
                "candidate_digest": "c1",
                "verification": {"status": "PASS", "candidate_digest": "c1"},
            })

        # Self-review blocked at Stage 5
        st2 = self._to_stage4(authorization="merge")
        with self.assertRaises(ValueError):
            advance_stage(st2, "impl_review", {
                "reviewer_type": "self",
                "author_context": "a1",
                "reviewer_context": "r2",
                "implementer_verdict_excluded": True,
                "candidate_digest": "cand-v1",
                "packet_digest": "pkt-v1",
                "verdict": "approved",
            })

        # Skipping Stage 5 blocked
        with self.assertRaises(ValueError):
            advance_stage(st2, "pr_ci_merge", {
                "pr_number": 1,
                "head_sha": "h1",
                "ci_status": "PASS",
                "ci_head_sha": "h1",
                "merged": True,
            })

        # Approve Stage 5, then fail Stage 8 on changed diff or skipped CI
        advance_stage(st2, "impl_review", {
            "reviewer_type": "independent",
            "author_context": "a1",
            "reviewer_context": "r2",
            "implementer_verdict_excluded": True,
            "candidate_digest": "cand-v1",
            "packet_digest": "pkt-v1",
            "verdict": "approved",
        })
        with self.assertRaises(ValueError):
            advance_stage(st2, "pr_ci_merge", {
                "pr_number": 1,
                "head_sha": "h1",
                "candidate_digest": "cand-changed",
                "ci_status": "PASS",
                "ci_head_sha": "h1",
                "merged": True,
            })
        with self.assertRaises(ValueError):
            advance_stage(st2, "pr_ci_merge", {
                "pr_number": 1,
                "head_sha": "h1",
                "ci_required": True,
                "ci_status": "NOT_RUN",
                "ci_head_sha": "h1",
                "merged": True,
            })

    def test_authorizations_stop_states_and_resume_without_double_claim(self):
        # plan_only stops after Stage 3 and cannot enter Stage 4
        st_plan = init_run([13], mode="plan_only", authorization="plan_only")
        advance_stage(st_plan, "select", {"eligible": True})
        advance_stage(st_plan, "preflight", {
            "base_sha": "abc",
            "acceptance_criteria": ["AC1"],
            "baseline_checks": {"status": "PASS"},
            "verification_plan": "Run unittest",
        })
        advance_stage(st_plan, "design_review", {
            "reviewer_type": "independent",
            "plan_digest": st_plan["stages"]["preflight"]["plan_digest"],
            "verdict": "approved",
        })
        self.assertEqual(st_plan["status"], "stopped")
        self.assertEqual(st_plan["stop_reason"], "plan_only_complete")
        with self.assertRaises(ValueError):
            advance_stage(st_plan, "implement", {"eligibility_rechecked": True})

        # implement stops before merge when awaiting_merge_authority
        st_impl = self._to_stage4(authorization="implement")
        advance_stage(st_impl, "impl_review", {
            "reviewer_type": "independent",
            "author_context": "a1",
            "reviewer_context": "r2",
            "implementer_verdict_excluded": True,
            "candidate_digest": "cand-v1",
            "packet_digest": "pkt-v1",
            "verdict": "approved",
        })
        advance_stage(st_impl, "pr_ci_merge", {
            "pr_number": 7,
            "head_sha": "h7",
            "ci_status": "PASS",
            "ci_head_sha": "h7",
            "merged": False,
        })
        self.assertEqual(st_impl["status"], "stopped")
        self.assertEqual(st_impl["stop_reason"], "awaiting_merge_authority")

        # Resume reuses claim without double-claiming, and blocks another owner
        resumed = resume_run(st_impl)
        self.assertEqual(resumed["status"], "RESUMABLE")
        self.assertEqual(resumed["claim_action"], "reused")
        self.assertEqual(resume_run(st_impl, owner="other-session")["status"], "BLOCKED")

    def test_resume_from_unavailable_reviewer_and_merge_confirmation(self):
        # Reviewer unavailable at Stage 3 -> resume -> complete Stage 3
        st = init_run([13], authorization="merge", run_id="run-rec")
        advance_stage(st, "select", {"eligible": True})
        advance_stage(st, "preflight", {
            "base_sha": "abc",
            "acceptance_criteria": ["AC1"],
            "baseline_checks": {"status": "PASS"},
            "verification_plan": "Run unittest",
        })
        advance_stage(st, "design_review", {"reviewer_status": "unavailable"})
        self.assertEqual(st["status"], "stopped")
        self.assertEqual(st["stop_reason"], "reviewer_unavailable")
        plan_digest = st["stages"]["preflight"]["plan_digest"]
        advance_stage(st, "design_review", {
            "reviewer_type": "independent",
            "plan_digest": plan_digest,
            "verdict": "approved",
        })
        self.assertEqual(st["status"], "in_progress")

        # Reviewer unavailable at Stage 5 -> resume -> complete Stage 5
        advance_stage(st, "implement", {
            "eligibility_rechecked": True,
            "branch": "feat/issue-13",
            "candidate_digest": "cand-1",
            "verification": {"status": "PASS", "candidate_digest": "cand-1"},
        })
        advance_stage(st, "impl_review", {"reviewer_status": "unavailable"})
        self.assertEqual(st["stop_reason"], "reviewer_unavailable")
        advance_stage(st, "impl_review", {
            "reviewer_type": "independent",
            "author_context": "a1",
            "reviewer_context": "r2",
            "implementer_verdict_excluded": True,
            "candidate_digest": "cand-1",
            "packet_digest": "pkt-1",
            "verdict": "approved",
        })

        # Stop at pr_ci_merge awaiting confirmation -> re-enter with merged=True -> Stage 9
        advance_stage(st, "pr_ci_merge", {
            "pr_number": 11,
            "head_sha": "h11",
            "ci_status": "PASS",
            "ci_head_sha": "h11",
            "merged": False,
        })
        self.assertEqual(st["stop_reason"], "awaiting_merge_confirmation")
        advance_stage(st, "pr_ci_merge", {
            "pr_number": 11,
            "head_sha": "h11",
            "ci_status": "PASS",
            "ci_head_sha": "h11",
            "merged": True,
        })
        advance_stage(st, "reconcile_close", {
            "merge_confirmed": True,
            "issues_closed": True,
            "base_synced": True,
            "cleanup_status": "deleted feat/issue-13",
            "board_status": "manual follow-up",
            "next_ready": [16, 17],
        })
        self.assertEqual(st["status"], "completed")


class ReviewPacketAndCLITests(unittest.TestCase):
    def _make_repo(self):
        root = Path(mkdtemp(prefix="kit-packet-"))
        self.addCleanup(_rmtree_readonly, root)
        _git(root, "init", "-b", "main")
        _git(root, "config", "user.email", "test@example.com")
        _git(root, "config", "user.name", "Test User")
        (root / ".gitignore").write_text("ignored.txt\n", encoding="utf-8")
        (root / "app.py").write_text("def hello():\n    return 'v1'\n", encoding="utf-8")
        _git(root, "add", ".gitignore", "app.py")
        _git(root, "commit", "-m", "init")
        _git(root, "checkout", "-b", "feat/issue-13")
        return root

    def test_packet_redaction_verdict_exclusion_and_staleness(self):
        root = self._make_repo()
        (root / "app.py").write_text("def hello():\n    return 'v2'\n", encoding="utf-8")
        _git(root, "add", "app.py")
        _git(root, "commit", "-m", "feat")

        fake_tok = "ghp_" + "A" * 36
        (root / "extra.py").write_text(f"TOKEN = '{fake_tok}'\n", encoding="utf-8")
        (root / ".env").write_text("SECRET=supersecretvalue\n", encoding="utf-8")
        (root / "ignored.txt").write_text("should not appear\n", encoding="utf-8")

        # Initial packet rejects implementer verdict
        with self.assertRaises(ValueError):
            generate_review_packet(
                root,
                issue_ids=[13],
                acceptance_criteria=["AC1"],
                kind="implementation",
                extra_inputs={"implementer_verdict": "approved"},
            )

        pkt = generate_review_packet(
            root,
            issue_ids=[13],
            acceptance_criteria=["AC1"],
            kind="implementation",
            base_ref="main",
            checks=None,
        )
        rendered = json.dumps(pkt)
        self.assertNotIn(fake_tok, rendered)
        self.assertNotIn("supersecretvalue", rendered)
        self.assertNotIn("should not appear", rendered)
        self.assertEqual(pkt["checks"]["status"], "MISSING")
        self.assertTrue(pkt["implementer_verdict_excluded"])
        self.assertTrue(verify_packet_freshness(pkt, root)["fresh"])

        # Modifying untracked file invalidates packet
        (root / "extra.py").write_text("TOKEN = 'changed'\n", encoding="utf-8")
        stale = verify_packet_freshness(pkt, root)
        self.assertFalse(stale["fresh"])
        self.assertIn("untracked additions changed", stale["reasons"])

    def test_cli_end_to_end(self):
        work = Path(mkdtemp(prefix="kit-cli-"))
        self.addCleanup(_rmtree_readonly, work)
        fixture_path = work / "backlog.json"
        fixture_path.write_text(
            json.dumps({
                "version": 1,
                "source": "fixture",
                "complete": True,
                "issues": [_base_issue(13, "[P0][Phase 0] Ready")],
            }),
            encoding="utf-8",
        )
        out = json.loads(invoke_cli("next", "--fixture", fixture_path).stdout)
        self.assertEqual(out["selected"]["id"], 13)
        graph = json.loads(invoke_cli("graph", "--fixture", fixture_path).stdout)
        self.assertEqual(graph["ready_ids"], [13])

        state_path = work / "state.json"
        invoke_cli("run", "init", "--state", state_path, "--issue", "13")
        ev_path = work / "ev.json"
        ev_path.write_text(json.dumps({"eligible": True}), encoding="utf-8")
        invoke_cli("run", "advance", "--state", state_path, "--stage", "select", "--evidence", ev_path)
        resumed = json.loads(invoke_cli("run", "resume", "--state", state_path).stdout)
        self.assertEqual(resumed["resume_stage"], "select")
