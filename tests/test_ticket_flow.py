import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
from tempfile import mkdtemp
import unittest

from unittest import mock

from tools.backlog import (
    analyze_backlog,
    detect_github_remote,
    fetch_github_backlog,
    load_backlog_fixture,
    parse_github_remote_url,
    select_named,
    select_next,
    select_wave,
)
from tools.delivery import (
    FakeDeliveryAdapter,
    execute_authorized_merge,
    prepare_or_open_pr,
    wait_for_required_ci,
)
from tools.review_gate import bind_review_approval_to_head, evaluate_review_gate
from tools.review_packet import generate_review_packet, verify_packet_freshness
from tools.ticket_flow import validate_cli_invocation
from tools.workflow import (
    _persistable_packet_evidence,
    advance_stage,
    init_run,
    resume_run,
    validate_run_state,
)
from tools.workflow_config import (
    load_workflow_config,
    validate_workflow_config,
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


def _wf_packet(
    kind="implementation",
    base_sha="abc123",
    plan_sha="plan-1",
    cand="cand-v1",
    pkt="pkt-v1",
    chk="chk-v1",
    head_sha="head-1",
    working_tree_dirty=False,
):
    packet = {
        "version": 1,
        "kind": kind,
        "base_sha": base_sha,
        "plan_sha256": plan_sha if kind == "design" else None,
        "candidate_digest": cand,
        "packet_digest": pkt,
        "checks_digest": chk,
        "implementer_verdict_excluded": kind != "re-review",
    }
    if kind != "design":
        packet["head_sha"] = head_sha
        packet["working_tree_dirty"] = working_tree_dirty
    return packet


def _wf_result(
    kind="implementation",
    disp="approved",
    reviewer_id="rev-impl-2",
    reviewer_context="ctx-rev-impl-2",
    reviewer_kind="independent_agent",
    base_sha="abc123",
    plan_digest=None,
    cand="cand-v1",
    pkt="pkt-v1",
    chk="chk-v1",
    findings=None,
    thread_id=None,
    read_only=True,
    read_only_verified=True,
):
    binding = {"base_sha": base_sha}
    if kind == "design":
        binding["plan_digest"] = plan_digest
        if pkt is not None:
            binding["packet_digest"] = pkt
    else:
        binding["candidate_digest"] = cand
        binding["packet_digest"] = pkt
        binding["checks_digest"] = chk
    res = {
        "version": 1,
        "review_kind": kind,
        "disposition": disp,
        "reviewer": {
            "id": reviewer_id,
            "kind": reviewer_kind,
            "context_id": reviewer_context,
            "read_only": read_only,
            "capabilities": ["review"],
        },
        "binding": binding,
        "findings": list(findings) if findings is not None else [],
        "read_only_verified": read_only_verified,
    }
    if thread_id is not None:
        res["thread_id"] = thread_id
    return res


def _wf_finding(fid="F1", fp="fp-edge-case", severity="major", status="open"):
    return {
        "id": fid,
        "fingerprint": fp,
        "severity": severity,
        "path": "tools/workflow.py",
        "line": 10,
        "evidence": "Observed edge case failure.",
        "trigger": "Call with edge input",
        "required_action": "Handle edge input",
        "status": status,
    }


class WorkflowContractTests(unittest.TestCase):
    def _to_stage4(self, authorization="merge", run_id="run-1"):
        st = init_run(
            [13],
            mode="next",
            authorization=authorization,
            run_id=run_id,
            designer_id="designer-1",
            designer_context="ctx-designer-1",
            author_id="author-1",
            author_context="ctx-author-1",
        )
        advance_stage(st, "select", {"eligible": True})
        advance_stage(st, "preflight", {
            "base_sha": "abc123",
            "acceptance_criteria": ["AC1"],
            "baseline_checks": {"status": "PASS"},
            "verification_plan": "Run unittest",
        })
        plan_digest = st["stages"]["preflight"]["plan_digest"]
        d_pkt = _wf_packet(kind="design", base_sha="abc123", plan_sha=plan_digest, pkt="dpkt-1")
        d_res = _wf_result(
            kind="design",
            reviewer_id="rev-design-1",
            reviewer_context="ctx-rev-design-1",
            base_sha="abc123",
            plan_digest=plan_digest,
            pkt="dpkt-1",
        )
        advance_stage(st, "design_review", {"review_result": d_res, "review_packet": d_pkt})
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
        i_pkt = _wf_packet(kind="implementation", base_sha="abc123", cand="cand-v1", pkt="pkt-v1", chk="chk-v1")
        i_res = _wf_result(kind="implementation", base_sha="abc123", cand="cand-v1", pkt="pkt-v1", chk="chk-v1")
        advance_stage(st, "impl_review", {"review_result": i_res, "review_packet": i_pkt})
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
        st2 = self._to_stage4(authorization="merge", run_id="run-2")
        i_res_cr = _wf_result(
            kind="implementation",
            disp="changes_requested",
            base_sha="abc123",
            cand="cand-v1",
            pkt="pkt-v1",
            chk="chk-v1",
            thread_id="thread-13",
            findings=[_wf_finding(status="open")],
        )
        advance_stage(st2, "impl_review", {"review_result": i_res_cr, "review_packet": i_pkt})
        self.assertTrue(validate_run_state(st2)["valid"])
        advance_stage(st2, "fix_reverify", {
            "addressed_findings": ["Fixed edge case"],
            "candidate_digest": "cand-v2",
            "verification": {"status": "PASS", "candidate_digest": "cand-v2"},
        })
        re_pkt = _wf_packet(kind="re-review", base_sha="abc123", cand="cand-v2", pkt="pkt-v2", chk="chk-v2", head_sha="head-2")
        re_res = _wf_result(
            kind="re-review",
            disp="approved",
            base_sha="abc123",
            cand="cand-v2",
            pkt="pkt-v2",
            chk="chk-v2",
            thread_id="thread-13",
            findings=[_wf_finding(status="resolved")],
        )
        advance_stage(st2, "re_review", {"review_result": re_res, "review_packet": re_pkt})
        advance_stage(st2, "pr_ci_merge", {
            "pr_number": 102,
            "head_sha": "head-2",
            "ci_required": True,
            "ci_status": "PASS",
            "ci_head_sha": "head-2",
            "merged": True,
        })
        self.assertEqual(st2["stages"]["pr_ci_merge"]["merged"], True)
        self.assertTrue(validate_run_state(st2)["valid"])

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
        i_pkt = _wf_packet(kind="implementation", base_sha="abc123", cand="cand-v1", pkt="pkt-v1", chk="chk-v1", head_sha="h1")
        self_res = _wf_result(
            kind="implementation",
            reviewer_kind="self",
            base_sha="abc123",
            cand="cand-v1",
            pkt="pkt-v1",
            chk="chk-v1",
        )
        with self.assertRaises(ValueError):
            advance_stage(st2, "impl_review", {"review_result": self_res, "review_packet": i_pkt})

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
        ok_res = _wf_result(kind="implementation", base_sha="abc123", cand="cand-v1", pkt="pkt-v1", chk="chk-v1")
        advance_stage(st2, "impl_review", {"review_result": ok_res, "review_packet": i_pkt})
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
        st_plan = init_run([13], mode="plan_only", authorization="plan_only", designer_id="d1", designer_context="ctx-d1")
        advance_stage(st_plan, "select", {"eligible": True})
        advance_stage(st_plan, "preflight", {
            "base_sha": "abc",
            "acceptance_criteria": ["AC1"],
            "baseline_checks": {"status": "PASS"},
            "verification_plan": "Run unittest",
        })
        pd = st_plan["stages"]["preflight"]["plan_digest"]
        advance_stage(st_plan, "design_review", {
            "review_result": _wf_result(kind="design", reviewer_id="rev-d", reviewer_context="ctx-rev-d", base_sha="abc", plan_digest=pd, pkt="dp1"),
            "review_packet": _wf_packet(kind="design", base_sha="abc", plan_sha=pd, pkt="dp1"),
        })
        self.assertEqual(st_plan["status"], "stopped")
        self.assertEqual(st_plan["stop_reason"], "plan_only_complete")
        with self.assertRaises(ValueError):
            advance_stage(st_plan, "implement", {"eligibility_rechecked": True})

        # implement stops before merge when awaiting_merge_authority
        st_impl = self._to_stage4(authorization="implement")
        advance_stage(st_impl, "impl_review", {
            "review_result": _wf_result(kind="implementation", base_sha="abc123", cand="cand-v1", pkt="pkt-v1", chk="chk-v1"),
            "review_packet": _wf_packet(kind="implementation", base_sha="abc123", cand="cand-v1", pkt="pkt-v1", chk="chk-v1", head_sha="h7"),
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

        # Resume reuses claim without double-claiming, retains identities, and blocks another owner
        resumed = resume_run(st_impl)
        self.assertEqual(resumed["status"], "RESUMABLE")
        self.assertEqual(resumed["claim_action"], "reused")
        self.assertEqual(resumed["identities"]["designer_context"], "ctx-designer-1")
        self.assertEqual(resumed["identities"]["author_context"], "ctx-author-1")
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
            "designer_id": "d1",
            "designer_context": "ctx-d1",
        })
        advance_stage(st, "design_review", {"reviewer_status": "unavailable"})
        self.assertEqual(st["status"], "stopped")
        self.assertEqual(st["stop_reason"], "reviewer_unavailable")
        self.assertTrue(validate_run_state(st)["valid"])
        plan_digest = st["stages"]["preflight"]["plan_digest"]
        advance_stage(st, "design_review", {
            "review_result": _wf_result(kind="design", reviewer_id="rev-d", reviewer_context="ctx-rev-d", base_sha="abc", plan_digest=plan_digest, pkt="dp1"),
            "review_packet": _wf_packet(kind="design", base_sha="abc", plan_sha=plan_digest, pkt="dp1"),
        })
        self.assertEqual(st["status"], "in_progress")

        # Reviewer unavailable at Stage 5 -> resume -> complete Stage 5
        advance_stage(st, "implement", {
            "eligibility_rechecked": True,
            "branch": "feat/issue-13",
            "candidate_digest": "cand-1",
            "verification": {"status": "PASS", "candidate_digest": "cand-1"},
            "author_id": "a1",
            "author_context": "ctx-a1",
        })
        advance_stage(st, "impl_review", {"reviewer_status": "unavailable"})
        self.assertEqual(st["stop_reason"], "reviewer_unavailable")
        self.assertTrue(validate_run_state(st)["valid"])
        advance_stage(st, "impl_review", {
            "review_result": _wf_result(kind="implementation", base_sha="abc", cand="cand-1", pkt="pkt-1", chk="chk-1"),
            "review_packet": _wf_packet(kind="implementation", base_sha="abc", cand="cand-1", pkt="pkt-1", chk="chk-1", head_sha="h11"),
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
        self.assertTrue(validate_run_state(st)["valid"])

    def test_summary_flags_rejected_cross_kind_and_atomic_identity_retention(self):
        # Stage 2 rejects blank or non-string plan_digest
        st0 = init_run([13], authorization="merge")
        advance_stage(st0, "select", {"eligible": True})
        for bad_pd in ("", "   ", 123):
            with self.assertRaises(ValueError):
                advance_stage(st0, "preflight", {
                    "base_sha": "abc123",
                    "acceptance_criteria": ["AC1"],
                    "baseline_checks": {"status": "PASS"},
                    "verification_plan": "Run unittest",
                    "plan_digest": bad_pd,
                })
        advance_stage(st0, "preflight", {
            "base_sha": "abc123",
            "acceptance_criteria": ["AC1"],
            "baseline_checks": {"status": "PASS"},
            "verification_plan": "Run unittest",
            "designer_id": "designer-1",
            "designer_context": "ctx-designer-1",
        })
        pd = st0["stages"]["preflight"]["plan_digest"]

        # Stage 3 rejects summary flags alone (no mutation)
        with self.assertRaises(ValueError):
            advance_stage(st0, "design_review", {
                "reviewer_type": "independent",
                "plan_digest": pd,
                "verdict": "approved",
            })
        self.assertEqual(st0["current_stage"], "preflight")

        # Stage 3 rejects cross-kind implementation payload and wrong-kind unavailable payload
        with self.assertRaises(ValueError):
            advance_stage(st0, "design_review", {
                "review_result": _wf_result(kind="implementation", base_sha="abc123"),
                "review_packet": _wf_packet(kind="implementation", base_sha="abc123"),
            })
        with self.assertRaises(ValueError):
            advance_stage(st0, "design_review", {
                "review_result": {"version": 1, "review_kind": "implementation", "reviewer_status": "unavailable"},
            })

        # Atomic identity merge: rejected Stage 3 must NOT mutate state["identities"]
        bad_design_res = _wf_result(
            kind="design",
            reviewer_id="designer-1",
            reviewer_context="ctx-other",
            base_sha="abc123",
            plan_digest=pd,
            pkt="dp-1",
        )
        with self.assertRaises(ValueError):
            advance_stage(st0, "design_review", {
                "review_result": bad_design_res,
                "review_packet": _wf_packet(kind="design", base_sha="abc123", plan_sha=pd, pkt="dp-1"),
                "author_id": "should-not-persist",
                "author_context": "ctx-should-not-persist",
            })
        self.assertIsNone(st0["identities"]["author_id"])
        self.assertIsNone(st0["identities"]["author_context"])

        # Rejects implementer_verdict_excluded=False or forbidden verdict keys at Stage 3
        bad_dpkt = _wf_packet(kind="design", base_sha="abc123", plan_sha=pd, pkt="dp-1")
        bad_dpkt["implementer_verdict_excluded"] = False
        ok_dres = _wf_result(kind="design", reviewer_id="rev-d", reviewer_context="ctx-rev-d", base_sha="abc123", plan_digest=pd, pkt="dp-1")
        with self.assertRaises(ValueError):
            advance_stage(st0, "design_review", {"review_result": ok_dres, "review_packet": bad_dpkt})

        # Approve Stage 3 cleanly, advance Stage 4 with author identity
        advance_stage(st0, "design_review", {
            "review_result": ok_dres,
            "review_packet": _wf_packet(kind="design", base_sha="abc123", plan_sha=pd, pkt="dp-1"),
        })
        advance_stage(st0, "implement", {
            "eligibility_rechecked": True,
            "branch": "feat/issue-13",
            "candidate_digest": "cand-v1",
            "verification": {"status": "PASS", "candidate_digest": "cand-v1"},
            "author_id": "author-1",
            "author_context": "ctx-author-1",
        })

        # Simulate persistence across session reload + resume
        reloaded = json.loads(json.dumps(st0))
        resumed = resume_run(reloaded)
        self.assertEqual(resumed["identities"]["designer_id"], "designer-1")
        self.assertEqual(resumed["identities"]["designer_context"], "ctx-designer-1")
        self.assertEqual(resumed["identities"]["author_id"], "author-1")
        self.assertEqual(resumed["identities"]["author_context"], "ctx-author-1")

        # Stage 5 rejects summary flags alone
        with self.assertRaises(ValueError):
            advance_stage(reloaded, "impl_review", {
                "reviewer_type": "independent",
                "author_context": "ctx-author-1",
                "reviewer_context": "ctx-rev-2",
                "implementer_verdict_excluded": True,
                "candidate_digest": "cand-v1",
                "packet_digest": "pkt-v1",
                "verdict": "approved",
            })

        # Stage 5 rejects same-designer context using retained designer_context WITHOUT re-passing it
        i_pkt = _wf_packet(kind="implementation", base_sha="abc123", cand="cand-v1", pkt="pkt-v1", chk="chk-v1")
        same_designer_res = _wf_result(
            kind="implementation",
            reviewer_id="other-id",
            reviewer_context="ctx-designer-1",
            base_sha="abc123",
            cand="cand-v1",
            pkt="pkt-v1",
            chk="chk-v1",
        )
        with self.assertRaises(ValueError):
            advance_stage(reloaded, "impl_review", {"review_result": same_designer_res, "review_packet": i_pkt})
        self.assertEqual(reloaded["current_stage"], "implement")

        # Cannot override already recorded designer_id / author_id
        with self.assertRaises(ValueError):
            advance_stage(reloaded, "impl_review", {
                "review_result": _wf_result(kind="implementation", base_sha="abc123", cand="cand-v1", pkt="pkt-v1", chk="chk-v1"),
                "review_packet": i_pkt,
                "designer_id": "spoofed-designer",
            })

        # Stage 5 rejects re-review kind and wrong-kind unavailable payload
        with self.assertRaises(ValueError):
            advance_stage(reloaded, "impl_review", {
                "review_result": _wf_result(kind="re-review", base_sha="abc123", cand="cand-v1", pkt="pkt-v1", chk="chk-v1"),
                "review_packet": _wf_packet(kind="re-review", base_sha="abc123", cand="cand-v1", pkt="pkt-v1", chk="chk-v1"),
            })
        with self.assertRaises(ValueError):
            advance_stage(reloaded, "impl_review", {
                "review_result": {"version": 1, "review_kind": "design", "reviewer_status": "unavailable"},
            })

        # Advance Stage 5 changes_requested -> Stage 6 -> Stage 7 rejects summary flags & implementation kind
        advance_stage(reloaded, "impl_review", {
            "review_result": _wf_result(
                kind="implementation",
                disp="changes_requested",
                base_sha="abc123",
                cand="cand-v1",
                pkt="pkt-v1",
                chk="chk-v1",
                thread_id="t-38",
                findings=[_wf_finding(status="open")],
            ),
            "review_packet": i_pkt,
        })
        advance_stage(reloaded, "fix_reverify", {
            "addressed_findings": ["F1"],
            "candidate_digest": "cand-v2",
            "verification": {"status": "PASS", "candidate_digest": "cand-v2"},
        })
        with self.assertRaises(ValueError):
            advance_stage(reloaded, "re_review", {
                "reviewer_type": "independent",
                "candidate_digest": "cand-v2",
                "packet_digest": "pkt-v2",
                "verdict": "approved",
            })
        with self.assertRaises(ValueError):
            advance_stage(reloaded, "re_review", {
                "review_result": _wf_result(kind="implementation", base_sha="abc123", cand="cand-v2", pkt="pkt-v2", chk="chk-v2"),
                "review_packet": _wf_packet(kind="implementation", base_sha="abc123", cand="cand-v2", pkt="pkt-v2", chk="chk-v2"),
            })
        with self.assertRaises(ValueError):
            advance_stage(reloaded, "re_review", {
                "review_result": {"version": 1, "review_kind": "implementation", "reviewer_status": "unavailable"},
            })
        # Conflicting explicit thread_id vs persisted Stage 5 thread_id rejected
        with self.assertRaises(ValueError):
            advance_stage(reloaded, "re_review", {
                "review_result": _wf_result(
                    kind="re-review", base_sha="abc123", cand="cand-v2", pkt="pkt-v2", chk="chk-v2",
                    thread_id="t-38", findings=[_wf_finding(status="resolved")],
                ),
                "review_packet": _wf_packet(kind="re-review", base_sha="abc123", cand="cand-v2", pkt="pkt-v2", chk="chk-v2"),
                "expected_thread_id": "t-other",
            })

    def test_reload_validation_rejects_tampered_approvals_fallback_and_illegal_statuses(self):
        # 1. Summary-flag-only stage records fail validate_run_state and resume_run
        st = self._to_stage4(authorization="merge")
        tampered_dr = json.loads(json.dumps(st))
        tampered_dr["stages"]["design_review"] = {
            "status": "passed",
            "reviewer_type": "independent",
            "plan_digest": tampered_dr["stages"]["preflight"]["plan_digest"],
            "verdict": "approved",
        }
        self.assertFalse(validate_run_state(tampered_dr)["valid"])
        with self.assertRaises(ValueError):
            resume_run(tampered_dr)

        # 2. Tampered Stage 3 same-designer blocks validate_run_state and Stage 4
        st_dr = init_run([13], authorization="merge", designer_id="d1", designer_context="ctx-d1")
        advance_stage(st_dr, "select", {"eligible": True})
        advance_stage(st_dr, "preflight", {
            "base_sha": "abc123",
            "acceptance_criteria": ["AC1"],
            "baseline_checks": {"status": "PASS"},
            "verification_plan": "Run unittest",
        })
        pd = st_dr["stages"]["preflight"]["plan_digest"]
        advance_stage(st_dr, "design_review", {
            "review_result": _wf_result(kind="design", reviewer_id="rev-d", reviewer_context="ctx-rev-d", base_sha="abc123", plan_digest=pd, pkt="dp-1"),
            "review_packet": _wf_packet(kind="design", base_sha="abc123", plan_sha=pd, pkt="dp-1"),
        })
        st_dr["stages"]["design_review"]["review_result"]["reviewer"]["context_id"] = "ctx-d1"
        self.assertFalse(validate_run_state(st_dr)["valid"])
        with self.assertRaises(ValueError):
            advance_stage(st_dr, "implement", {
                "eligibility_rechecked": True,
                "branch": "feat/13",
                "candidate_digest": "c1",
                "verification": {"status": "PASS", "candidate_digest": "c1"},
            })

        # 3. Persisted Stage 5 tampering (self-review, missing binding, open major, cross-kind)
        i_pkt = _wf_packet(kind="implementation", base_sha="abc123", cand="cand-v1", pkt="pkt-v1", chk="chk-v1", head_sha="h9")
        i_res = _wf_result(kind="implementation", base_sha="abc123", cand="cand-v1", pkt="pkt-v1", chk="chk-v1")
        advance_stage(st, "impl_review", {"review_result": i_res, "review_packet": i_pkt})
        self.assertTrue(validate_run_state(st)["valid"])

        for mutate in (
            lambda s: s["stages"]["impl_review"]["review_result"]["reviewer"].__setitem__("kind", "self"),
            lambda s: s["stages"]["impl_review"]["review_result"]["binding"].__setitem__("candidate_digest", "  "),
            lambda s: s["stages"]["impl_review"]["review_result"]["findings"].append(_wf_finding(status="open")),
            lambda s: (
                s["stages"]["impl_review"]["review_result"].__setitem__("review_kind", "re-review"),
                s["stages"]["impl_review"]["review_packet"].__setitem__("kind", "re-review"),
            ),
        ):
            bad = json.loads(json.dumps(st))
            mutate(bad)
            self.assertFalse(validate_run_state(bad)["valid"])
            with self.assertRaises(ValueError):
                advance_stage(bad, "pr_ci_merge", {
                    "pr_number": 9,
                    "head_sha": "h9",
                    "ci_status": "PASS",
                    "ci_head_sha": "h9",
                    "merged": True,
                })

        # 4. D2 fallback tamper: after CI-fix loop runs Stage 6 on SAME candidate_digest,
        # deleting re_review or forging re_review.status='not_needed' must NOT fall back to impl_review!
        st_ci = json.loads(json.dumps(st))
        advance_stage(st_ci, "pr_ci_merge", {"pr_number": 9, "head_sha": "h9", "ci_fix_required": True, "ci_status": "FAIL"})
        advance_stage(st_ci, "fix_reverify", {
            "addressed_findings": ["CI flake"],
            "candidate_digest": "cand-v1",
            "verification": {"status": "PASS", "candidate_digest": "cand-v1"},
        })
        self.assertTrue(validate_run_state(st_ci)["valid"])
        for tamper_re in (
            lambda s: s["stages"].pop("re_review", None),
            lambda s: s["stages"].__setitem__("re_review", {"status": "not_needed"}),
        ):
            bad_ci = json.loads(json.dumps(st_ci))
            tamper_re(bad_ci)
            bad_ci["stages"]["pr_ci_merge"] = {
                "status": "merged",
                "pr_number": 9,
                "head_sha": "h9",
                "ci_required": True,
                "ci_status": "PASS",
                "ci_head_sha": "h9",
                "merged": True,
                "ci_fix_required": False,
            }
            self.assertFalse(validate_run_state(bad_ci)["valid"])

        # 5. Illegal per-stage statuses, mismatched (status, verdict), and missing impl_review
        for bad_mut in (
            lambda s: s["stages"].__setitem__("design_review", {"status": "not_needed"}),
            lambda s: s["stages"].__setitem__("impl_review", {"status": "not_needed"}),
            lambda s: s["stages"].__setitem__("impl_review", {"status": "stale"}),
            lambda s: s["stages"].__setitem__("design_review", {"status": "unavailable", "verdict": "approved"}),
            lambda s: s["stages"]["impl_review"].__setitem__("verdict", "changes_requested"),
            lambda s: s["stages"].pop("impl_review"),
        ):
            bad_st = json.loads(json.dumps(st))
            bad_mut(bad_st)
            self.assertFalse(validate_run_state(bad_st)["valid"])

        # 6. Stage 7 expected_thread_id persistence on reload (when Stage 5 had no thread_id)
        st_tid = self._to_stage4(authorization="merge", run_id="run-tid")
        advance_stage(st_tid, "impl_review", {
            "review_result": _wf_result(
                kind="implementation", disp="changes_requested", base_sha="abc123",
                cand="cand-v1", pkt="pkt-v1", chk="chk-v1", findings=[_wf_finding(status="open")],
            ),
            "review_packet": i_pkt,
        })
        advance_stage(st_tid, "fix_reverify", {
            "addressed_findings": ["F1"],
            "candidate_digest": "cand-v2",
            "verification": {"status": "PASS", "candidate_digest": "cand-v2"},
        })
        advance_stage(st_tid, "re_review", {
            "review_result": _wf_result(
                kind="re-review", disp="approved", base_sha="abc123", cand="cand-v2", pkt="pkt-v2", chk="chk-v2",
                thread_id="custom-thread-7", findings=[_wf_finding(status="resolved")],
            ),
            "review_packet": _wf_packet(kind="re-review", base_sha="abc123", cand="cand-v2", pkt="pkt-v2", chk="chk-v2"),
            "expected_thread_id": "custom-thread-7",
        })
        self.assertTrue(validate_run_state(st_tid)["valid"])
        tampered_tid = json.loads(json.dumps(st_tid))
        tampered_tid["stages"]["re_review"]["review_result"]["thread_id"] = "hijacked-thread"
        self.assertFalse(validate_run_state(tampered_tid)["valid"])

        # 7. I3b: clearing or contradicting stage-recorded identities vs state["identities"] fails validation & advance
        for mutate_id in (
            lambda s: s["identities"].__setitem__("designer_context", None),
            lambda s: s["identities"].__setitem__("designer_context", "ctx-spoofed"),
            lambda s: s["identities"].__setitem__("author_context", None),
            lambda s: s["identities"].__setitem__("author_context", "ctx-spoofed"),
            lambda s: s["stages"]["preflight"].__setitem__("designer_id", "other-designer"),
            lambda s: s["stages"]["implement"].__setitem__("author_id", "   "),
        ):
            bad_id = json.loads(json.dumps(st))
            mutate_id(bad_id)
            self.assertFalse(validate_run_state(bad_id)["valid"])
            with self.assertRaises(ValueError):
                resume_run(bad_id)

        # 8. I1: Stage 3 carries prior_results across preflight stale & unavailable stops, blocks stalls, and validates on reload
        st_d = init_run([13], authorization="merge", designer_id="d1", designer_context="ctx-d1")
        advance_stage(st_d, "select", {"eligible": True})
        advance_stage(st_d, "preflight", {
            "base_sha": "abc123",
            "acceptance_criteria": ["AC1"],
            "baseline_checks": {"status": "PASS"},
            "verification_plan": "Plan v1",
        })
        pd1 = st_d["stages"]["preflight"]["plan_digest"]
        d_f1 = _wf_finding(fid="D1", fp="fp-design-gap", severity="major", status="open")
        d_r1 = _wf_result(
            kind="design", disp="changes_requested", reviewer_id="rev-d", reviewer_context="ctx-rev-d",
            base_sha="abc123", plan_digest=pd1, pkt="dp1", findings=[d_f1],
        )
        advance_stage(st_d, "design_review", {
            "review_result": d_r1,
            "review_packet": _wf_packet(kind="design", base_sha="abc123", plan_sha=pd1, pkt="dp1"),
        })
        self.assertTrue(validate_run_state(st_d)["valid"])
        advance_stage(st_d, "preflight", {
            "base_sha": "abc123",
            "acceptance_criteria": ["AC1"],
            "baseline_checks": {"status": "PASS"},
            "verification_plan": "Plan v2",
        })
        self.assertEqual(st_d["stages"]["design_review"]["status"], "stale")
        self.assertEqual(len(st_d["stages"]["design_review"]["prior_results"]), 1)
        advance_stage(st_d, "design_review", {"reviewer_status": "unavailable"})
        self.assertEqual(len(st_d["stages"]["design_review"]["prior_results"]), 1)
        pd2 = st_d["stages"]["preflight"]["plan_digest"]
        dpkt2 = _wf_packet(kind="design", base_sha="abc123", plan_sha=pd2, pkt="dp2")
        d_r2_stalled = _wf_result(
            kind="design", disp="changes_requested", reviewer_id="rev-d", reviewer_context="ctx-rev-d",
            base_sha="abc123", plan_digest=pd2, pkt="dp2", findings=[d_f1],
        )
        with self.assertRaises(ValueError) as ctx_stall:
            advance_stage(st_d, "design_review", {"review_result": d_r2_stalled, "review_packet": dpkt2})
        self.assertIn("ESCALATE_STALLED_FINDING", str(ctx_stall.exception))

        # Tampering the stalled Stage 3 result into persisted state fails reload validation
        tampered_stall = json.loads(json.dumps(st_d))
        tampered_stall["stages"]["design_review"] = {
            "status": "changes_requested",
            "reviewer_type": "independent",
            "plan_digest": pd2,
            "verdict": "changes_requested",
            "prior_results": [d_r1],
            "review_result": d_r2_stalled,
            "review_packet": dpkt2,
        }
        self.assertFalse(validate_run_state(tampered_stall)["valid"])

        # Resolving D1 approves Stage 3 and validates cleanly on reload
        d_r2_ok = _wf_result(
            kind="design", disp="approved", reviewer_id="rev-d", reviewer_context="ctx-rev-d",
            base_sha="abc123", plan_digest=pd2, pkt="dp2",
            findings=[_wf_finding(fid="D1", fp="fp-design-gap", severity="major", status="resolved")],
        )
        advance_stage(st_d, "design_review", {"review_result": d_r2_ok, "review_packet": dpkt2})
        self.assertTrue(validate_run_state(st_d)["valid"])

        # Stage 5 forwards explicit prior_results and persists them across unavailable stop
        st_i5 = self._to_stage4(authorization="merge", run_id="run-i5-prior")
        prior_i5 = _wf_result(
            kind="implementation", disp="changes_requested", base_sha="abc123",
            cand="cand-v0", pkt="pkt-v0", chk="chk-v0", findings=[_wf_finding(status="open")],
        )
        advance_stage(st_i5, "impl_review", {"reviewer_status": "unavailable", "prior_results": [prior_i5]})
        self.assertEqual(len(st_i5["stages"]["impl_review"]["prior_results"]), 1)
        stalled_i5 = _wf_result(
            kind="implementation", disp="changes_requested", base_sha="abc123",
            cand="cand-v1", pkt="pkt-v1", chk="chk-v1", findings=[_wf_finding(status="open")],
        )
        with self.assertRaises(ValueError) as ctx_i5:
            advance_stage(st_i5, "impl_review", {"review_result": stalled_i5, "review_packet": i_pkt})
        self.assertIn("ESCALATE_STALLED_FINDING", str(ctx_i5.exception))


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

    def test_cli_parity_identical_fixtures_for_review_validate_and_run_advance(self):
        repo = self._make_repo()
        base_sha = _git(repo, "rev-parse", "main")
        work = Path(mkdtemp(prefix="kit-cli-parity-"))
        self.addCleanup(_rmtree_readonly, work)

        def write_json(name, obj):
            p = work / name
            p.write_text(json.dumps(obj, indent=2), encoding="utf-8")
            return p

        # Generate real design packet via CLI
        plan_file = work / "plan.md"
        plan_file.write_text("# Plan\nRun unittest.\n", encoding="utf-8")
        dpkt_path = work / "design-packet.json"
        invoke_cli(
            "packet", "--repo-root", repo, "--issue", "38", "--base", "main",
            "--kind", "design", "--criteria", "AC1", "--plan", plan_file, "--out", dpkt_path,
        )
        dpkt = json.loads(dpkt_path.read_text(encoding="utf-8"))

        state_path = work / "state.json"
        invoke_cli(
            "run", "init", "--state", state_path, "--issue", "38", "--authorization", "merge",
            "--designer-id", "designer-1", "--designer-context", "ctx-designer-1",
            "--author-id", "author-1", "--author-context", "ctx-author-1",
        )
        invoke_cli("run", "advance", "--state", state_path, "--stage", "select", "--evidence", write_json("ev-select.json", {"eligible": True}))
        invoke_cli(
            "run", "advance", "--state", state_path, "--stage", "preflight",
            "--evidence", write_json("ev-preflight.json", {
                "base_sha": base_sha,
                "acceptance_criteria": ["AC1"],
                "baseline_checks": {"status": "PASS"},
                "verification_plan": "Run unittest",
                "plan_digest": dpkt["plan_sha256"],
            }),
        )

        # 1. Stage 3 same-designer rejected identically on both CLIs; state does not advance
        bad_design = write_json("design-same-designer.json", _wf_result(
            kind="design", reviewer_id="rev-d", reviewer_context="ctx-designer-1",
            base_sha=dpkt["base_sha"], plan_digest=dpkt["plan_sha256"], pkt=dpkt["packet_digest"],
        ))
        rv_bad_d = json.loads(invoke_cli(
            "review", "validate", "--result", bad_design, "--packet", dpkt_path,
            "--designer-id", "designer-1", "--designer-context", "ctx-designer-1", code=1,
        ).stdout)
        self.assertEqual(rv_bad_d["reason"], "reviewer_context_same_as_designer")
        invoke_cli(
            "run", "advance", "--state", state_path, "--stage", "design_review",
            "--result", bad_design, "--packet", dpkt_path, code=1,
        )
        self.assertEqual(json.loads(state_path.read_text(encoding="utf-8"))["current_stage"], "preflight")

        # 2. Stage 3 reviewer_unavailable stop (both exit 2), changes_requested -> preflight -> stall parity -> approval
        unavail_d = write_json("design-unavail.json", {"version": 1, "review_kind": "design", "reviewer_status": "unavailable"})
        rv_unavail = json.loads(invoke_cli("review", "validate", "--result", unavail_d, "--packet", dpkt_path, code=2).stdout)
        self.assertEqual(rv_unavail["reason"], "reviewer_unavailable")
        adv_unavail = json.loads(invoke_cli(
            "run", "advance", "--state", state_path, "--stage", "design_review", "--result", unavail_d, code=2,
        ).stdout)
        self.assertEqual(adv_unavail["stop_reason"], "reviewer_unavailable")
        self.assertTrue(json.loads(invoke_cli("run", "validate", "--state", state_path).stdout)["valid"])

        # I1 CLI parity at Stage 3: changes_requested -> preflight v2 -> repeated open major finding escalates on BOTH CLIs
        d_f1 = _wf_finding(fid="D1", fp="fp-design-cli-stall", severity="major", status="open")
        cr_design = write_json("design-cr-r1.json", _wf_result(
            kind="design", disp="changes_requested", reviewer_id="rev-design", reviewer_context="ctx-rev-design",
            base_sha=dpkt["base_sha"], plan_digest=dpkt["plan_sha256"], pkt=dpkt["packet_digest"],
            findings=[d_f1],
        ))
        self.assertEqual(
            json.loads(invoke_cli("review", "validate", "--result", cr_design, "--packet", dpkt_path, code=1).stdout)["status"],
            "CHANGES_REQUESTED",
        )
        invoke_cli("run", "advance", "--state", state_path, "--stage", "design_review", "--result", cr_design, "--packet", dpkt_path)
        self.assertTrue(json.loads(invoke_cli("run", "validate", "--state", state_path).stdout)["valid"])

        plan_file.write_text("# Plan v2\nRun unittest and verify_kit.\n", encoding="utf-8")
        dpkt2_path = work / "design-packet-r2.json"
        invoke_cli(
            "packet", "--repo-root", repo, "--issue", "38", "--base", "main",
            "--kind", "design", "--criteria", "AC1", "--plan", plan_file, "--out", dpkt2_path,
        )
        dpkt2 = json.loads(dpkt2_path.read_text(encoding="utf-8"))
        invoke_cli(
            "run", "advance", "--state", state_path, "--stage", "preflight",
            "--evidence", write_json("ev-preflight-r2.json", {
                "base_sha": base_sha,
                "acceptance_criteria": ["AC1"],
                "baseline_checks": {"status": "PASS"},
                "verification_plan": "Run unittest and verify_kit",
                "plan_digest": dpkt2["plan_sha256"],
            }),
        )
        stalled_design = write_json("design-stalled-r2.json", _wf_result(
            kind="design", disp="changes_requested", reviewer_id="rev-design", reviewer_context="ctx-rev-design",
            base_sha=dpkt2["base_sha"], plan_digest=dpkt2["plan_sha256"], pkt=dpkt2["packet_digest"],
            findings=[d_f1],
        ))
        rv_d_stall = json.loads(invoke_cli(
            "review", "validate", "--result", stalled_design, "--packet", dpkt2_path, "--prior", cr_design, code=1,
        ).stdout)
        self.assertEqual(rv_d_stall["status"], "ESCALATE_STALLED_FINDING")
        invoke_cli(
            "run", "advance", "--state", state_path, "--stage", "design_review",
            "--result", stalled_design, "--packet", dpkt2_path, "--prior", cr_design, code=1,
        )
        invoke_cli(
            "run", "advance", "--state", state_path, "--stage", "design_review",
            "--result", stalled_design, "--packet", dpkt2_path, code=1,
        )
        self.assertEqual(json.loads(state_path.read_text(encoding="utf-8"))["current_stage"], "preflight")

        ok_design = write_json("design-ok.json", _wf_result(
            kind="design", reviewer_id="rev-design", reviewer_context="ctx-rev-design",
            base_sha=dpkt2["base_sha"], plan_digest=dpkt2["plan_sha256"], pkt=dpkt2["packet_digest"],
            findings=[_wf_finding(fid="D1", fp="fp-design-cli-stall", severity="major", status="resolved")],
        ))
        self.assertTrue(json.loads(invoke_cli(
            "review", "validate", "--result", ok_design, "--packet", dpkt2_path, "--prior", cr_design,
            "--designer-id", "designer-1", "--designer-context", "ctx-designer-1",
            "--repo-root", repo, "--base", "main", "--plan", plan_file,
        ).stdout)["passed"])
        invoke_cli(
            "run", "advance", "--state", state_path, "--stage", "design_review",
            "--result", ok_design, "--packet", dpkt2_path,
            "--repo-root", repo, "--base", "main", "--plan", plan_file,
        )
        self.assertTrue(json.loads(invoke_cli("run", "validate", "--state", state_path).stdout)["valid"])

        # Commit change and generate real implementation packet
        (repo / "app.py").write_text("def hello():\n    return 'v2'\n", encoding="utf-8")
        _git(repo, "add", "app.py")
        _git(repo, "commit", "-m", "feat(#38): impl v1")
        checks_path = write_json("checks.json", {"status": "PASS", "results": []})
        ipkt_path = work / "impl-packet.json"
        invoke_cli(
            "packet", "--repo-root", repo, "--issue", "38", "--base", "main",
            "--kind", "implementation", "--criteria", "AC1", "--checks", checks_path, "--out", ipkt_path,
        )
        ipkt = json.loads(ipkt_path.read_text(encoding="utf-8"))

        invoke_cli(
            "run", "advance", "--state", state_path, "--stage", "implement",
            "--evidence", write_json("ev-impl.json", {
                "eligibility_rechecked": True,
                "branch": "feat/issue-13",
                "candidate_digest": ipkt["candidate_digest"],
                "verification": {"status": "PASS", "candidate_digest": ipkt["candidate_digest"]},
            }),
        )

        # Resume retains designer & author identities; Stage 5 must enforce them without re-passing CLI identity flags
        resumed = json.loads(invoke_cli("run", "resume", "--state", state_path).stdout)
        self.assertEqual(resumed["identities"]["designer_context"], "ctx-designer-1")
        self.assertEqual(resumed["identities"]["author_context"], "ctx-author-1")

        # 3. Identical negative fixtures at Stage 5 across both CLI paths
        same_des_impl = write_json("impl-same-des.json", _wf_result(
            kind="implementation", reviewer_id="rev-2", reviewer_context="ctx-designer-1",
            base_sha=ipkt["base_sha"], cand=ipkt["candidate_digest"], pkt=ipkt["packet_digest"], chk=ipkt["checks_digest"],
        ))
        self_impl = write_json("impl-self.json", _wf_result(
            kind="implementation", reviewer_kind="self", reviewer_id="rev-2", reviewer_context="ctx-rev-2",
            base_sha=ipkt["base_sha"], cand=ipkt["candidate_digest"], pkt=ipkt["packet_digest"], chk=ipkt["checks_digest"],
        ))
        open_major_approved = write_json("impl-open-major.json", _wf_result(
            kind="implementation", disp="approved", reviewer_id="rev-2", reviewer_context="ctx-rev-2",
            base_sha=ipkt["base_sha"], cand=ipkt["candidate_digest"], pkt=ipkt["packet_digest"], chk=ipkt["checks_digest"],
            findings=[_wf_finding(status="open")],
        ))
        blank_res_binding = write_json("impl-blank-res.json", _wf_result(
            kind="implementation", reviewer_id="rev-2", reviewer_context="ctx-rev-2",
            base_sha=ipkt["base_sha"], cand="  ", pkt=ipkt["packet_digest"], chk=ipkt["checks_digest"],
        ))
        blank_pkt_obj = dict(ipkt, checks_digest="   ")
        blank_pkt_path = write_json("impl-blank-pkt.json", blank_pkt_obj)
        absent_pkt_obj = {k: v for k, v in ipkt.items() if k not in ("candidate_digest", "packet_digest", "checks_digest")}
        absent_pkt_path = write_json("impl-absent-pkt.json", absent_pkt_obj)
        absent_res_obj = _wf_result(
            kind="implementation", reviewer_id="rev-2", reviewer_context="ctx-rev-2",
            base_sha=ipkt["base_sha"], cand=ipkt["candidate_digest"], pkt=ipkt["packet_digest"], chk=ipkt["checks_digest"],
        )
        for key in ("candidate_digest", "packet_digest", "checks_digest"):
            absent_res_obj["binding"].pop(key)
        absent_res_path = write_json("impl-absent-res.json", absent_res_obj)
        fresh_ok_impl = write_json("impl-ok.json", _wf_result(
            kind="implementation", reviewer_id="rev-impl", reviewer_context="ctx-rev-impl",
            base_sha=ipkt["base_sha"], cand=ipkt["candidate_digest"], pkt=ipkt["packet_digest"], chk=ipkt["checks_digest"],
        ))

        negative_pairs = [
            (same_des_impl, ipkt_path, "reviewer_context_same_as_designer"),
            (self_impl, ipkt_path, "self_review_not_independent"),
            (open_major_approved, ipkt_path, "invalid_review_result"),
            (blank_res_binding, ipkt_path, "invalid_review_result"),
            (fresh_ok_impl, blank_pkt_path, "invalid_review_packet"),
            (absent_res_path, absent_pkt_path, "invalid_review_result"),
        ]
        for res_p, pkt_p, expected_reason in negative_pairs:
            rv = json.loads(invoke_cli(
                "review", "validate", "--result", res_p, "--packet", pkt_p,
                "--designer-id", "designer-1", "--designer-context", "ctx-designer-1",
                "--author-id", "author-1", "--author-context", "ctx-author-1",
                code=1,
            ).stdout)
            self.assertEqual(rv["reason"], expected_reason)
            invoke_cli(
                "run", "advance", "--state", state_path, "--stage", "impl_review",
                "--result", res_p, "--packet", pkt_p, code=1,
            )
            self.assertEqual(json.loads(state_path.read_text(encoding="utf-8"))["current_stage"], "implement")

            # Tampering a rejected result into persisted state fails `run validate` on reload
            tampered_state = json.loads(state_path.read_text(encoding="utf-8"))
            tampered_state["stages"]["impl_review"] = {
                "status": "approved",
                "reviewer_type": "independent",
                "packet_digest": json.loads(pkt_p.read_text(encoding="utf-8")).get("packet_digest"),
                "candidate_digest": ipkt["candidate_digest"],
                "verdict": "approved",
                "blocking_findings": 0,
                "review_result": json.loads(res_p.read_text(encoding="utf-8")),
                "review_packet": json.loads(pkt_p.read_text(encoding="utf-8")),
            }
            tampered_path = write_json("state-tampered.json", tampered_state)
            t_val = json.loads(invoke_cli("run", "validate", "--state", tampered_path, code=1).stdout)
            self.assertFalse(t_val["valid"])

        # 4. Orphan --base without --repo-root, blank identity args, Stage 5 --prior stall, and live stale packet parity
        invoke_cli("review", "validate", "--result", fresh_ok_impl, "--packet", ipkt_path, "--base", "main", code=1)
        invoke_cli("run", "advance", "--state", state_path, "--stage", "impl_review", "--result", fresh_ok_impl, "--packet", ipkt_path, "--base", "main", code=1)
        invoke_cli("review", "validate", "--result", fresh_ok_impl, "--packet", ipkt_path, "--designer-context", "   ", code=1)
        invoke_cli("run", "advance", "--state", state_path, "--stage", "impl_review", "--result", fresh_ok_impl, "--packet", ipkt_path, "--designer-context", "   ", code=1)
        prior_i5_path = write_json("impl-prior-stall.json", _wf_result(
            kind="implementation", disp="changes_requested", reviewer_id="rev-impl", reviewer_context="ctx-rev-impl",
            base_sha=ipkt["base_sha"], cand="prev-cand", pkt="prev-pkt", chk=ipkt["checks_digest"],
            findings=[_wf_finding(status="open")],
        ))
        cr_i5_stall = write_json("impl-cr-stall.json", _wf_result(
            kind="implementation", disp="changes_requested", reviewer_id="rev-impl", reviewer_context="ctx-rev-impl",
            base_sha=ipkt["base_sha"], cand=ipkt["candidate_digest"], pkt=ipkt["packet_digest"], chk=ipkt["checks_digest"],
            findings=[_wf_finding(status="open")],
        ))
        self.assertEqual(
            json.loads(invoke_cli("review", "validate", "--result", cr_i5_stall, "--packet", ipkt_path, "--prior", prior_i5_path, code=1).stdout)["status"],
            "ESCALATE_STALLED_FINDING",
        )
        invoke_cli(
            "run", "advance", "--state", state_path, "--stage", "impl_review",
            "--result", cr_i5_stall, "--packet", ipkt_path, "--prior", prior_i5_path, code=1,
        )
        self.assertEqual(json.loads(state_path.read_text(encoding="utf-8"))["current_stage"], "implement")
        (repo / "app.py").write_text("def hello():\n    return 'dirty'\n", encoding="utf-8")
        rv_stale = json.loads(invoke_cli(
            "review", "validate", "--result", fresh_ok_impl, "--packet", ipkt_path,
            "--repo-root", repo, "--base", "main", "--checks", checks_path, code=1,
        ).stdout)
        self.assertEqual(rv_stale["reason"], "stale_packet")
        invoke_cli(
            "run", "advance", "--state", state_path, "--stage", "impl_review",
            "--result", fresh_ok_impl, "--packet", ipkt_path,
            "--repo-root", repo, "--base", "main", "--checks", checks_path, code=1,
        )
        self.assertEqual(json.loads(state_path.read_text(encoding="utf-8"))["current_stage"], "implement")
        _git(repo, "checkout", "--", "app.py")

        # 5. Clean independent Stage 5 approval on a branched copy of state advances normally on both CLIs
        clean_state_path = work / "state-clean.json"
        clean_state_path.write_text(state_path.read_text(encoding="utf-8"), encoding="utf-8")
        self.assertTrue(json.loads(invoke_cli(
            "review", "validate", "--result", fresh_ok_impl, "--packet", ipkt_path,
            "--designer-id", "designer-1", "--designer-context", "ctx-designer-1",
            "--author-id", "author-1", "--author-context", "ctx-author-1",
            "--repo-root", repo, "--base", "main", "--checks", checks_path,
        ).stdout)["passed"])
        invoke_cli(
            "run", "advance", "--state", clean_state_path, "--stage", "impl_review",
            "--result", fresh_ok_impl, "--packet", ipkt_path,
            "--repo-root", repo, "--base", "main", "--checks", checks_path,
        )
        self.assertTrue(json.loads(invoke_cli("run", "validate", "--state", clean_state_path).stdout)["valid"])

        # 6. Changes requested -> Stage 6 -> Stage 7 stall/thread parity -> legitimate focused re-review
        cr_impl = write_json("impl-cr.json", _wf_result(
            kind="implementation", disp="changes_requested", reviewer_id="rev-impl", reviewer_context="ctx-rev-impl",
            base_sha=ipkt["base_sha"], cand=ipkt["candidate_digest"], pkt=ipkt["packet_digest"], chk=ipkt["checks_digest"],
            thread_id="thread-38", findings=[_wf_finding(status="open")],
        ))
        rv_cr = json.loads(invoke_cli(
            "review", "validate", "--result", cr_impl, "--packet", ipkt_path,
            "--designer-id", "designer-1", "--designer-context", "ctx-designer-1",
            "--author-id", "author-1", "--author-context", "ctx-author-1", code=1,
        ).stdout)
        self.assertEqual(rv_cr["status"], "CHANGES_REQUESTED")
        invoke_cli(
            "run", "advance", "--state", state_path, "--stage", "impl_review",
            "--result", cr_impl, "--packet", ipkt_path,
        )
        self.assertTrue(json.loads(invoke_cli("run", "validate", "--state", state_path).stdout)["valid"])
        # Stage 8 blocked while impl_review is changes_requested
        invoke_cli(
            "run", "advance", "--state", state_path, "--stage", "pr_ci_merge",
            "--evidence", write_json("ev-pr-early.json", {"pr_number": 38, "head_sha": "h1", "ci_status": "PASS", "ci_head_sha": "h1", "merged": True}),
            code=1,
        )

        # Commit fix and generate real re-review packet
        (repo / "app.py").write_text("def hello():\n    return 'v3'\n", encoding="utf-8")
        _git(repo, "add", "app.py")
        _git(repo, "commit", "-m", "fix(#38): resolve F1")
        head_sha = _git(repo, "rev-parse", "HEAD")
        repkt_path = work / "rereview-packet.json"
        invoke_cli(
            "packet", "--repo-root", repo, "--issue", "38", "--base", "main",
            "--kind", "re-review", "--criteria", "AC1", "--checks", checks_path, "--out", repkt_path,
        )
        repkt = json.loads(repkt_path.read_text(encoding="utf-8"))
        invoke_cli(
            "run", "advance", "--state", state_path, "--stage", "fix_reverify",
            "--evidence", write_json("ev-fix.json", {
                "addressed_findings": ["F1"],
                "candidate_digest": repkt["candidate_digest"],
                "verification": {"status": "PASS", "candidate_digest": repkt["candidate_digest"]},
            }),
        )

        # Repeated unresolved major finding rejected identically (ESCALATE_STALLED_FINDING)
        stalled_re = write_json("rereview-stalled.json", _wf_result(
            kind="re-review", disp="changes_requested", reviewer_id="rev-impl", reviewer_context="ctx-rev-impl",
            base_sha=repkt["base_sha"], cand=repkt["candidate_digest"], pkt=repkt["packet_digest"], chk=repkt["checks_digest"],
            thread_id="thread-38", findings=[_wf_finding(status="open")],
        ))
        rv_stalled = json.loads(invoke_cli(
            "review", "validate", "--result", stalled_re, "--packet", repkt_path,
            "--prior", cr_impl, "--thread-id", "thread-38", code=1,
        ).stdout)
        self.assertEqual(rv_stalled["status"], "ESCALATE_STALLED_FINDING")
        invoke_cli(
            "run", "advance", "--state", state_path, "--stage", "re_review",
            "--result", stalled_re, "--packet", repkt_path, code=1,
        )
        self.assertEqual(json.loads(state_path.read_text(encoding="utf-8"))["current_stage"], "fix_reverify")

        # Wrong thread_id rejected identically
        wrong_tid_re = write_json("rereview-wrong-tid.json", _wf_result(
            kind="re-review", disp="approved", reviewer_id="rev-impl", reviewer_context="ctx-rev-impl",
            base_sha=repkt["base_sha"], cand=repkt["candidate_digest"], pkt=repkt["packet_digest"], chk=repkt["checks_digest"],
            thread_id="wrong-thread", findings=[_wf_finding(status="resolved")],
        ))
        rv_wtid = json.loads(invoke_cli(
            "review", "validate", "--result", wrong_tid_re, "--packet", repkt_path,
            "--prior", cr_impl, "--thread-id", "thread-38", code=1,
        ).stdout)
        self.assertEqual(rv_wtid["reason"], "thread_id_mismatch")
        invoke_cli(
            "run", "advance", "--state", state_path, "--stage", "re_review",
            "--result", wrong_tid_re, "--packet", repkt_path, code=1,
        )
        self.assertEqual(json.loads(state_path.read_text(encoding="utf-8"))["current_stage"], "fix_reverify")

        # Legitimate focused re-review by same Stage 5 reviewer with preserved thread_id succeeds on both CLIs
        ok_re = write_json("rereview-ok.json", _wf_result(
            kind="re-review", disp="approved", reviewer_id="rev-impl", reviewer_context="ctx-rev-impl",
            base_sha=repkt["base_sha"], cand=repkt["candidate_digest"], pkt=repkt["packet_digest"], chk=repkt["checks_digest"],
            thread_id="thread-38", findings=[_wf_finding(status="resolved")],
        ))
        self.assertTrue(json.loads(invoke_cli(
            "review", "validate", "--result", ok_re, "--packet", repkt_path,
            "--prior", cr_impl, "--thread-id", "thread-38",
            "--designer-id", "designer-1", "--designer-context", "ctx-designer-1",
            "--author-id", "author-1", "--author-context", "ctx-author-1",
            "--repo-root", repo, "--base", "main", "--checks", checks_path,
        ).stdout)["passed"])
        invoke_cli(
            "run", "advance", "--state", state_path, "--stage", "re_review",
            "--result", ok_re, "--packet", repkt_path,
            "--repo-root", repo, "--base", "main", "--checks", checks_path,
        )
        self.assertTrue(json.loads(invoke_cli("run", "validate", "--state", state_path).stdout)["valid"])

        # Stage 8 now advances cleanly
        invoke_cli(
            "run", "advance", "--state", state_path, "--stage", "pr_ci_merge",
            "--evidence", write_json("ev-pr.json", {
                "pr_number": 38,
                "head_sha": head_sha,
                "ci_required": True,
                "ci_status": "PASS",
                "ci_head_sha": head_sha,
                "merged": True,
            }),
        )
        self.assertTrue(json.loads(invoke_cli("run", "validate", "--state", state_path).stdout)["valid"])

    def test_stage8_delivery_head_binding_verification_ci_merge_and_reload(self):
        repo = self._make_repo()
        base_sha = _git(repo, "rev-parse", "main")
        work = Path(mkdtemp(prefix="kit-stage8-bind-"))
        self.addCleanup(_rmtree_readonly, work)

        def _init_approved_state(pkt, ver, run_id="run-s8"):
            st = init_run(
                [39],
                mode="named",
                authorization="merge",
                run_id=run_id,
                designer_id="designer-1",
                designer_context="ctx-designer-1",
                author_id="author-1",
                author_context="ctx-author-1",
            )
            advance_stage(st, "select", {"eligible": True})
            advance_stage(st, "preflight", {
                "base_sha": base_sha,
                "acceptance_criteria": ["AC1", "AC2", "AC3"],
                "baseline_checks": {"status": "PASS"},
                "verification_plan": "Run unittest",
            })
            pd = st["stages"]["preflight"]["plan_digest"]
            advance_stage(st, "design_review", {
                "review_result": _wf_result(
                    kind="design", reviewer_id="rev-d", reviewer_context="ctx-rev-d",
                    base_sha=base_sha, plan_digest=pd, pkt="dp-39",
                ),
                "review_packet": _wf_packet(kind="design", base_sha=base_sha, plan_sha=pd, pkt="dp-39"),
            })
            advance_stage(st, "implement", {
                "eligibility_rechecked": True,
                "branch": "feat/issue-13",
                "candidate_digest": pkt["candidate_digest"],
                "verification": ver,
            })
            res = _wf_result(
                kind="implementation",
                reviewer_id="rev-impl",
                reviewer_context="ctx-rev-impl",
                base_sha=pkt["base_sha"],
                cand=pkt["candidate_digest"],
                pkt=pkt["packet_digest"],
                chk=pkt["checks_digest"],
            )
            advance_stage(st, "impl_review", {"review_result": res, "review_packet": pkt})
            gate = evaluate_review_gate(
                res,
                pkt,
                author_id="author-1",
                author_context="ctx-author-1",
                designer_id="designer-1",
                designer_context="ctx-designer-1",
            )
            self.assertTrue(gate["passed"])
            return st, res, gate

        # 1. Clean commit A and a different commit B
        (repo / "app.py").write_text("def hello():\n    return 'commit-A'\n", encoding="utf-8")
        _git(repo, "add", "app.py")
        _git(repo, "commit", "-m", "feat(#39): commit A")
        head_a = _git(repo, "rev-parse", "HEAD")
        pkt_a = generate_review_packet(repo, [39], ["AC1"], kind="implementation", base_ref="main", checks={"status": "PASS", "results": []})
        ver_a = {
            "status": "PASS",
            "candidate_digest": pkt_a["candidate_digest"],
            "head_sha": head_a,
            "working_tree_dirty": False,
            "candidate_tree_digest": pkt_a["candidate_tree_digest"],
        }

        (repo / "app.py").write_text("def hello():\n    return 'commit-B'\n", encoding="utf-8")
        _git(repo, "add", "app.py")
        _git(repo, "commit", "-m", "feat(#39): commit B")
        head_b = _git(repo, "rev-parse", "HEAD")

        st_a, _res_a, gate_a = _init_approved_state(pkt_a, ver_a, run_id="run-clean-a")
        enriched_a = bind_review_approval_to_head(repo, gate_a, head_a)
        self.assertIsNotNone(enriched_a["head_binding"]["committed_tree_sha"])

        ci_a = wait_for_required_ci(
            lambda _p, _a: {"head_sha": head_a, "checks": [{"name": "unit", "status": "PASS"}]},
            39,
            head_a,
        )
        tracker = FakeDeliveryAdapter(issues={39: {"id": 39, "state": "OPEN"}})
        pr = prepare_or_open_pr(tracker, "feat/issue-13", "main", head_a, "feat(#39)", "Closes #39", apply=True)
        merge_ok = execute_authorized_merge(
            tracker,
            pr["number"],
            head_a,
            enriched_a,
            ci_a,
            authorization="merge",
            issue_ids=[39],
            verification=ver_a,
            repo_root=repo,
            required_checks=["unit"],
        )
        self.assertEqual(merge_ok["status"], "MERGED_AND_CLOSED")

        # Negative Stage 8 cases on clean commit A (zero state mutation on rejection)
        base_ev = {
            "pr_number": pr["number"],
            "head_sha": head_a,
            "pr_head_sha": head_a,
            "head_binding": enriched_a["head_binding"],
            "ci_required": True,
            "ci_status": "PASS",
            "ci_head_sha": head_a,
            "ci_result": ci_a,
            "required_checks": ["unit"],
            "merged": True,
            "merged_head_sha": head_a,
            "merge_result": merge_ok,
        }
        bad_stage8_evs = [
            # PR head B vs review on A
            dict(base_ev, head_sha=head_b, pr_head_sha=head_b, ci_head_sha=head_b, merged_head_sha=head_b),
            # pr_head_sha mismatch
            dict(base_ev, pr_head_sha=head_b),
            # ci_head_sha mismatch
            dict(base_ev, ci_head_sha=head_b),
            # merged_head_sha mismatch
            dict(base_ev, merged_head_sha=head_b),
            # ci_required=False
            dict(base_ev, ci_required=False),
            # required_checks without ci_result (D3d)
            {k: v for k, v in base_ev.items() if k != "ci_result"},
            # ci_result conflicts or missing/None status/head_sha (D3d, I1)
            dict(base_ev, ci_result=dict(ci_a, status="FAIL")),
            dict(base_ev, ci_result=dict(ci_a, head_sha=head_b)),
            dict(base_ev, ci_result={}),
            dict(base_ev, ci_result={"passed_checks": ["unit"]}),
            dict(base_ev, ci_result={"status": None, "head_sha": None, "passed_checks": ["unit"]}),
            dict(base_ev, ci_result={"status": "PASS", "passed_checks": ["unit"]}),
            dict(base_ev, ci_result={"status": "PASS", "head_sha": None, "passed_checks": ["unit"]}),
            dict(base_ev, ci_result={"status": "PASS", "head_sha": "   ", "passed_checks": ["unit"]}),
            dict(base_ev, ci_result={"status": None, "head_sha": head_a, "passed_checks": ["unit"]}),
            dict(base_ev, required_checks=["unit", "lint"]),
            # non-bool merged
            dict(base_ev, merged="yes"),
            dict(base_ev, merged=1),
            # invalid/mismatched merge_result (D3d)
            dict(base_ev, merge_result=dict(merge_ok, status="BLOCKED")),
            dict(base_ev, merge_result=dict(merge_ok, head_sha=head_b)),
            dict(base_ev, merge_result=dict(merge_ok, pr_number=999)),
            dict(base_ev, merge_result=dict(merge_ok, reviewer_id="other-rev")),
        ]
        for bad_ev in bad_stage8_evs:
            probe = json.loads(json.dumps(st_a))
            with self.assertRaises(ValueError):
                advance_stage(probe, "pr_ci_merge", bad_ev)
            self.assertEqual(probe["current_stage"], "impl_review")

        # Confirmation stop + pr_number mismatch guard (D3d)
        st_confirm = json.loads(json.dumps(st_a))
        advance_stage(st_confirm, "pr_ci_merge", dict(base_ev, merged=False, merge_result=None))
        self.assertEqual(st_confirm["stop_reason"], "awaiting_merge_confirmation")
        with self.assertRaises(ValueError):
            advance_stage(st_confirm, "pr_ci_merge", dict(base_ev, pr_number=999))
        advance_stage(st_confirm, "pr_ci_merge", base_ev)
        self.assertEqual(st_confirm["stages"]["pr_ci_merge"]["status"], "merged")

        # I4: Enriched merge_result without duplicating ev["head_binding"] succeeds (and validates live repo_root)
        st_a_fallback = json.loads(json.dumps(st_a))
        ev_no_hb = {k: v for k, v in base_ev.items() if k != "head_binding"}
        ev_no_hb["repo_root"] = str(repo)
        advance_stage(st_a_fallback, "pr_ci_merge", ev_no_hb)
        self.assertEqual(
            st_a_fallback["stages"]["pr_ci_merge"]["head_binding"]["committed_tree_sha"],
            enriched_a["head_binding"]["committed_tree_sha"],
        )
        self.assertTrue(validate_run_state(json.loads(json.dumps(st_a_fallback)))["valid"])

        # Tampered merge_result.head_binding without ev["head_binding"] is still rejected
        tampered_mr = json.loads(json.dumps(merge_ok))
        tampered_mr["head_binding"]["head_sha"] = head_b
        with self.assertRaises(ValueError):
            advance_stage(
                json.loads(json.dumps(st_a)),
                "pr_ci_merge",
                dict(ev_no_hb, merge_result=tampered_mr),
            )

        # Enriched committed_head binding advances Stage 8 and reloads cleanly (D1)
        advance_stage(st_a, "pr_ci_merge", base_ev)
        self.assertEqual(st_a["stages"]["pr_ci_merge"]["reviewer_id"], "rev-impl")
        self.assertEqual(st_a["stages"]["pr_ci_merge"]["head_binding"]["committed_tree_sha"], enriched_a["head_binding"]["committed_tree_sha"])
        reloaded_a = json.loads(json.dumps(st_a))
        self.assertTrue(validate_run_state(reloaded_a)["valid"])

        # Reload tamper detection on persisted Stage 8 (I2), Stage 4 verification, packet["checks"] (D2), and Stage 9
        tamper_cases = [
            lambda s: s["stages"]["pr_ci_merge"].__setitem__("head_sha", head_b),
            lambda s: s["stages"]["pr_ci_merge"].pop("head_binding"),
            lambda s: s["stages"]["pr_ci_merge"]["head_binding"].__setitem__("head_sha", head_b),
            lambda s: s["stages"]["pr_ci_merge"].__setitem__("reviewer_id", "spoofed"),
            lambda s: s["stages"]["pr_ci_merge"].__setitem__("ci_required", False),
            lambda s: s["stages"]["pr_ci_merge"].__setitem__("ci_head_sha", head_b),
            lambda s: s["stages"]["implement"]["verification"].__setitem__("status", "FAIL"),
            lambda s: s["stages"]["impl_review"]["review_packet"].__setitem__("checks", {"status": "FAIL"}),
            lambda s: s["stages"]["impl_review"]["review_packet"].__setitem__("checks", "malformed"),
            # I2: contradictory Stage 8 (status, merged) pairs, auth bypass, and tampered carried fields
            lambda s: (
                s.__setitem__("authorization", "implement"),
                s["stages"]["pr_ci_merge"].__setitem__("status", "merged"),
                s["stages"]["pr_ci_merge"].__setitem__("merged", False),
            ),
            lambda s: (
                s["stages"]["pr_ci_merge"].__setitem__("status", "merged"),
                s["stages"]["pr_ci_merge"].__setitem__("merged", False),
            ),
            lambda s: (
                s["stages"]["pr_ci_merge"].__setitem__("status", "ready_to_merge"),
                s["stages"]["pr_ci_merge"].__setitem__("merged", True),
            ),
            lambda s: (
                s["stages"]["pr_ci_merge"].__setitem__("status", "ci_failed"),
                s["stages"]["pr_ci_merge"].__setitem__("merged", True),
                s["stages"]["pr_ci_merge"].__setitem__("ci_fix_required", True),
            ),
            lambda s: (
                s["stages"]["pr_ci_merge"].__setitem__("status", "ci_failed"),
                s["stages"]["pr_ci_merge"].__setitem__("merged", False),
                s["stages"]["pr_ci_merge"].__setitem__("ci_fix_required", False),
            ),
            lambda s: (
                s["stages"]["pr_ci_merge"].__setitem__("status", "unknown_status"),
                s["stages"]["pr_ci_merge"].__setitem__("merged", False),
            ),
            lambda s: s["stages"]["pr_ci_merge"].__setitem__("merged", 1),
            lambda s: s["stages"]["pr_ci_merge"].__setitem__("ci_fix_required", True),
            lambda s: s["stages"]["pr_ci_merge"].__setitem__("working_tree_dirty", True),
            lambda s: s["stages"]["pr_ci_merge"].__setitem__("working_tree_dirty", 0),
            lambda s: s["stages"]["pr_ci_merge"].__setitem__("verification_status", "FAIL"),
            lambda s: s["stages"]["pr_ci_merge"].__setitem__("verification_candidate_digest", "tampered"),
            lambda s: (
                s["stages"]["pr_ci_merge"].__setitem__("merged", False),
                s["stages"]["pr_ci_merge"].__setitem__("status", "ready_to_merge"),
                s["stages"].__setitem__("reconcile_close", {"status": "completed", "merge_confirmed": True, "issues_closed": True}),
            ),
        ]
        for mutate in tamper_cases:
            bad = json.loads(json.dumps(reloaded_a))
            mutate(bad)
            self.assertFalse(validate_run_state(bad)["valid"])

        # 2. Working-tree review -> exact commit binding via repo_root and CLI bind-head (AC1 + D1)
        (repo / "app.py").write_text("def hello():\n    return 'wt-reviewed'\n", encoding="utf-8")
        (repo / "new_mod.py").write_text("X = 42\n", encoding="utf-8")
        pkt_wt = generate_review_packet(repo, [39], ["AC1"], kind="implementation", base_ref="main", checks={"status": "PASS", "results": []})
        self.assertTrue(pkt_wt["working_tree_dirty"])
        ver_wt = {
            "status": "PASS",
            "candidate_digest": pkt_wt["candidate_digest"],
            "head_sha": pkt_wt["head_sha"],
            "working_tree_dirty": True,
            "candidate_tree_digest": pkt_wt["candidate_tree_digest"],
        }
        st_wt, _res_wt, gate_wt = _init_approved_state(pkt_wt, ver_wt, run_id="run-wt")

        # Exact commit matching the reviewed working tree
        _git(repo, "add", "app.py", "new_mod.py")
        _git(repo, "commit", "-m", "feat(#39): exact working-tree commit")
        head_wt = _git(repo, "rev-parse", "HEAD")

        # Additional commit changing a file -> unrelated to reviewed working tree
        (repo / "app.py").write_text("def hello():\n    return 'wt-tampered'\n", encoding="utf-8")
        _git(repo, "add", "app.py")
        _git(repo, "commit", "-m", "feat(#39): post-review edit")
        head_wt_tampered = _git(repo, "rev-parse", "HEAD")

        # Unmapped working-tree approval without head_binding/repo_root rejected
        with self.assertRaises(ValueError):
            advance_stage(json.loads(json.dumps(st_wt)), "pr_ci_merge", {
                "pr_number": 40,
                "head_sha": head_wt,
                "ci_required": True,
                "ci_status": "PASS",
                "ci_head_sha": head_wt,
                "merged": True,
            })

        # Modified post-review head rejected even with repo_root
        with self.assertRaises(ValueError):
            advance_stage(json.loads(json.dumps(st_wt)), "pr_ci_merge", {
                "pr_number": 40,
                "head_sha": head_wt_tampered,
                "ci_required": True,
                "ci_status": "PASS",
                "ci_head_sha": head_wt_tampered,
                "merged": True,
                "repo_root": str(repo),
            })

        # CLI `review bind-head` produces verifiable head_binding accepted with ev.candidate_digest == committed_candidate_digest (D1)
        approval_path = work / "wt-approval.json"
        bound_path = work / "wt-bound.json"
        approval_path.write_text(json.dumps(gate_wt, indent=2), encoding="utf-8")
        invoke_cli(
            "review", "bind-head", "--approval", approval_path, "--repo-root", repo, "--head", head_wt, "--out", bound_path,
        )
        bound_wt = json.loads(bound_path.read_text(encoding="utf-8"))
        self.assertEqual(bound_wt["head_binding"]["mode"], "working_tree_to_commit")
        self.assertEqual(bound_wt["head_sha"], head_wt)

        st_wt_explicit = json.loads(json.dumps(st_wt))
        advance_stage(st_wt_explicit, "pr_ci_merge", {
            "pr_number": 40,
            "head_sha": head_wt,
            "pr_head_sha": head_wt,
            "candidate_digest": bound_wt["head_binding"]["committed_candidate_digest"],
            "head_binding": bound_wt["head_binding"],
            "ci_required": True,
            "ci_status": "PASS",
            "ci_head_sha": head_wt,
            "merged": True,
            "merged_head_sha": head_wt,
        })
        self.assertTrue(validate_run_state(json.loads(json.dumps(st_wt_explicit)))["valid"])

        # Auto-binding via repo_root also succeeds and reloads cleanly
        st_wt_auto = json.loads(json.dumps(st_wt))
        advance_stage(st_wt_auto, "pr_ci_merge", {
            "pr_number": 40,
            "head_sha": head_wt,
            "ci_required": True,
            "ci_status": "PASS",
            "ci_head_sha": head_wt,
            "merged": True,
            "repo_root": str(repo),
        })
        self.assertEqual(st_wt_auto["stages"]["pr_ci_merge"]["head_binding"]["mode"], "working_tree_to_commit")
        self.assertTrue(validate_run_state(json.loads(json.dumps(st_wt_auto)))["valid"])

    def test_workflow_config_ghes_detection_custom_priorities_and_protected_patterns(self):
        # 1. Config validation: defaults, partial merge, strict rejections
        default_cfg = validate_workflow_config({"version": 1})
        self.assertEqual(default_cfg["github"]["hosts"], ["github.com"])
        self.assertTrue(default_cfg["milestones"]["required"])
        self.assertEqual(default_cfg["branches"]["prefix"], "feat/issue-")
        self.assertEqual(default_cfg["branches"]["protected_patterns"], ["main", "master"])

        for bad in (
            {"version": True},
            {"version": 2},
            {"version": 1, "unknown": 1},
            {"version": 1, "github": {"hosts": ["https://ghe.example.com"]}},
            {"version": 1, "milestones": {"required": "no"}},
            {"version": 1, "branches": {"prefix": "/bad"}},
            {"version": 1, "branches": {"prefix": "feat..bad"}},
            {
                "version": 1,
                "priorities": {
                    "order": ["S0", "S1"],
                    "labels": {"S0": ["shared"], "S1": ["SHARED"]},
                },
            },
            {"version": 1, "priorities": {"order": ["S0", "S1"], "wave_priority": "P2"}},
            {"version": 1, "verification": {"skip_policy": "ignore"}},
        ):
            with self.assertRaises(ValueError, msg=str(bad)):
                validate_workflow_config(bad)

        # 2. GHES remote URL parsing & fail-closed unknown host rejection
        for url in (
            "https://ghe.corp.internal/platform/service.git",
            "https://user@ghe.corp.internal:8443/platform/service/",
            "git@ghe.corp.internal:platform/service.git",
            "ssh://git@ghe.corp.internal:2222/platform/service.git",
        ):
            parsed = parse_github_remote_url(url, allowed_hosts=["github.com", "ghe.corp.internal"])
            self.assertEqual(parsed, {"host": "ghe.corp.internal", "repo": "platform/service"})
            with self.assertRaises(ValueError):
                parse_github_remote_url(url)

        # Real git remote detection with GHES host
        repo = Path(mkdtemp(prefix="kit-ghes-"))
        self.addCleanup(_rmtree_readonly, repo)
        _git(repo, "init")
        _git(repo, "remote", "add", "origin", "git@ghe.corp.internal:acme/payments.git")
        with self.assertRaises(ValueError):
            detect_github_remote(repo_root=repo)
        det = detect_github_remote(repo_root=repo, allowed_hosts=["github.com", "ghe.corp.internal"])
        self.assertEqual(det, {"host": "ghe.corp.internal", "repo": "acme/payments"})

        # fetch_github_backlog propagates --hostname and GH_HOST for GHES
        seen_calls = []

        def fake_run(cmd, **kwargs):
            seen_calls.append((cmd, kwargs.get("env", {}).get("GH_HOST")))
            if "pullRequests(" in " ".join(cmd):
                body = {"data": {"repository": {"pullRequests": {"pageInfo": {"hasNextPage": False}, "nodes": []}}}}
            else:
                body = {"data": {"repository": {"issues": {"pageInfo": {"hasNextPage": False}, "nodes": []}}}}
            return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(body), stderr="")

        with mock.patch("tools.backlog.subprocess.run", side_effect=fake_run):
            snap = fetch_github_backlog(
                repo="acme/payments",
                host="ghe.corp.internal",
            )
        self.assertTrue(snap["complete"])
        self.assertGreaterEqual(len(seen_calls), 2)
        for cmd, gh_host in seen_calls:
            self.assertIn("--hostname", cmd)
            self.assertIn("ghe.corp.internal", cmd)
            self.assertEqual(gh_host, "ghe.corp.internal")

        # 3. End-to-end custom priority names ["S0", "S1", "S2"] via fixture, library, and CLI
        tmp = Path(mkdtemp(prefix="kit-prio-"))
        self.addCleanup(_rmtree_readonly, tmp)
        cfg_path = tmp / "wf.json"
        cfg_data = {
            "version": 1,
            "priorities": {
                "order": ["S0", "S1", "S2"],
                "labels": {
                    "S0": ["sev/0", "critical"],
                    "S1": ["sev/1"],
                    "S2": ["sev/2"],
                },
                "wave_priority": "S2",
            },
            "branches": {
                "prefix": "work/",
                "protected_patterns": ["main", "master", "release/*"],
            },
        }
        cfg_path.write_text(json.dumps(cfg_data), encoding="utf-8")
        loaded_cfg = load_workflow_config(cfg_path)
        fix_path = tmp / "backlog.json"
        fix_path.write_text(
            json.dumps({
                "version": 1,
                "source": "fixture",
                "complete": True,
                "issues": [
                    _base_issue(1, "Normal task", labels=["sev/1", "area:api"], milestone={"number": 1, "title": "Phase 1"}),
                    _base_issue(2, "Urgent task", labels=["sev/0", "area:api"], milestone={"number": 1, "title": "Phase 1"}),
                    _base_issue(3, "Wave item A", labels=["sev/2", "area:docs"], milestone={"number": 1, "title": "Phase 1"}),
                    _base_issue(4, "Wave item B", labels=["sev/2", "area:docs"], milestone={"number": 1, "title": "Phase 1"}),
                ],
            }),
            encoding="utf-8",
        )
        norm_snap = load_backlog_fixture(fix_path, priority_config=loaded_cfg["priorities"])
        analysis = analyze_backlog(norm_snap, priority_config=loaded_cfg["priorities"])
        self.assertEqual(analysis["priority_order"], ["S0", "S1", "S2"])
        self.assertEqual(analysis["wave_priority"], "S2")
        self.assertEqual(select_next(analysis)["selected"]["id"], 2)
        self.assertEqual(select_next(analysis)["selected"]["priority"], "S0")
        wave = select_wave(analysis)
        self.assertEqual(wave["status"], "READY")
        self.assertEqual([i["id"] for i in wave["selected"]], [3, 4])

        cli_next = json.loads(invoke_cli("next", "--fixture", fix_path, "--config", cfg_path).stdout)
        self.assertEqual(cli_next["selected"]["id"], 2)
        self.assertEqual(cli_next["selected"]["priority"], "S0")
        cli_wave = json.loads(invoke_cli("next", "--fixture", fix_path, "--wave", "--config", cfg_path).stdout)
        self.assertEqual([i["id"] for i in cli_wave["selected"]], [3, 4])

        # 4. Protected branch patterns block Stage 4 implement and validate_run_state
        st = init_run(
            [52],
            mode="named",
            authorization="implement",
            designer_id="dev-3",
            designer_context="ctx-dev-3",
            author_id="dev-3",
            author_context="ctx-dev-3",
            protected_patterns=["main", "master", "release/*"],
        )
        advance_stage(st, "select", {"eligible": True})
        advance_stage(st, "preflight", {
            "base_sha": "base52",
            "acceptance_criteria": ["AC1"],
            "baseline_checks": {"status": "PASS"},
            "verification_plan": "plan",
            "plan_digest": "pdig52",
        })
        dpkt = {
            "version": 1,
            "kind": "design",
            "issue_ids": [52],
            "work_refs": ["JIRA-52"],
            "base_sha": "base52",
            "plan_sha256": "pdig52",
            "packet_digest": "dpkt52",
            "implementer_verdict_excluded": True,
        }
        persisted = _persistable_packet_evidence(dpkt)
        self.assertEqual(persisted["work_refs"], ["JIRA-52"])
        dres = {
            "version": 1,
            "review_kind": "design",
            "disposition": "approved",
            "reviewer": {
                "id": "drev-52",
                "kind": "independent_agent",
                "context_id": "ctx-drev-52",
                "read_only": True,
                "capabilities": ["review"],
            },
            "binding": {"base_sha": "base52", "plan_digest": "pdig52", "packet_digest": "dpkt52"},
            "findings": [],
            "read_only_verified": True,
        }
        advance_stage(st, "design_review", {"review_result": dres, "review_packet": dpkt})
        with self.assertRaises(ValueError):
            advance_stage(st, "implement", {
                "eligibility_rechecked": True,
                "branch": "release/2.0",
                "candidate_digest": "cand52",
                "verification": {"status": "PASS", "candidate_digest": "cand52"},
            })
        advance_stage(st, "implement", {
            "eligibility_rechecked": True,
            "branch": "work/52-configurable",
            "candidate_digest": "cand52",
            "verification": {"status": "PASS", "candidate_digest": "cand52"},
        })
        self.assertTrue(validate_run_state(st)["valid"])
        bad_st = json.loads(json.dumps(st))
        bad_st["stages"]["implement"]["branch"] = "release/2.0"
        self.assertFalse(validate_run_state(bad_st)["valid"])

        # 5. Static CLI invocation checks for decoupled packet, affected+config, and deliver subcommands
        self.assertTrue(validate_cli_invocation(["packet", "--base", "main", "--criteria", "AC1"])["valid"])
        self.assertTrue(validate_cli_invocation(["packet", "--base", "main", "--ref", "JIRA-9", "--criteria", "AC1"])["valid"])
        self.assertTrue(validate_cli_invocation(["review", "verify", "--mode", "affected", "--config", "wf.json"])["valid"])
        self.assertFalse(validate_cli_invocation(["review", "verify", "--mode", "affected"])["valid"])
        self.assertFalse(validate_cli_invocation([
            "deliver", "pr", "--branch", "feat/1", "--head-sha", "abc", "--title", "t", "--body-stdin", "--apply",
        ])["valid"])
        self.assertTrue(validate_cli_invocation([
            "deliver", "pr", "--branch", "feat/1", "--head-sha", "abc", "--title", "t", "--body-stdin", "--github", "--apply",
        ])["valid"])
        self.assertFalse(validate_cli_invocation([
            "deliver", "ci-wait", "--pr", "1", "--head-sha", "abc", "--github", "--max-polls", "0",
        ])["valid"])
        self.assertFalse(validate_cli_invocation([
            "deliver", "ci-wait", "--pr", "1", "--head-sha", "abc", "--github", "--poll-interval", "-1",
        ])["valid"])
