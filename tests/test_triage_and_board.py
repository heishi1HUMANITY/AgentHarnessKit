import json
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import mkdtemp
import unittest

from tools.backlog import analyze_backlog
from tools.board import (
    GitHubProjectsBoardAdapter,
    InMemoryBoardAdapter,
    reconcile_aborted_work,
    sync_board_status,
)
from tools.triage import (
    InMemoryTrackerAdapter,
    apply_triage_plan,
    assess_finding,
    evaluate_unlocks_after_close,
    plan_triage_operations,
    validate_proposal,
    validate_wave_candidate,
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


def _proposal(**overrides):
    base = {
        "version": 1,
        "title": "[P0][Verification] Reject stale test receipts",
        "priority": "P0",
        "track": "verification",
        "area": "gate",
        "milestone": "Phase 1",
        "observed_behavior": "Stale test receipts were accepted after config edits.",
        "evidence_paths": ["templates/verify.py", "tests/test_kit.py"],
        "acceptance_criteria": [
            "Reject stale receipts when checks.json changes",
            "Emit nonzero exit code on missing evidence",
        ],
        "prevention_layer": "executable_test",
        "verification_steps": ["python -m unittest discover -s tests -v"],
        "parent": 1,
        "blocked_by": [10],
        "blocks": [12],
        "priority_preferences": ["Prefer running after #20"],
        "labels": ["bug"],
        "group": "gate",
    }
    base.update(overrides)
    return base


def _context():
    issues = [
        {
            "id": 1,
            "title": "[Roadmap]",
            "state": "open",
            "labels": ["tracking"],
            "is_tracking": True,
            "sub_issues_count": 2,
            "milestone": {"number": 4, "title": "Phase 0"},
            "blocked_by": [],
        },
        {
            "id": 10,
            "title": "[P0][Phase 0] Prerequisite",
            "state": "open",
            "priority": "P0",
            "milestone": {"number": 4, "title": "Phase 0"},
            "blocked_by": [],
        },
        {
            "id": 12,
            "title": "[P1][Phase 2] Downstream",
            "state": "open",
            "priority": "P1",
            "milestone": {"number": 2, "title": "Phase 2"},
            "blocked_by": [],
        },
        {
            "id": 20,
            "title": "[P2][Phase 2] Unrelated peer",
            "state": "open",
            "priority": "P2",
            "milestone": {"number": 2, "title": "Phase 2"},
            "blocked_by": [],
            "group": "adapters",
        },
    ]
    return {
        "issues": issues,
        "backlog": {"version": 1, "source": "fixture", "complete": True, "issues": issues},
        "milestones": [
            {"number": 4, "title": "Phase 0"},
            {"number": 1, "title": "Phase 1"},
            {"number": 2, "title": "Phase 2"},
        ],
        "merged_prs": [],
        "recent_commits": [],
    }


class TriageTests(unittest.TestCase):
    def test_deduplication_already_fixed_and_partially_fixed(self):
        ctx = _context()
        prop = _proposal()
        self.assertEqual(assess_finding(prop, ctx)["classification"], "NEW")

        # Duplicate open issue
        dup_ctx = _context()
        dup_ctx["issues"].append({
            "id": 50,
            "title": prop["title"],
            "state": "open",
            "body": "",
            "blocked_by": [],
        })
        dup = assess_finding(prop, dup_ctx)
        self.assertEqual(dup["classification"], "DUPLICATE")
        self.assertEqual(dup["action"], "reuse_issue")
        self.assertEqual(dup["matched_issue_id"], 50)

        # Partially fixed by merged PR
        part_ctx = _context()
        part_ctx["merged_prs"] = [{
            "number": 77,
            "title": "Reject stale receipts when checks.json changes",
            "covered_criteria": ["Reject stale receipts when checks.json changes"],
        }]
        part = assess_finding(prop, part_ctx)
        self.assertEqual(part["classification"], "PARTIALLY_FIXED")
        self.assertEqual(part["action"], "file_remaining_gap")
        self.assertEqual(part["remaining_criteria"], ["Emit nonzero exit code on missing evidence"])

        # Already fixed when closed issue + commit cover all criteria
        fixed_ctx = _context()
        fixed_ctx["issues"].append({
            "id": 60,
            "title": "Fix stale receipts and missing evidence",
            "state": "closed",
            "covered_criteria": prop["acceptance_criteria"],
            "blocked_by": [],
        })
        fixed = assess_finding(prop, fixed_ctx)
        self.assertEqual(fixed["classification"], "ALREADY_FIXED")
        self.assertEqual(fixed["action"], "skip_already_fixed")

    def test_validation_rejects_missing_milestone_wrong_direction_cycle_and_conflated_pref(self):
        ctx = _context()
        self.assertTrue(validate_proposal(_proposal(), ctx)["valid"])

        # Invalid proposal missing title/observed_behavior returns INVALID cleanly without KeyError
        incomplete_prop = {"version": 1, "priority": "P0"}
        inv_plan = plan_triage_operations(incomplete_prop, ctx)
        self.assertEqual(inv_plan["status"], "INVALID")
        self.assertFalse(inv_plan["valid"])
        self.assertTrue(inv_plan["errors"])

        # Missing milestone
        bad_ms = validate_proposal(_proposal(milestone="Phase 99"), ctx)
        self.assertFalse(bad_ms["valid"])
        self.assertTrue(any("missing_milestone" in e for e in bad_ms["errors"]))

        # Wrong direction: blocked_by in later phase (Phase 2) for Phase 1 proposal
        bad_dir = validate_proposal(_proposal(blocked_by=[12], blocks=[]), ctx)
        self.assertFalse(bad_dir["valid"])
        self.assertTrue(any("wrong_direction" in e for e in bad_dir["errors"]))

        # Same issue in both blocked_by and blocks
        both_dir = validate_proposal(_proposal(blocked_by=[10], blocks=[10]), ctx)
        self.assertFalse(both_dir["valid"])
        self.assertTrue(any("wrong_direction" in e for e in both_dir["errors"]))

        # Conflated priority preference
        conflated = validate_proposal(_proposal(blocked_by=[20], priority_preferences=["After #20"]), ctx)
        self.assertFalse(conflated["valid"])
        self.assertTrue(any("priority_preference_conflated" in e for e in conflated["errors"]))

        # Cycle detection: 12 -> 10 already exists? Add 10 blocked_by 12 in context, then proposal 10<-prop<-12
        cyc_ctx = _context()
        cyc_ctx["issues"][1]["blocked_by"] = [12]  # 10 blocked_by 12
        cyc_res = validate_proposal(_proposal(milestone="Phase 1", blocked_by=[10], blocks=[12]), cyc_ctx)
        # Note: phase check catches 12->10 or cycle check catches it; force same phase to test pure cycle
        same_phase_ctx = _context()
        same_phase_ctx["issues"][1]["milestone"] = {"number": 1, "title": "Phase 1"}
        same_phase_ctx["issues"][2]["milestone"] = {"number": 1, "title": "Phase 1"}
        same_phase_ctx["issues"][1]["blocked_by"] = [12]  # 10 blocked by 12; proposal blocked_by 10 & blocks 12 => cycle!
        pure_cyc = validate_proposal(_proposal(milestone="Phase 1", blocked_by=[10], blocks=[12]), same_phase_ctx)
        self.assertFalse(pure_cyc["valid"])
        self.assertTrue(any("cycle_detected" in e for e in pure_cyc["errors"]))

    def test_dry_run_authorized_apply_and_partial_write_retry_idempotency(self):
        ctx = _context()
        prop = _proposal()
        adapter = InMemoryTrackerAdapter(issues=ctx["issues"], milestones=ctx["milestones"])

        # Preview / unauthorized apply performs zero mutations
        preview = plan_triage_operations(prop, ctx)
        self.assertEqual(preview["status"], "PLANNED")
        unauth = apply_triage_plan(prop, ctx, adapter, authorized=False)
        self.assertEqual(unauth["status"], "PREVIEW_ONLY")
        self.assertEqual(adapter.mutation_log, [])

        # Simulate partial write failure on attach_sub_issue, plus an external unrelated label added
        faulty_adapter = InMemoryTrackerAdapter(
            issues=ctx["issues"],
            milestones=ctx["milestones"],
            fail_on_op="attach_sub_issue",
        )
        first = apply_triage_plan(prop, ctx, faulty_adapter, authorized=True)
        self.assertEqual(first["status"], "INCOMPLETE")
        created_id = first["issue_id"]
        self.assertIsNotNone(created_id)
        # Add an unrelated metadata label externally before retrying
        faulty_adapter.issues[created_id]["labels"].append("team:security")
        before_count = len(faulty_adapter.issues)

        # Retry succeeds without creating a duplicate or dropping 'team:security'
        retry = apply_triage_plan(prop, ctx, faulty_adapter, authorized=True)
        self.assertEqual(retry["status"], "APPLIED")
        self.assertEqual(retry["issue_id"], created_id)
        self.assertEqual(len(faulty_adapter.issues), before_count)
        self.assertIn("team:security", retry["readback"]["labels"])
        self.assertIn(10, retry["readback"]["blocked_by"])
        self.assertIn(created_id, faulty_adapter.issues[12]["blocked_by"])
        self.assertIn(created_id, faulty_adapter.sub_issues[1])

    def test_closed_prerequisite_unlocks_and_wave_rejection(self):
        snap = {
            "version": 1,
            "source": "fixture",
            "complete": True,
            "issues": [
                {"id": 1, "title": "[P0][Phase 0] Prereq", "state": "open", "priority": "P0", "phase": "Phase 0"},
                {"id": 2, "title": "[P2][Phase 2] A", "state": "open", "priority": "P2", "phase": "Phase 2", "group": "g1", "blocked_by": [1]},
                {"id": 3, "title": "[P2][Phase 2] B", "state": "open", "priority": "P2", "phase": "Phase 2", "group": "g1"},
                {"id": 4, "title": "[P2][Phase 2] C", "state": "open", "priority": "P2", "phase": "Phase 2", "group": "g2"},
                {"id": 5, "title": "[P0][Phase 2] High", "state": "open", "priority": "P0", "phase": "Phase 2", "group": "g1"},
                {"id": 6, "title": "[P2][Phase 2] Gate", "state": "open", "priority": "P2", "phase": "Phase 2", "group": "g1", "is_checkpoint": True},
            ],
        }
        before = analyze_backlog(snap)
        # Blocked item [2, 3] rejected
        self.assertFalse(validate_wave_candidate([2, 3], before)["valid"])
        # Unrelated [3, 4] rejected
        self.assertFalse(validate_wave_candidate([3, 4], before)["valid"])
        # High priority [3, 5] rejected
        self.assertFalse(validate_wave_candidate([3, 5], before)["valid"])
        # Checkpoint [3, 6] rejected
        self.assertFalse(validate_wave_candidate([3, 6], before)["valid"])

        # Closing #1 unlocks #2, making wave [2, 3] valid!
        unlocks = evaluate_unlocks_after_close(snap, 1)
        self.assertEqual(unlocks["newly_unlocked"], [2])
        snap["issues"][0]["state"] = "closed"
        after = analyze_backlog(snap)
        self.assertTrue(validate_wave_candidate([2, 3], after)["valid"])


class BoardAndCLITests(unittest.TestCase):
    def _cfg(self, mode="github_projects"):
        cfg = {"version": 1, "mode": mode}
        if mode == "github_projects":
            cfg["project"] = {
                "owner": "org",
                "number": 5,
                "status_field": "Kanban",
                "status_mapping": {"todo": "Backlog", "in_progress": "Active", "done": "Shipped"},
            }
        return cfg

    def test_board_sync_dry_run_concurrent_claim_errors_and_abort(self):
        cfg = self._cfg("github_projects")
        board = InMemoryBoardAdapter(items={16: {"status": "todo", "owner": None}})

        # Dry run performs no mutations
        prev = sync_board_status(cfg, 16, "in_progress", actor="agent-1", adapter=board, apply=False)
        self.assertEqual(prev["status"], "PREVIEW")
        self.assertFalse(prev["mutated"])
        self.assertEqual(board.mutation_log, [])

        # Authorized move to in_progress
        moved = sync_board_status(cfg, 16, "in_progress", actor="agent-1", adapter=board, apply=True)
        self.assertEqual(moved["status"], "SYNCED")
        self.assertEqual(moved["mapped_label"], "Active")

        # Concurrent claim by different actor rejected
        conc = sync_board_status(cfg, 16, "in_progress", actor="agent-2", adapter=board, apply=True)
        self.assertEqual(conc["status"], "CONCURRENT_CLAIM")
        self.assertTrue(conc["incomplete"])

        # Premature done blocked without merge_confirmed & issue_closed
        premature = sync_board_status(cfg, 16, "done", actor="agent-1", adapter=board, apply=True)
        self.assertEqual(premature["status"], "BLOCKED")

        # Abort reconciliation by another actor refused; by owning actor moves back to todo
        self.assertEqual(reconcile_aborted_work(cfg, 16, actor="agent-2", adapter=board, apply=True)["status"], "CONCURRENT_CLAIM")
        aborted = reconcile_aborted_work(cfg, 16, actor="agent-1", adapter=board, apply=True)
        self.assertEqual(aborted["status"], "SYNCED")
        self.assertEqual(board.items[16]["status"], "todo")

        # Distinguish permission denied, failed update, disabled, and fallback
        denied_board = InMemoryBoardAdapter(permission_denied=True)
        denied = sync_board_status(cfg, 16, "in_progress", actor="agent-1", adapter=denied_board, apply=True)
        self.assertEqual(denied["status"], "PERMISSION_DENIED")
        self.assertTrue(denied["incomplete"])

        failing_board = InMemoryBoardAdapter(fail_on_update=True)
        failed = sync_board_status(cfg, 16, "in_progress", actor="agent-1", adapter=failing_board, apply=True)
        self.assertEqual(failed["status"], "INCOMPLETE")
        self.assertTrue(failed["incomplete"])

        disabled = sync_board_status(self._cfg("disabled"), 16, "in_progress", actor="agent-1", apply=True)
        self.assertEqual(disabled["status"], "DISABLED")
        self.assertFalse(disabled["incomplete"])

        fallback = sync_board_status(
            self._cfg("issue_pr_fallback"),
            16,
            "done",
            actor="agent-1",
            merge_confirmed=True,
            issue_closed=True,
            apply=True,
        )
        self.assertEqual(fallback["status"], "FALLBACK_SYNCED")
        self.assertFalse(fallback["incomplete"])

    def test_cli_triage_and_board(self):
        work = Path(mkdtemp(prefix="kit-triage-cli-"))
        self.addCleanup(shutil.rmtree, work, ignore_errors=True)
        ctx_path = work / "ctx.json"
        prop_path = work / "prop.json"
        cfg_path = work / "board.json"
        board_path = work / "board_state.json"

        ctx_path.write_text(json.dumps(_context()), encoding="utf-8")
        prop_path.write_text(json.dumps(_proposal()), encoding="utf-8")
        cfg_path.write_text(json.dumps(self._cfg("github_projects")), encoding="utf-8")
        board_path.write_text(json.dumps({"items": {16: {"status": "todo", "owner": None}}}), encoding="utf-8")

        val = json.loads(invoke_cli("triage", "validate", "--proposal", prop_path, "--context", ctx_path).stdout)
        self.assertTrue(val["valid"])
        prev = json.loads(invoke_cli("triage", "preview", "--proposal", prop_path, "--context", ctx_path).stdout)
        self.assertEqual(prev["status"], "PLANNED")
        # apply without --apply exits 2 (preview only)
        invoke_cli("triage", "apply", "--proposal", prop_path, "--context", ctx_path, code=2)
        applied = json.loads(invoke_cli("triage", "apply", "--proposal", prop_path, "--context", ctx_path, "--apply").stdout)
        self.assertEqual(applied["status"], "APPLIED")

        synced = json.loads(invoke_cli(
            "board", "sync", "--config", cfg_path, "--issue", "16",
            "--target", "in_progress", "--actor", "a1", "--board-fixture", board_path, "--apply",
        ).stdout)
        self.assertEqual(synced["status"], "SYNCED")

    def test_github_projects_adapter_graphql_mutations_and_permissions(self):
        cfg = self._cfg("github_projects")
        mutations = []

        def fake_runner(query, variables):
            if "repositoryOwner(" in query:
                return {
                    "data": {
                        "repositoryOwner": {
                            "projectV2": {
                                "id": "PVT_1",
                                "field": {
                                    "id": "FLD_1",
                                    "options": [
                                        {"id": "OPT_TODO", "name": "Backlog"},
                                        {"id": "OPT_PROG", "name": "Active"},
                                        {"id": "OPT_DONE", "name": "Shipped"},
                                    ],
                                },
                            }
                        }
                    }
                }
            if "items(first:100" in query:
                return {"data": {"node": {"items": {"pageInfo": {"hasNextPage": False}, "nodes": []}}}}
            if "issue(number:$number)" in query:
                return {"data": {"repository": {"issue": {"id": "ISSUE_16"}}}}
            if "addProjectV2ItemById" in query:
                mutations.append(("add", variables))
                return {"data": {"addProjectV2ItemById": {"item": {"id": "ITEM_16"}}}}
            if "updateProjectV2ItemFieldValue" in query:
                mutations.append(("update", variables))
                return {"data": {"updateProjectV2ItemFieldValue": {"projectV2Item": {"id": "ITEM_16"}}}}
            raise AssertionError(f"Unexpected query: {query}")

        adapter = GitHubProjectsBoardAdapter(cfg["project"], repo="org/repo", runner=fake_runner)
        res = sync_board_status(cfg, 16, "in_progress", actor="agent-1", adapter=adapter, apply=True)
        self.assertEqual(res["status"], "SYNCED")
        self.assertTrue(res["mutated"])
        self.assertEqual(len(mutations), 2)
        self.assertEqual(mutations[1][1]["optionId"], "OPT_PROG")

        # Permission error from GraphQL returns PERMISSION_DENIED with incomplete=True
        denied_adapter = GitHubProjectsBoardAdapter(
            cfg["project"],
            repo="org/repo",
            runner=lambda _q, _v: {"errors": [{"message": "Resource not accessible (insufficient scope)"}]},
        )
        denied = sync_board_status(cfg, 16, "in_progress", actor="agent-1", adapter=denied_adapter, apply=True)
        self.assertEqual(denied["status"], "PERMISSION_DENIED")
        self.assertTrue(denied["incomplete"])
