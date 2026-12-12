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
    check_git_preflight,
    create_scoped_branch,
    execute_authorized_merge,
    prepare_or_open_pr,
    render_pr_body,
    safe_post_merge_cleanup,
    stage_intended_paths,
    wait_for_required_ci,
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

        # Denied merge without merge authority
        denied = execute_authorized_merge(
            tracker, opened["number"], head_sha, {"passed": True, "head_sha": head_sha}, ci,
            authorization="implement", issue_ids=[18],
        )
        self.assertEqual(denied["status"], "BLOCKED")

        # Authorized merge confirms closure and updates board Done
        board_cfg = {
            "version": 1,
            "mode": "github_projects",
            "project": {"owner": "org", "number": 1, "status_field": "Status", "status_mapping": {"todo": "Todo", "in_progress": "In Progress", "done": "Done"}},
        }
        board = InMemoryBoardAdapter(items={18: {"status": "in_progress", "owner": "agent-1"}})
        merged = execute_authorized_merge(
            tracker, opened["number"], head_sha, {"passed": True, "head_sha": head_sha}, ci,
            authorization="merge", issue_ids=[18], board_config=board_cfg, board_adapter=board, actor="agent-1",
        )
        self.assertEqual(merged["status"], "MERGED_AND_CLOSED")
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
        pre = json.loads(invoke_cli("deliver", "preflight", "--repo-root", KIT, "--base", "main").stdout)
        self.assertEqual(pre["base_ref"], "main")
        pr_body = invoke_cli("deliver", "pr-body", "--issue", "18", "--criteria", "AC1").stdout
        self.assertIn("Closes #18", pr_body)
