"""Automated branch, staging, PR, CI wait, authorized merge, and safe post-merge cleanup."""
from __future__ import annotations

import copy
import json
from pathlib import Path
import re
import subprocess

from tools.board import sync_board_status


def _git(repo_root, *args, check=True):
    proc = subprocess.run(
        ["git", *args],
        cwd=str(repo_root),
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    if check and proc.returncode != 0:
        raise ValueError(f"git {' '.join(args)} failed: {proc.stderr.strip()}")
    return proc


def check_git_preflight(repo_root, base_ref="main", remote="origin"):
    """Inspect current branch, base freshness, dirty files, worktrees, and local branches."""
    root = Path(repo_root).resolve(strict=True)
    branch = _git(root, "rev-parse", "--abbrev-ref", "HEAD").stdout.strip()
    head_sha = _git(root, "rev-parse", "--verify", "HEAD").stdout.strip()
    base_sha = _git(root, "rev-parse", "--verify", base_ref).stdout.strip()

    remote_ref = f"{remote}/{base_ref}"
    remote_check = _git(root, "rev-parse", "--verify", remote_ref, check=False)
    ahead = 0
    behind = 0
    if remote_check.returncode == 0:
        counts = _git(root, "rev-list", "--left-right", "--count", f"{base_ref}...{remote_ref}").stdout.strip()
        parts = counts.split()
        if len(parts) == 2:
            ahead, behind = int(parts[0]), int(parts[1])

    status_raw = _git(root, "status", "--porcelain").stdout
    dirty_files = [line[3:].strip().replace("\\", "/") for line in status_raw.splitlines() if line.strip()]

    wt_raw = _git(root, "worktree", "list", "--porcelain", check=False).stdout
    worktrees = []
    for line in wt_raw.splitlines():
        if line.startswith("worktree "):
            worktrees.append(line[len("worktree "):].strip())

    branches_raw = _git(root, "for-each-ref", "--format=%(refname:short)", "refs/heads").stdout
    branches = [b.strip() for b in branches_raw.splitlines() if b.strip()]

    return {
        "repo_root": str(root),
        "current_branch": branch,
        "head_sha": head_sha,
        "base_ref": base_ref,
        "base_sha": base_sha,
        "base_ahead": ahead,
        "base_behind": behind,
        "dirty_files": dirty_files,
        "clean": len(dirty_files) == 0,
        "worktrees": worktrees,
        "branches": branches,
    }


def create_scoped_branch(repo_root, issue_ids, slug, design_approved=False, base_ref="main"):
    """Create or switch to a scoped issue branch only after design approval."""
    if design_approved is not True:
        raise ValueError("Cannot create implementation branch before design review approval.")
    if not issue_ids:
        raise ValueError("At least one issue ID is required.")
    clean_slug = re.sub(r"[^a-z0-9-]+", "-", slug.lower()).strip("-") or "work"
    prefix = "-".join(str(i) for i in issue_ids)
    branch_name = f"feat/issue-{prefix}-{clean_slug}"
    root = Path(repo_root).resolve(strict=True)
    exists = _git(root, "rev-parse", "--verify", f"refs/heads/{branch_name}", check=False)
    if exists.returncode == 0:
        _git(root, "checkout", branch_name)
    else:
        _git(root, "checkout", "-b", branch_name, base_ref)
    return branch_name


def stage_intended_paths(repo_root, intended_paths):
    """Stage only intended paths and verify unrelated dirty files remain unstaged."""
    if not intended_paths:
        raise ValueError("intended_paths must be non-empty.")
    root = Path(repo_root).resolve(strict=True)
    norm_intended = {p.replace("\\", "/").lstrip("./") for p in intended_paths}
    _git(root, "add", "--", *sorted(norm_intended))
    staged_raw = _git(root, "diff", "--cached", "--name-only").stdout
    staged = {line.strip().replace("\\", "/") for line in staged_raw.splitlines() if line.strip()}
    unexpected = sorted(staged - norm_intended)
    if unexpected:
        raise ValueError(f"Unexpected paths staged: {unexpected}")
    status_raw = _git(root, "status", "--porcelain").stdout
    unstaged_dirty = [
        line[3:].strip().replace("\\", "/")
        for line in status_raw.splitlines()
        if line.strip() and line[3:].strip().replace("\\", "/") not in norm_intended
    ]
    return {"staged": sorted(staged), "preserved_unstaged": unstaged_dirty}


def render_pr_body(issue_ids, acceptance_evidence, check_results, review_disposition, gaps=None):
    """Render a PR body with closing links for every issue, evidence, checks, and gaps."""
    lines = [f"Closes #{int(i)}" for i in issue_ids]
    lines.append("")
    lines.append("## Acceptance evidence")
    for item in acceptance_evidence:
        lines.append(f"- {item}")
    lines.append("")
    lines.append("## Verification checks")
    lines.append(f"- Status: `{check_results.get('status', 'MISSING')}`")
    if check_results.get("command"):
        lines.append(f"- Command: `{' '.join(check_results['command'])}`")
    lines.append("")
    lines.append("## Independent review")
    lines.append(f"- Disposition: `{review_disposition}`")
    lines.append("")
    lines.append("## Known gaps")
    if gaps:
        for gap in gaps:
            lines.append(f"- {gap}")
    else:
        lines.append("- None")
    return "\n".join(lines) + "\n"


def prepare_or_open_pr(tracker_adapter, branch, base_ref, head_sha, title, body, apply=False):
    """Prepare PR payload or reuse/open a PR without duplicating."""
    payload = {
        "branch": branch,
        "base_ref": base_ref,
        "head_sha": head_sha,
        "title": title,
        "body": body,
    }
    if not apply:
        return {"status": "PREVIEW", "mutated": False, "payload": payload}

    existing = tracker_adapter.find_open_pr(branch)
    if existing:
        if existing["head_sha"] != head_sha:
            raise ValueError(
                f"HEAD_SHA_MISMATCH: existing PR #{existing['number']} head {existing['head_sha']} != {head_sha}"
            )
        return {
            "status": "REUSED",
            "mutated": False,
            "reused": True,
            "number": existing["number"],
            "url": existing.get("url", ""),
            "head_sha": existing["head_sha"],
        }

    created = tracker_adapter.create_pr(branch=branch, base_ref=base_ref, head_sha=head_sha, title=title, body=body)
    return {
        "status": "CREATED",
        "mutated": True,
        "reused": False,
        "number": created["number"],
        "url": created.get("url", ""),
        "head_sha": created["head_sha"],
    }


def wait_for_required_ci(ci_reader, pr_number, expected_head_sha, required_checks=None, max_polls=5):
    """Poll required CI checks on expected_head_sha, handling delayed registration and failures."""
    req = set(required_checks or [])
    last_snapshot = None
    for attempt in range(1, max_polls + 1):
        snap = ci_reader(pr_number, attempt)
        last_snapshot = snap
        if snap.get("head_sha") != expected_head_sha:
            return {
                "status": "HEAD_SHA_MISMATCH",
                "head_sha": snap.get("head_sha"),
                "expected_head_sha": expected_head_sha,
                "next_stage": "fix_reverify",
            }
        checks = snap.get("checks") or []
        if not checks:
            continue
        by_name = {c["name"]: c["status"].upper() for c in checks}
        if req and not req.issubset(by_name.keys()):
            missing = sorted(req - set(by_name.keys()))
            if attempt < max_polls:
                continue
            return {
                "status": "MISSING_REQUIRED_CHECKS",
                "head_sha": expected_head_sha,
                "missing": missing,
                "next_stage": "fix_reverify",
            }
        relevant = [by_name[name] for name in (req or by_name.keys())]
        if any(s in ("CANCELLED", "CANCELED") for s in relevant):
            return {"status": "CANCELLED", "head_sha": expected_head_sha, "next_stage": "fix_reverify"}
        if any(s in ("TIMED_OUT", "TIMEOUT") for s in relevant):
            return {"status": "TIMED_OUT", "head_sha": expected_head_sha, "next_stage": "fix_reverify"}
        if any(s in ("FAIL", "FAILURE", "ERROR") for s in relevant):
            return {"status": "FAIL", "head_sha": expected_head_sha, "next_stage": "fix_reverify"}
        if all(s in ("PASS", "SUCCESS", "NEUTRAL", "SKIPPED") for s in relevant):
            return {"status": "PASS", "head_sha": expected_head_sha, "polls": attempt}

    return {
        "status": "PENDING",
        "head_sha": expected_head_sha,
        "detail": last_snapshot,
        "next_stage": "pr_ci_merge",
    }


def execute_authorized_merge(
    tracker_adapter,
    pr_number,
    expected_head_sha,
    review_approval,
    ci_result,
    authorization,
    issue_ids,
    board_config=None,
    board_adapter=None,
    actor="agent",
):
    """Merge an authorized, reviewed, CI-passing PR, confirm closure, and sync board Done."""
    if authorization != "merge":
        return {"status": "BLOCKED", "reason": "merge_authority_required", "merged": False}
    if not review_approval or not review_approval.get("passed"):
        return {"status": "BLOCKED", "reason": "review_approval_required", "merged": False}
    if review_approval.get("head_sha") and review_approval["head_sha"] != expected_head_sha:
        return {"status": "BLOCKED", "reason": "review_head_sha_mismatch", "merged": False}
    if not ci_result or ci_result.get("status") != "PASS":
        return {"status": "BLOCKED", "reason": f"ci_not_passing:{ci_result.get('status') if ci_result else 'MISSING'}", "merged": False}
    if ci_result.get("head_sha") != expected_head_sha:
        return {"status": "BLOCKED", "reason": "ci_head_sha_mismatch", "merged": False}

    tracker_adapter.merge_pr(pr_number, expected_head_sha)
    pr_state = tracker_adapter.get_pr(pr_number)
    if not pr_state or pr_state.get("state") != "MERGED":
        return {"status": "INCOMPLETE", "reason": "merge_not_confirmed", "merged": False}

    closed_all = True
    unclosed = []
    for iid in issue_ids:
        issue = tracker_adapter.get_issue(iid)
        if not issue or issue.get("state") != "CLOSED":
            closed_all = False
            unclosed.append(iid)
    if not closed_all:
        return {
            "status": "INCOMPLETE",
            "reason": "issues_not_closed",
            "unclosed_issues": unclosed,
            "merged": True,
        }

    board_status = "disabled"
    if board_config:
        b_res = sync_board_status(
            board_config,
            issue_id=issue_ids[0],
            target_state="done",
            actor=actor,
            adapter=board_adapter,
            merge_confirmed=True,
            issue_closed=True,
            apply=True,
        )
        board_status = b_res["status"]

    return {
        "status": "MERGED_AND_CLOSED",
        "merged": True,
        "merge_confirmed": True,
        "issues_closed": True,
        "pr_number": pr_number,
        "head_sha": expected_head_sha,
        "board_status": board_status,
    }


def safe_post_merge_cleanup(repo_root, base_ref, branch, owned_branches, remote="origin", apply=False):
    """Safely ff-sync base_ref and delete only clean, merged, owned branches."""
    root = Path(repo_root).resolve(strict=True)
    deleted = []
    skipped = []
    if not apply:
        return {
            "base_synced": False,
            "deleted_branches": deleted,
            "skipped": [{"target": branch, "reason": "preview_only"}],
        }

    dirty = _git(root, "status", "--porcelain").stdout.strip()
    if dirty:
        return {
            "base_synced": False,
            "deleted_branches": deleted,
            "skipped": [{"target": branch, "reason": "dirty_checkout"}],
        }

    _git(root, "checkout", base_ref)
    has_remote = _git(root, "remote", "get-url", remote, check=False).returncode == 0
    if has_remote:
        _git(root, "pull", "--ff-only", remote, base_ref)
    base_synced = True

    if branch not in set(owned_branches):
        skipped.append({"target": branch, "reason": "unowned_branch"})
        return {"base_synced": base_synced, "deleted_branches": deleted, "skipped": skipped}

    merged = _git(root, "merge-base", "--is-ancestor", branch, base_ref, check=False).returncode == 0
    if not merged:
        skipped.append({"target": branch, "reason": "not_merged"})
        return {"base_synced": base_synced, "deleted_branches": deleted, "skipped": skipped}

    _git(root, "branch", "-d", branch)
    deleted.append(branch)
    return {"base_synced": base_synced, "deleted_branches": deleted, "skipped": skipped}


class FakeDeliveryAdapter:
    """Isolated in-memory PR/issue tracker for testing delivery and retry invariants."""

    def __init__(self, issues=None, prs=None):
        self.issues = {int(k): copy.deepcopy(v) for k, v in (issues or {}).items()}
        self.prs = {int(k): copy.deepcopy(v) for k, v in (prs or {}).items()}
        self._next_pr = max(self.prs.keys(), default=0) + 1
        self.mutation_log = []

    def find_open_pr(self, branch):
        for num in sorted(self.prs):
            pr = self.prs[num]
            if pr.get("state") == "OPEN" and pr.get("branch") == branch:
                return copy.deepcopy(pr)
        return None

    def create_pr(self, branch, base_ref, head_sha, title, body):
        num = self._next_pr
        self._next_pr += 1
        pr = {
            "number": num,
            "url": f"https://example.invalid/pr/{num}",
            "branch": branch,
            "base_ref": base_ref,
            "head_sha": head_sha,
            "title": title,
            "body": body,
            "state": "OPEN",
        }
        self.prs[num] = pr
        self.mutation_log.append(("create_pr", num))
        return copy.deepcopy(pr)

    def merge_pr(self, pr_number, expected_head_sha):
        pr = self.prs[int(pr_number)]
        if pr["head_sha"] != expected_head_sha:
            raise ValueError("head_sha changed before merge")
        pr["state"] = "MERGED"
        self.mutation_log.append(("merge_pr", int(pr_number)))
        for match in re.findall(r"Closes #(\d+)", pr.get("body", "")):
            iid = int(match)
            if iid in self.issues:
                self.issues[iid]["state"] = "CLOSED"

    def get_pr(self, pr_number):
        pr = self.prs.get(int(pr_number))
        return copy.deepcopy(pr) if pr else None

    def get_issue(self, issue_id):
        issue = self.issues.get(int(issue_id))
        return copy.deepcopy(issue) if issue else None


class GitHubDeliveryAdapter:
    """Live GitHub CLI adapter for PR creation, CI inspection, merge, and closure checks."""

    def __init__(self, repo):
        self.repo = repo

    def _gh(self, args):
        proc = subprocess.run(["gh", *args], capture_output=True, encoding="utf-8", errors="replace", timeout=30)
        if proc.returncode != 0:
            raise RuntimeError(proc.stderr.strip() or f"gh failed: {args}")
        return proc.stdout

    def find_open_pr(self, branch):
        raw = self._gh([
            "pr", "list", "--repo", self.repo, "--head", branch, "--state", "open",
            "--json", "number,url,headRefOid,state",
        ])
        items = json.loads(raw)
        if not items:
            return None
        pr = items[0]
        return {"number": pr["number"], "url": pr["url"], "head_sha": pr["headRefOid"], "state": pr["state"]}

    def create_pr(self, branch, base_ref, head_sha, title, body):
        url = self._gh([
            "pr", "create", "--repo", self.repo, "--base", base_ref, "--head", branch,
            "--title", title, "--body", body,
        ]).strip()
        pr = json.loads(self._gh(["pr", "view", url, "--repo", self.repo, "--json", "number,url,headRefOid"]))
        return {"number": pr["number"], "url": pr["url"], "head_sha": pr["headRefOid"]}

    def merge_pr(self, pr_number, expected_head_sha):
        self._gh([
            "pr", "merge", str(pr_number), "--repo", self.repo, "--merge",
            "--match-head-commit", expected_head_sha, "--delete-branch",
        ])

    def get_pr(self, pr_number):
        return json.loads(self._gh(["pr", "view", str(pr_number), "--repo", self.repo, "--json", "number,state,url"]))

    def get_issue(self, issue_id):
        return json.loads(self._gh(["issue", "view", str(issue_id), "--repo", self.repo, "--json", "number,state"]))
