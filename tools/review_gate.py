"""Enforceable independent design review, implementation review, re-review, and verification loops."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

from tools.review_packet import collect_git_snapshot

REVIEW_KINDS = ("design", "implementation", "re-review")
DISPOSITIONS = ("approved", "changes_requested", "insufficient_evidence")
REVIEWER_KINDS = ("independent_agent", "human", "self")
SEVERITIES = ("blocker", "major", "minor", "note")
BLOCKING_SEVERITIES = frozenset({"blocker", "major"})


def _canonical_digest(obj):
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def validate_review_result(result):
    """Validate review result structure and reject fabricated/empty or contradictory approvals."""
    errors = []
    if not isinstance(result, dict) or not result:
        return {"valid": False, "errors": ["Review result must be a non-empty JSON object."]}
    if result.get("version") != 1:
        errors.append("version must be 1.")
    if result.get("review_kind") not in REVIEW_KINDS:
        errors.append("review_kind must be 'design', 'implementation', or 're-review'.")
    if result.get("reviewer_status") == "unavailable":
        return {"valid": len(errors) == 0, "errors": errors}

    disp = result.get("disposition")
    if disp not in DISPOSITIONS:
        errors.append("disposition must be 'approved', 'changes_requested', or 'insufficient_evidence'.")

    reviewer = result.get("reviewer")
    if not isinstance(reviewer, dict):
        errors.append("reviewer must be an object.")
    else:
        for req in ("id", "context_id"):
            if not isinstance(reviewer.get(req), str) or not reviewer[req].strip():
                errors.append(f"reviewer.{req} must be a non-empty string.")
        if reviewer.get("kind") not in REVIEWER_KINDS:
            errors.append("reviewer.kind must be 'independent_agent', 'human', or 'self'.")
        if type(reviewer.get("read_only")) is not bool:
            errors.append("reviewer.read_only must be a boolean.")
        caps = reviewer.get("capabilities")
        if not isinstance(caps, list) or not caps or not all(isinstance(c, str) and c.strip() for c in caps):
            errors.append("reviewer.capabilities must be a non-empty list of strings.")

    binding = result.get("binding")
    if not isinstance(binding, dict) or not isinstance(binding.get("base_sha"), str) or not binding["base_sha"].strip():
        errors.append("binding.base_sha must be a non-empty string.")

    if type(result.get("read_only_verified")) is not bool:
        errors.append("read_only_verified must be a boolean.")

    findings = result.get("findings")
    if not isinstance(findings, list):
        errors.append("findings must be a list.")
    else:
        for idx, item in enumerate(findings):
            if not isinstance(item, dict):
                errors.append(f"findings[{idx}] must be an object.")
                continue
            for req in ("id", "fingerprint", "path", "evidence", "trigger", "required_action"):
                if not isinstance(item.get(req), str) or not item[req].strip():
                    errors.append(f"findings[{idx}].{req} must be a non-empty string.")
            if item.get("severity") not in SEVERITIES:
                errors.append(f"findings[{idx}].severity is invalid.")
            if item.get("status") not in ("open", "resolved"):
                errors.append(f"findings[{idx}].status must be 'open' or 'resolved'.")

        if disp == "approved":
            open_blocking = [
                f["id"]
                for f in findings
                if isinstance(f, dict) and f.get("status") == "open" and f.get("severity") in BLOCKING_SEVERITIES
            ]
            if open_blocking:
                errors.append("Cannot approve with open blocker/major findings: " + ", ".join(open_blocking))

    return {"valid": len(errors) == 0, "errors": errors}


def evaluate_review_gate(
    result,
    packet,
    author_id=None,
    author_context=None,
    designer_id=None,
    designer_context=None,
    prior_results=None,
    expected_thread_id=None,
):
    """Evaluate whether a review result satisfies independent gate and freshness bindings."""
    val = validate_review_result(result)
    if not val["valid"]:
        return {"status": "BLOCKED", "reason": "invalid_review_result", "errors": val["errors"], "passed": False}

    if result.get("reviewer_status") == "unavailable":
        return {"status": "STOPPED", "reason": "reviewer_unavailable", "passed": False}

    reviewer = result["reviewer"]
    if reviewer["kind"] == "self":
        return {"status": "BLOCKED", "reason": "self_review_not_independent", "passed": False}
    if not reviewer["read_only"] or not result["read_only_verified"]:
        return {"status": "BLOCKED", "reason": "read_only_not_verified", "passed": False}

    kind = result["review_kind"]
    if packet.get("kind") and packet["kind"] != kind:
        return {
            "status": "BLOCKED",
            "reason": "review_kind_mismatch",
            "expected": packet["kind"],
            "actual": kind,
            "passed": False,
        }

    # Independence from author/designer on first implementation review
    if kind == "implementation":
        if author_id and reviewer["id"] == author_id:
            return {"status": "BLOCKED", "reason": "reviewer_same_as_author", "passed": False}
        if author_context and reviewer["context_id"] == author_context:
            return {"status": "BLOCKED", "reason": "reviewer_context_same_as_author", "passed": False}
        if designer_id and reviewer["id"] == designer_id:
            return {"status": "BLOCKED", "reason": "reviewer_same_as_designer", "passed": False}
        if designer_context and reviewer["context_id"] == designer_context:
            return {"status": "BLOCKED", "reason": "reviewer_context_same_as_designer", "passed": False}

    if kind == "re-review" and expected_thread_id:
        if result.get("thread_id") != expected_thread_id:
            return {
                "status": "BLOCKED",
                "reason": "thread_id_mismatch",
                "expected": expected_thread_id,
                "actual": result.get("thread_id"),
                "passed": False,
            }

    binding = result["binding"]
    if binding.get("base_sha") != packet.get("base_sha"):
        return {"status": "BLOCKED", "reason": "stale_base_sha", "passed": False}

    if kind == "design":
        expected_plan = packet.get("plan_sha256") or packet.get("candidate_digest")
        if binding.get("plan_digest") != expected_plan:
            return {"status": "BLOCKED", "reason": "stale_plan_digest", "passed": False}
    else:
        for key in ("candidate_digest", "packet_digest", "checks_digest"):
            if binding.get(key) != packet.get(key):
                return {"status": "BLOCKED", "reason": f"stale_{key}", "passed": False}

    # Stall detection on repeated unresolved blocker/major findings
    open_blocking_fps = {
        f["fingerprint"]
        for f in result["findings"]
        if f["status"] == "open" and f["severity"] in BLOCKING_SEVERITIES
    }
    if prior_results and open_blocking_fps:
        prior_fps = set()
        for prev in prior_results:
            for pf in prev.get("findings", []):
                if pf.get("status") == "open" and pf.get("severity") in BLOCKING_SEVERITIES:
                    prior_fps.add(pf.get("fingerprint"))
        stalled = sorted(open_blocking_fps & prior_fps)
        if stalled:
            return {
                "status": "ESCALATE_STALLED_FINDING",
                "reason": "repeated_unresolved_finding",
                "stalled_fingerprints": stalled,
                "passed": False,
            }

    if open_blocking_fps or result["disposition"] != "approved":
        return {
            "status": "CHANGES_REQUESTED" if result["disposition"] == "changes_requested" else "BLOCKED",
            "reason": f"disposition_{result['disposition']}",
            "open_blocking_count": len(open_blocking_fps),
            "passed": False,
        }

    return {
        "status": "APPROVED",
        "review_kind": kind,
        "reviewer_id": reviewer["id"],
        "candidate_digest": binding.get("candidate_digest") or binding.get("plan_digest"),
        "passed": True,
    }


def capture_checkout_fingerprint(repo_root):
    """Capture a read-only fingerprint of HEAD, git status, and diff to verify reviewer non-mutation."""
    root = Path(repo_root).resolve(strict=True)
    head = subprocess.run(
        ["git", "rev-parse", "--verify", "HEAD"],
        cwd=str(root), capture_output=True, encoding="utf-8", errors="replace", timeout=10,
    ).stdout.strip()
    status = subprocess.run(
        ["git", "status", "--porcelain"],
        cwd=str(root), capture_output=True, encoding="utf-8", errors="replace", timeout=10,
    ).stdout
    diff = subprocess.run(
        ["git", "diff", "--no-ext-diff", "HEAD"],
        cwd=str(root), capture_output=True, encoding="utf-8", errors="replace", timeout=10,
    ).stdout
    return {
        "head": head,
        "status_sha256": hashlib.sha256(status.encode("utf-8")).hexdigest(),
        "diff_sha256": hashlib.sha256(diff.encode("utf-8")).hexdigest(),
    }


def verify_read_only_checkout(before, after):
    """Return True if a checkout fingerprint did not change during review."""
    return before == after


def run_verification_loop(repo_root, mode="full", modules=None, base_ref="main"):
    """Run affected-only or full unittest verification bound to the current candidate_digest."""
    root = Path(repo_root).resolve(strict=True)
    if mode not in ("affected", "full"):
        raise ValueError(f"Unsupported verification mode: {mode}")
    if mode == "affected":
        if not modules:
            raise ValueError("affected mode requires at least one test module.")
        cmd = [sys.executable, "-m", "unittest", *modules, "-v"]
    else:
        cmd = [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v"]

    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    proc = subprocess.run(cmd, cwd=str(root), env=env, capture_output=True, encoding="utf-8", errors="replace")
    snap = collect_git_snapshot(root, base_ref=base_ref)
    candidate_digest = _canonical_digest({
        "base_sha": snap["base_sha"],
        "head_sha": snap["head_sha"],
        "diff_sha256": snap["diff_sha256"],
        "untracked": [
            {"path": item["path"], "sha256": item["sha256"]}
            for item in snap["untracked_additions"]
        ],
    })
    return {
        "mode": mode,
        "status": "PASS" if proc.returncode == 0 else "FAIL",
        "exit_code": proc.returncode,
        "command": cmd,
        "candidate_digest": candidate_digest,
    }
