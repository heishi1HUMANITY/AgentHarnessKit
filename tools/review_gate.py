"""Enforceable independent design review, implementation review, re-review, and verification loops."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

from tools.review_packet import (
    FORBIDDEN_VERDICT_KEYS,
    collect_git_snapshot,
    verify_packet_freshness,
)

REVIEW_KINDS = ("design", "implementation", "re-review")
DISPOSITIONS = ("approved", "changes_requested", "insufficient_evidence")
REVIEWER_KINDS = ("independent_agent", "human", "self")
SEVERITIES = ("blocker", "major", "minor", "note")
BLOCKING_SEVERITIES = frozenset({"blocker", "major"})


def _is_nonempty_str(value):
    return isinstance(value, str) and bool(value.strip())


def _norm_str(value):
    return value.strip() if _is_nonempty_str(value) else None


def _norm_opt_identity(value, field_name):
    if value is None:
        return None
    if not _is_nonempty_str(value):
        raise ValueError(f"{field_name} must be a non-empty string when provided.")
    return value.strip()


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
    kind = result.get("review_kind")
    if kind not in REVIEW_KINDS:
        errors.append("review_kind must be 'design', 'implementation', or 're-review'.")
    if "reviewer_status" in result and result["reviewer_status"] not in ("available", "unavailable"):
        errors.append("reviewer_status must be 'available' or 'unavailable'.")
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
            if not _is_nonempty_str(reviewer.get(req)):
                errors.append(f"reviewer.{req} must be a non-empty string.")
        if reviewer.get("kind") not in REVIEWER_KINDS:
            errors.append("reviewer.kind must be 'independent_agent', 'human', or 'self'.")
        if type(reviewer.get("read_only")) is not bool:
            errors.append("reviewer.read_only must be a boolean.")
        caps = reviewer.get("capabilities")
        if not isinstance(caps, list) or not caps or not all(_is_nonempty_str(c) for c in caps):
            errors.append("reviewer.capabilities must be a non-empty list of strings.")

    binding = result.get("binding")
    if not isinstance(binding, dict):
        errors.append("binding must be an object.")
    else:
        if not _is_nonempty_str(binding.get("base_sha")):
            errors.append("binding.base_sha must be a non-empty string.")
        if kind == "design":
            if not _is_nonempty_str(binding.get("plan_digest")):
                errors.append("binding.plan_digest must be a non-empty string for design review.")
            if binding.get("packet_digest") is not None and not _is_nonempty_str(binding.get("packet_digest")):
                errors.append("binding.packet_digest must be a non-empty string or null.")
        elif kind in ("implementation", "re-review"):
            for key in ("candidate_digest", "packet_digest", "checks_digest"):
                if not _is_nonempty_str(binding.get(key)):
                    errors.append(f"binding.{key} must be a non-empty string for {kind} review.")

    if "thread_id" in result and result["thread_id"] is not None and not _is_nonempty_str(result["thread_id"]):
        errors.append("thread_id must be a non-empty string or null.")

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
                if not _is_nonempty_str(item.get(req)):
                    errors.append(f"findings[{idx}].{req} must be a non-empty string.")
            if item.get("severity") not in SEVERITIES:
                errors.append(f"findings[{idx}].severity is invalid.")
            if item.get("status") not in ("open", "resolved"):
                errors.append(f"findings[{idx}].status must be 'open' or 'resolved'.")

        if disp == "approved":
            open_blocking = [
                f["id"].strip() if _is_nonempty_str(f.get("id")) else "<missing-id>"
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
    expected_review_kind=None,
    expected_base_sha=None,
    expected_plan_digest=None,
    expected_candidate_digest=None,
    repo_root=None,
    base_ref=None,
    plan_text=None,
    checks=None,
    packet_freshness=None,
):
    """Evaluate whether a review result satisfies independent gate and freshness bindings."""
    if expected_review_kind is not None and expected_review_kind not in REVIEW_KINDS:
        raise ValueError(f"Unsupported expected_review_kind: {expected_review_kind}")
    if repo_root is None and (base_ref is not None or plan_text is not None or checks is not None):
        raise ValueError("base_ref, plan_text, and checks require repo_root for live packet freshness verification.")
    norm_author_id = _norm_opt_identity(author_id, "author_id")
    norm_author_ctx = _norm_opt_identity(author_context, "author_context")
    norm_designer_id = _norm_opt_identity(designer_id, "designer_id")
    norm_designer_ctx = _norm_opt_identity(designer_context, "designer_context")

    val = validate_review_result(result)
    if not val["valid"]:
        return {"status": "BLOCKED", "reason": "invalid_review_result", "errors": val["errors"], "passed": False}

    kind = result["review_kind"]
    if expected_review_kind is not None and kind != expected_review_kind:
        return {
            "status": "BLOCKED",
            "reason": "review_kind_mismatch",
            "expected": expected_review_kind,
            "actual": kind,
            "passed": False,
        }

    if result.get("reviewer_status") == "unavailable":
        if isinstance(packet, dict) and _is_nonempty_str(packet.get("kind")) and packet["kind"] != kind:
            return {
                "status": "BLOCKED",
                "reason": "review_kind_mismatch",
                "expected": packet["kind"],
                "actual": kind,
                "passed": False,
            }
        return {"status": "STOPPED", "reason": "reviewer_unavailable", "passed": False}

    if not isinstance(packet, dict) or not packet:
        return {
            "status": "BLOCKED",
            "reason": "invalid_review_packet",
            "errors": ["Review packet must be a non-empty JSON object."],
            "passed": False,
        }

    pkt_kind = packet.get("kind")
    if pkt_kind not in REVIEW_KINDS:
        return {
            "status": "BLOCKED",
            "reason": "invalid_review_packet",
            "errors": ["packet.kind must be 'design', 'implementation', or 're-review'."],
            "passed": False,
        }
    if pkt_kind != kind:
        return {
            "status": "BLOCKED",
            "reason": "review_kind_mismatch",
            "expected": pkt_kind,
            "actual": kind,
            "passed": False,
        }

    if kind in ("design", "implementation"):
        if "implementer_verdict_excluded" in packet and packet["implementer_verdict_excluded"] is not True:
            return {"status": "BLOCKED", "reason": "implementer_verdict_not_excluded", "passed": False}
        forbidden = sorted(FORBIDDEN_VERDICT_KEYS & set(packet.keys()))
        if forbidden:
            return {
                "status": "BLOCKED",
                "reason": "implementer_verdict_present",
                "fields": forbidden,
                "passed": False,
            }

    pkt_errors = []
    if not _is_nonempty_str(packet.get("base_sha")):
        pkt_errors.append("packet.base_sha must be a non-empty string.")
    if kind == "design":
        if not _is_nonempty_str(packet.get("plan_sha256")):
            pkt_errors.append("packet.plan_sha256 must be a non-empty string for design review.")
        if packet.get("packet_digest") is not None and not _is_nonempty_str(packet.get("packet_digest")):
            pkt_errors.append("packet.packet_digest must be a non-empty string or null.")
    else:
        for key in ("candidate_digest", "packet_digest", "checks_digest"):
            if not _is_nonempty_str(packet.get(key)):
                pkt_errors.append(f"packet.{key} must be a non-empty string for {kind} review.")
    if pkt_errors:
        return {"status": "BLOCKED", "reason": "invalid_review_packet", "errors": pkt_errors, "passed": False}

    reviewer = result["reviewer"]
    if reviewer["kind"] == "self":
        return {"status": "BLOCKED", "reason": "self_review_not_independent", "passed": False}
    if not reviewer["read_only"] or not result["read_only_verified"]:
        return {"status": "BLOCKED", "reason": "read_only_not_verified", "passed": False}

    # Independence from author/designer across design, implementation, and re-review
    rev_id = _norm_str(reviewer["id"])
    rev_ctx = _norm_str(reviewer["context_id"])
    if norm_author_id and rev_id == norm_author_id:
        return {"status": "BLOCKED", "reason": "reviewer_same_as_author", "passed": False}
    if norm_author_ctx and rev_ctx == norm_author_ctx:
        return {"status": "BLOCKED", "reason": "reviewer_context_same_as_author", "passed": False}
    if norm_designer_id and rev_id == norm_designer_id:
        return {"status": "BLOCKED", "reason": "reviewer_same_as_designer", "passed": False}
    if norm_designer_ctx and rev_ctx == norm_designer_ctx:
        return {"status": "BLOCKED", "reason": "reviewer_context_same_as_designer", "passed": False}

    if kind == "re-review" and expected_thread_id is not None:
        if not _is_nonempty_str(expected_thread_id) or _norm_str(result.get("thread_id")) != _norm_str(expected_thread_id):
            return {
                "status": "BLOCKED",
                "reason": "thread_id_mismatch",
                "expected": expected_thread_id,
                "actual": result.get("thread_id"),
                "passed": False,
            }

    binding = result["binding"]
    if binding["base_sha"] != packet["base_sha"]:
        return {"status": "BLOCKED", "reason": "stale_base_sha", "passed": False}
    if expected_base_sha is not None:
        if not _is_nonempty_str(expected_base_sha) or packet["base_sha"] != expected_base_sha:
            return {"status": "BLOCKED", "reason": "stale_base_sha", "passed": False}

    if kind == "design":
        if binding["plan_digest"] != packet["plan_sha256"]:
            return {"status": "BLOCKED", "reason": "stale_plan_digest", "passed": False}
        if expected_plan_digest is not None:
            if not _is_nonempty_str(expected_plan_digest) or packet["plan_sha256"] != expected_plan_digest:
                return {"status": "BLOCKED", "reason": "stale_plan_digest", "passed": False}
        if binding.get("packet_digest") is not None:
            if binding["packet_digest"] != packet.get("packet_digest"):
                return {"status": "BLOCKED", "reason": "stale_packet_digest", "passed": False}
    else:
        for key in ("candidate_digest", "packet_digest", "checks_digest"):
            if binding[key] != packet[key]:
                return {"status": "BLOCKED", "reason": f"stale_{key}", "passed": False}
        if expected_candidate_digest is not None:
            if not _is_nonempty_str(expected_candidate_digest) or packet["candidate_digest"] != expected_candidate_digest:
                return {"status": "BLOCKED", "reason": "stale_candidate_digest", "passed": False}

    if packet_freshness is not None:
        if not isinstance(packet_freshness, dict) or packet_freshness.get("fresh") is not True:
            reasons = list(packet_freshness.get("reasons", [])) if isinstance(packet_freshness, dict) else ["invalid packet_freshness"]
            return {"status": "BLOCKED", "reason": "stale_packet", "reasons": reasons, "passed": False}

    if repo_root is not None:
        freshness = verify_packet_freshness(
            packet,
            repo_root=repo_root,
            base_ref=base_ref,
            plan_text=plan_text,
            checks=checks,
        )
        if not freshness["fresh"]:
            return {"status": "BLOCKED", "reason": "stale_packet", "reasons": freshness["reasons"], "passed": False}

    # Stall detection on repeated unresolved blocker/major findings
    open_blocking_fps = {
        f["fingerprint"]
        for f in result["findings"]
        if f["status"] == "open" and f["severity"] in BLOCKING_SEVERITIES
    }
    if prior_results and open_blocking_fps:
        prior_fps = set()
        for prev in prior_results:
            if not isinstance(prev, dict):
                continue
            prev_findings = prev.get("findings")
            if not isinstance(prev_findings, list):
                continue
            for pf in prev_findings:
                if isinstance(pf, dict) and pf.get("status") == "open" and pf.get("severity") in BLOCKING_SEVERITIES:
                    fp = pf.get("fingerprint")
                    if _is_nonempty_str(fp):
                        prior_fps.add(fp)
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
        "reviewer_context": reviewer["context_id"],
        "candidate_digest": binding["plan_digest"] if kind == "design" else binding["candidate_digest"],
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
