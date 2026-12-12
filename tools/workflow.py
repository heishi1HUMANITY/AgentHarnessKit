"""Machine-checkable nine-stage ticket-flow transition contract and resume logic."""
from __future__ import annotations

import hashlib
import json
import uuid

STAGES = (
    "select",
    "preflight",
    "design_review",
    "implement",
    "impl_review",
    "fix_reverify",
    "re_review",
    "pr_ci_merge",
    "reconcile_close",
)
MODES = ("next", "named", "resume", "plan_only")
AUTHORIZATIONS = ("register_only", "plan_only", "implement", "merge")
PROTECTED_BRANCHES = frozenset({"main", "master"})


def _canonical_sha256(obj):
    encoded = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def init_run(issues, mode="next", authorization="implement", delivery_mode="single", run_id=None):
    """Create a new nine-stage ticket-flow run state at 'init'."""
    if mode not in MODES:
        raise ValueError(f"Unsupported mode: {mode}")
    if authorization not in AUTHORIZATIONS:
        raise ValueError(f"Unsupported authorization: {authorization}")
    if delivery_mode not in ("single", "wave"):
        raise ValueError(f"Unsupported delivery_mode: {delivery_mode}")
    if not isinstance(issues, list) or not issues or not all(type(i) is int and i >= 1 for i in issues):
        raise ValueError("issues must be a non-empty list of positive integers")
    if delivery_mode == "single" and len(issues) != 1:
        raise ValueError("single delivery_mode requires exactly 1 issue")
    if delivery_mode == "wave" and not (2 <= len(issues) <= 4):
        raise ValueError("wave delivery_mode requires 2-4 issues")

    return {
        "version": 1,
        "run_id": run_id or str(uuid.uuid4()),
        "mode": mode,
        "authorization": authorization,
        "delivery_mode": delivery_mode,
        "issues": list(issues),
        "current_stage": "init",
        "status": "in_progress",
        "stop_reason": None,
        "next_action": "Run Stage 1 (select) to confirm eligibility.",
        "claim": None,
        "stages": {},
        "history": [],
    }


def _active_candidate_digest(state):
    fix = state["stages"].get("fix_reverify")
    if fix and fix.get("status") not in (None, "not_needed"):
        return fix.get("candidate_digest")
    impl = state["stages"].get("implement")
    return impl.get("candidate_digest") if impl else None


def _active_impl_approval(state):
    re_rev = state["stages"].get("re_review")
    if re_rev and re_rev.get("status") not in (None, "not_needed"):
        return re_rev
    return state["stages"].get("impl_review")


def _record_stop(state, stage, reason, next_action, detail=None):
    state["current_stage"] = stage
    state["status"] = "stopped"
    state["stop_reason"] = reason
    state["next_action"] = next_action
    state["history"].append({"stage": stage, "outcome": reason, "detail": detail or {}})
    return state


def advance_stage(state, target_stage, evidence=None):
    """Validate and apply a single stage transition according to the nine-stage contract."""
    if not isinstance(state, dict) or state.get("version") != 1:
        raise ValueError("Invalid workflow state")
    if target_stage not in STAGES:
        raise ValueError(f"Unknown stage: {target_stage}")
    ev = dict(evidence or {})
    cur = state["current_stage"]
    auth = state["authorization"]

    if cur == "completed":
        raise ValueError("Workflow is already completed.")

    # Stage 1: select
    if target_stage == "select":
        if cur != "init":
            raise ValueError(f"Cannot enter 'select' from '{cur}'.")
        if not ev.get("eligible"):
            raise ValueError("Stage 1 (select) requires eligible=True.")
        state["stages"]["select"] = {
            "status": "passed",
            "issues": list(state["issues"]),
            "delivery_mode": state["delivery_mode"],
            "eligible": True,
        }
        state["current_stage"] = "select"
        if auth == "register_only":
            return _record_stop(
                state,
                "select",
                "register_only_complete",
                "Authorization is register_only; obtain plan_only or implement authority to proceed.",
            )
        state["status"] = "in_progress"
        state["stop_reason"] = None
        state["next_action"] = "Proceed to Stage 2 (preflight)."
        state["history"].append({"stage": "select", "outcome": "passed", "detail": {}})
        return state

    # Stage 2: preflight
    if target_stage == "preflight":
        if auth == "register_only":
            raise ValueError("Authorization 'register_only' cannot enter Stage 2 (preflight).")
        if cur not in ("select", "design_review"):
            raise ValueError(f"Cannot enter 'preflight' from '{cur}'.")
        if cur == "design_review" and state["stages"].get("design_review", {}).get("verdict") != "changes_requested":
            raise ValueError("Can only return to 'preflight' from 'design_review' when changes_requested.")
        base_sha = ev.get("base_sha")
        criteria = ev.get("acceptance_criteria")
        baseline = ev.get("baseline_checks")
        plan = ev.get("verification_plan")
        if not isinstance(base_sha, str) or not base_sha.strip():
            raise ValueError("Stage 2 (preflight) requires non-empty base_sha.")
        if not isinstance(criteria, list) or not criteria:
            raise ValueError("Stage 2 (preflight) requires non-empty acceptance_criteria.")
        if not isinstance(baseline, dict) or not baseline:
            raise ValueError("Stage 2 (preflight) requires actual baseline_checks.")
        if not isinstance(plan, str) or not plan.strip():
            raise ValueError("Stage 2 (preflight) requires non-empty verification_plan.")
        plan_digest = ev.get("plan_digest") or _canonical_sha256({
            "issues": state["issues"],
            "base_sha": base_sha,
            "acceptance_criteria": criteria,
            "verification_plan": plan,
        })
        state["stages"]["preflight"] = {
            "status": "passed",
            "base_sha": base_sha,
            "acceptance_criteria": list(criteria),
            "baseline_checks": baseline,
            "verification_plan": plan,
            "plan_digest": plan_digest,
        }
        state["current_stage"] = "preflight"
        state["status"] = "in_progress"
        state["stop_reason"] = None
        state["next_action"] = "Proceed to Stage 3 (design_review) with an independent reviewer."
        state["history"].append({"stage": "preflight", "outcome": "passed", "detail": {"plan_digest": plan_digest}})
        return state

    # Stage 3: design_review
    if target_stage == "design_review":
        can_retry_unavailable = (
            cur == "design_review"
            and state["stages"].get("design_review", {}).get("status") == "unavailable"
        )
        if cur != "preflight" and not can_retry_unavailable:
            raise ValueError(f"Cannot enter 'design_review' from '{cur}'.")
        if ev.get("reviewer_status") == "unavailable":
            state["stages"]["design_review"] = {"status": "unavailable"}
            return _record_stop(
                state,
                "design_review",
                "reviewer_unavailable",
                "Independent design reviewer unavailable; resume Stage 3 when available.",
            )
        if ev.get("reviewer_type") != "independent":
            raise ValueError("Stage 3 (design_review) requires reviewer_type='independent'.")
        expected_plan_digest = state["stages"]["preflight"]["plan_digest"]
        if ev.get("plan_digest") != expected_plan_digest:
            raise ValueError("Stage 3 (design_review) plan_digest does not match Stage 2 preflight plan.")
        verdict = ev.get("verdict")
        if verdict not in ("approved", "changes_requested"):
            raise ValueError("Stage 3 (design_review) requires verdict 'approved' or 'changes_requested'.")
        state["stages"]["design_review"] = {
            "status": "passed" if verdict == "approved" else "changes_requested",
            "reviewer_type": "independent",
            "plan_digest": expected_plan_digest,
            "verdict": verdict,
        }
        state["current_stage"] = "design_review"
        if verdict == "changes_requested":
            state["status"] = "in_progress"
            state["stop_reason"] = None
            state["next_action"] = "Return to Stage 2 (preflight) to revise the plan."
            state["history"].append({"stage": "design_review", "outcome": "changes_requested", "detail": {}})
            return state
        if auth == "plan_only":
            return _record_stop(
                state,
                "design_review",
                "plan_only_complete",
                "Design approved under plan_only authorization; await implement authority for Stage 4.",
            )
        state["status"] = "in_progress"
        state["stop_reason"] = None
        state["next_action"] = "Proceed to Stage 4 (implement) on an isolated branch."
        state["history"].append({"stage": "design_review", "outcome": "approved", "detail": {}})
        return state

    # Stage 4: implement
    if target_stage == "implement":
        if auth not in ("implement", "merge"):
            raise ValueError(f"Authorization '{auth}' cannot enter Stage 4 (implement).")
        if cur != "design_review":
            raise ValueError(f"Cannot enter 'implement' from '{cur}' (Stage 3 design_review required).")
        dr = state["stages"].get("design_review", {})
        if dr.get("verdict") != "approved":
            raise ValueError("Stage 4 (implement) requires an approved Stage 3 design_review.")
        if dr.get("plan_digest") != state["stages"]["preflight"]["plan_digest"]:
            raise ValueError("Stage 3 design_review is stale relative to Stage 2 preflight plan.")
        if not ev.get("eligibility_rechecked"):
            raise ValueError("Stage 4 (implement) requires eligibility_rechecked=True before claiming.")
        branch = ev.get("branch")
        if not isinstance(branch, str) or not branch.strip() or branch.strip() in PROTECTED_BRANCHES:
            raise ValueError("Stage 4 (implement) requires an isolated non-default branch.")
        ext_owner = ev.get("existing_claim_owner")
        if ext_owner and ext_owner != state["run_id"]:
            raise ValueError(f"Issue already claimed by another owner: {ext_owner}")
        if state["claim"] is not None and state["claim"]["owner"] != state["run_id"]:
            raise ValueError(f"Claim owned by another run: {state['claim']['owner']}")
        candidate_digest = ev.get("candidate_digest")
        if not isinstance(candidate_digest, str) or not candidate_digest.strip():
            raise ValueError("Stage 4 (implement) requires candidate_digest.")
        verif = ev.get("verification")
        if not isinstance(verif, dict) or verif.get("status") != "PASS":
            raise ValueError("Stage 4 (implement) requires verification.status == 'PASS'.")
        if verif.get("candidate_digest") != candidate_digest:
            raise ValueError("Stage 4 (implement) verification is not bound to current candidate_digest.")

        state["claim"] = {"owner": state["run_id"], "branch": branch.strip(), "issues": list(state["issues"])}
        state["stages"]["implement"] = {
            "status": "passed",
            "branch": branch.strip(),
            "eligibility_rechecked": True,
            "candidate_digest": candidate_digest,
            "verification": verif,
        }
        state["current_stage"] = "implement"
        state["status"] = "in_progress"
        state["stop_reason"] = None
        state["next_action"] = "Proceed to Stage 5 (impl_review) with a fresh independent reviewer."
        state["history"].append({"stage": "implement", "outcome": "passed", "detail": {"branch": branch.strip()}})
        return state

    # Stage 5: impl_review
    if target_stage == "impl_review":
        can_retry_unavailable = (
            cur == "impl_review"
            and state["stages"].get("impl_review", {}).get("status") == "unavailable"
        )
        if cur != "implement" and not can_retry_unavailable:
            raise ValueError(f"Cannot enter 'impl_review' from '{cur}'.")
        if ev.get("reviewer_status") == "unavailable":
            state["stages"]["impl_review"] = {"status": "unavailable"}
            return _record_stop(
                state,
                "impl_review",
                "reviewer_unavailable",
                "Fresh independent implementation reviewer unavailable; resume Stage 5 when available.",
            )
        if ev.get("reviewer_type") != "independent":
            raise ValueError("Stage 5 (impl_review) requires reviewer_type='independent'.")
        author_ctx = ev.get("author_context")
        reviewer_ctx = ev.get("reviewer_context")
        if not isinstance(reviewer_ctx, str) or not reviewer_ctx.strip():
            raise ValueError("Stage 5 (impl_review) requires non-empty reviewer_context.")
        if author_ctx and reviewer_ctx == author_ctx:
            raise ValueError("Stage 5 (impl_review) reviewer_context must be independent from author_context.")
        if ev.get("implementer_verdict_excluded") is not True:
            raise ValueError("Stage 5 (impl_review) requires implementer_verdict_excluded=True.")
        expected_candidate = state["stages"]["implement"]["candidate_digest"]
        if ev.get("candidate_digest") != expected_candidate:
            raise ValueError("Stage 5 (impl_review) candidate_digest does not match Stage 4.")
        packet_digest = ev.get("packet_digest")
        if not isinstance(packet_digest, str) or not packet_digest.strip():
            raise ValueError("Stage 5 (impl_review) requires non-empty packet_digest.")
        verdict = ev.get("verdict")
        blocking = ev.get("blocking_findings", 0)
        if verdict not in ("approved", "changes_requested") or type(blocking) is not int or blocking < 0:
            raise ValueError("Stage 5 (impl_review) requires valid verdict and non-negative integer blocking_findings.")
        if verdict == "approved" and blocking > 0:
            raise ValueError("Cannot approve Stage 5 (impl_review) with blocking_findings > 0.")

        state["stages"]["impl_review"] = {
            "status": "approved" if verdict == "approved" else "changes_requested",
            "reviewer_type": "independent",
            "reviewer_context": reviewer_ctx,
            "packet_digest": packet_digest,
            "candidate_digest": expected_candidate,
            "verdict": verdict,
            "blocking_findings": blocking,
        }
        state["current_stage"] = "impl_review"
        state["status"] = "in_progress"
        state["stop_reason"] = None
        if verdict == "approved":
            state["stages"]["fix_reverify"] = {"status": "not_needed"}
            state["stages"]["re_review"] = {"status": "not_needed"}
            state["next_action"] = "Proceed to Stage 8 (pr_ci_merge)."
        else:
            state["next_action"] = "Proceed to Stage 6 (fix_reverify) to address findings."
        state["history"].append({"stage": "impl_review", "outcome": verdict, "detail": {"blocking": blocking}})
        return state

    # Stage 6: fix_reverify
    if target_stage == "fix_reverify":
        allowed_from_impl = (
            cur == "impl_review"
            and state["stages"].get("impl_review", {}).get("verdict") == "changes_requested"
        )
        allowed_from_re = (
            cur == "re_review"
            and state["stages"].get("re_review", {}).get("verdict") == "changes_requested"
        )
        allowed_from_ci = (
            cur == "pr_ci_merge"
            and state["stages"].get("pr_ci_merge", {}).get("ci_fix_required") is True
        )
        if not (allowed_from_impl or allowed_from_re or allowed_from_ci):
            raise ValueError(f"Cannot enter 'fix_reverify' from '{cur}'.")
        addressed = ev.get("addressed_findings")
        if not isinstance(addressed, list) or not addressed:
            raise ValueError("Stage 6 (fix_reverify) requires non-empty addressed_findings.")
        new_digest = ev.get("candidate_digest")
        if not isinstance(new_digest, str) or not new_digest.strip():
            raise ValueError("Stage 6 (fix_reverify) requires new candidate_digest.")
        verif = ev.get("verification")
        if not isinstance(verif, dict) or verif.get("status") != "PASS":
            raise ValueError("Stage 6 (fix_reverify) requires fresh verification.status == 'PASS'.")
        if verif.get("candidate_digest") != new_digest:
            raise ValueError("Stage 6 (fix_reverify) verification must match new candidate_digest.")

        state["stages"]["fix_reverify"] = {
            "status": "passed",
            "addressed_findings": list(addressed),
            "candidate_digest": new_digest,
            "verification": verif,
        }
        # Invalidate any prior re_review approval
        if "re_review" in state["stages"]:
            state["stages"]["re_review"] = {"status": "stale"}
        state["current_stage"] = "fix_reverify"
        state["status"] = "in_progress"
        state["stop_reason"] = None
        state["next_action"] = "Proceed to Stage 7 (re_review) for the updated candidate."
        state["history"].append({"stage": "fix_reverify", "outcome": "passed", "detail": {"candidate_digest": new_digest}})
        return state

    # Stage 7: re_review
    if target_stage == "re_review":
        can_retry_unavailable = (
            cur == "re_review"
            and state["stages"].get("re_review", {}).get("status") == "unavailable"
        )
        if cur != "fix_reverify" and not can_retry_unavailable:
            raise ValueError(f"Cannot enter 're_review' from '{cur}'.")
        if ev.get("reviewer_status") == "unavailable":
            state["stages"]["re_review"] = {"status": "unavailable"}
            return _record_stop(
                state,
                "re_review",
                "reviewer_unavailable",
                "Independent reviewer unavailable for Stage 7 (re_review); resume when available.",
            )
        if ev.get("reviewer_type") != "independent":
            raise ValueError("Stage 7 (re_review) requires reviewer_type='independent'.")
        expected_candidate = state["stages"]["fix_reverify"]["candidate_digest"]
        if ev.get("candidate_digest") != expected_candidate:
            raise ValueError("Stage 7 (re_review) candidate_digest does not match Stage 6.")
        packet_digest = ev.get("packet_digest")
        if not isinstance(packet_digest, str) or not packet_digest.strip():
            raise ValueError("Stage 7 (re_review) requires non-empty packet_digest.")
        verdict = ev.get("verdict")
        blocking = ev.get("blocking_findings", 0)
        if verdict not in ("approved", "changes_requested") or type(blocking) is not int or blocking < 0:
            raise ValueError("Stage 7 (re_review) requires valid verdict and non-negative integer blocking_findings.")
        if verdict == "approved" and blocking > 0:
            raise ValueError("Cannot approve Stage 7 (re_review) with blocking_findings > 0.")

        state["stages"]["re_review"] = {
            "status": "approved" if verdict == "approved" else "changes_requested",
            "reviewer_type": "independent",
            "packet_digest": packet_digest,
            "candidate_digest": expected_candidate,
            "verdict": verdict,
            "blocking_findings": blocking,
        }
        state["current_stage"] = "re_review"
        state["status"] = "in_progress"
        state["stop_reason"] = None
        state["next_action"] = (
            "Proceed to Stage 8 (pr_ci_merge)."
            if verdict == "approved"
            else "Return to Stage 6 (fix_reverify) to address remaining findings."
        )
        state["history"].append({"stage": "re_review", "outcome": verdict, "detail": {"blocking": blocking}})
        return state

    # Stage 8: pr_ci_merge
    if target_stage == "pr_ci_merge":
        can_confirm_merge = (
            cur == "pr_ci_merge"
            and state["stages"].get("pr_ci_merge", {}).get("status") == "ready_to_merge"
        )
        if cur not in ("impl_review", "re_review") and not can_confirm_merge:
            raise ValueError(f"Cannot enter 'pr_ci_merge' from '{cur}' (independent review required).")
        approval = _active_impl_approval(state)
        active_digest = _active_candidate_digest(state)
        if not approval or approval.get("verdict") != "approved" or approval.get("blocking_findings", 0) != 0:
            raise ValueError("Stage 8 (pr_ci_merge) requires an approved independent implementation review.")
        if approval.get("candidate_digest") != active_digest:
            raise ValueError("Implementation review is stale relative to current candidate_digest.")
        if ev.get("candidate_digest") and ev.get("candidate_digest") != approval.get("candidate_digest"):
            raise ValueError("Candidate changed after review; re-review required before merge.")

        pr_number = ev.get("pr_number")
        head_sha = ev.get("head_sha")
        if type(pr_number) is not int or pr_number < 1:
            raise ValueError("Stage 8 (pr_ci_merge) requires positive integer pr_number.")
        if not isinstance(head_sha, str) or not head_sha.strip():
            raise ValueError("Stage 8 (pr_ci_merge) requires non-empty head_sha.")

        if ev.get("ci_fix_required"):
            state["stages"]["pr_ci_merge"] = {
                "status": "ci_failed",
                "pr_number": pr_number,
                "head_sha": head_sha,
                "ci_status": ev.get("ci_status", "FAIL"),
                "ci_fix_required": True,
                "merged": False,
            }
            state["current_stage"] = "pr_ci_merge"
            state["status"] = "in_progress"
            state["stop_reason"] = None
            state["next_action"] = "CI failed; return to Stage 6 (fix_reverify) and Stage 7 (re_review)."
            state["history"].append({"stage": "pr_ci_merge", "outcome": "ci_failed", "detail": {"pr": pr_number}})
            return state

        ci_required = ev.get("ci_required", True)
        ci_status = ev.get("ci_status")
        ci_head_sha = ev.get("ci_head_sha")
        if ci_required:
            if ci_status != "PASS":
                raise ValueError(f"Required CI must pass before merge (got ci_status={ci_status!r}).")
            if ci_head_sha != head_sha:
                raise ValueError("Required CI head SHA does not match PR head_sha.")

        merged = bool(ev.get("merged", False))
        if merged and auth != "merge":
            raise ValueError("Cannot merge PR without 'merge' authorization.")

        state["stages"]["pr_ci_merge"] = {
            "status": "merged" if merged else "ready_to_merge",
            "pr_number": pr_number,
            "head_sha": head_sha,
            "ci_required": bool(ci_required),
            "ci_status": ci_status,
            "ci_head_sha": ci_head_sha,
            "merged": merged,
            "ci_fix_required": False,
        }
        state["current_stage"] = "pr_ci_merge"
        if not merged:
            reason = "awaiting_merge_authority" if auth != "merge" else "awaiting_merge_confirmation"
            return _record_stop(
                state,
                "pr_ci_merge",
                reason,
                "PR and required CI passed; obtain merge authorization and confirm merge before Stage 9.",
                detail={"pr_number": pr_number},
            )
        state["status"] = "in_progress"
        state["stop_reason"] = None
        state["next_action"] = "Proceed to Stage 9 (reconcile_close)."
        state["history"].append({"stage": "pr_ci_merge", "outcome": "merged", "detail": {"pr_number": pr_number}})
        return state

    # Stage 9: reconcile_close
    if target_stage == "reconcile_close":
        if cur != "pr_ci_merge":
            raise ValueError(f"Cannot enter 'reconcile_close' from '{cur}'.")
        if auth != "merge" or not state["stages"].get("pr_ci_merge", {}).get("merged"):
            raise ValueError("Stage 9 (reconcile_close) requires confirmed merge under 'merge' authorization.")
        for flag in ("merge_confirmed", "issues_closed", "base_synced"):
            if ev.get(flag) is not True:
                raise ValueError(f"Stage 9 (reconcile_close) requires {flag}=True.")
        cleanup_status = ev.get("cleanup_status")
        board_status = ev.get("board_status")
        next_ready = ev.get("next_ready")
        if not isinstance(cleanup_status, str) or not cleanup_status.strip():
            raise ValueError("Stage 9 (reconcile_close) requires non-empty cleanup_status.")
        if not isinstance(board_status, str) or not board_status.strip():
            raise ValueError("Stage 9 (reconcile_close) requires non-empty board_status.")
        if not isinstance(next_ready, list):
            raise ValueError("Stage 9 (reconcile_close) requires next_ready list.")

        state["stages"]["reconcile_close"] = {
            "status": "passed",
            "merge_confirmed": True,
            "issues_closed": True,
            "base_synced": True,
            "cleanup_status": cleanup_status,
            "board_status": board_status,
            "next_ready": list(next_ready),
        }
        state["current_stage"] = "completed"
        state["status"] = "completed"
        state["stop_reason"] = None
        state["next_action"] = "Delivery complete. Report summary and next ready issues."
        state["history"].append({"stage": "reconcile_close", "outcome": "completed", "detail": {}})
        return state

    raise ValueError(f"Unhandled transition to {target_stage}")


def validate_run_state(state):
    """Validate structural invariants of a persisted workflow state."""
    errors = []
    if not isinstance(state, dict):
        return {"valid": False, "errors": ["State must be a JSON object"]}
    if state.get("version") != 1:
        errors.append("version must be 1")
    if state.get("mode") not in MODES:
        errors.append("invalid mode")
    if state.get("authorization") not in AUTHORIZATIONS:
        errors.append("invalid authorization")
    if state.get("current_stage") not in ("init", *STAGES, "completed"):
        errors.append("invalid current_stage")
    stages = state.get("stages", {})
    if "implement" in stages:
        dr = stages.get("design_review", {})
        if dr.get("verdict") != "approved":
            errors.append("implement stage present without approved design_review")
    if "pr_ci_merge" in stages and stages["pr_ci_merge"].get("merged"):
        if state.get("authorization") != "merge":
            errors.append("merged state present without merge authorization")
        re_rev = stages.get("re_review")
        impl_rev = stages.get("impl_review", {})
        active = re_rev if re_rev and re_rev.get("status") not in (None, "not_needed") else impl_rev
        if active.get("verdict") != "approved":
            errors.append("merged state present without approved implementation review")
    return {"valid": len(errors) == 0, "errors": errors}


def resume_run(state, owner=None):
    """Inspect an interrupted run and determine safe resume action without double-claiming."""
    validation = validate_run_state(state)
    if not validation["valid"]:
        raise ValueError("Cannot resume invalid state: " + "; ".join(validation["errors"]))

    claim = state.get("claim")
    expected_owner = owner or state["run_id"]
    if claim is not None:
        if claim["owner"] != expected_owner:
            return {
                "status": "BLOCKED",
                "reason": "claim_conflict",
                "resume_stage": state["current_stage"],
                "claim_action": "conflict",
                "claim": claim,
                "next_action": f"Claim is held by '{claim['owner']}'; do not double-claim.",
            }
        claim_action = "reused"
    else:
        claim_action = "none"

    cur = state["current_stage"]
    if cur == "completed":
        return {
            "status": "COMPLETED",
            "resume_stage": "completed",
            "claim_action": claim_action,
            "claim": claim,
            "next_action": "Run already completed.",
        }

    return {
        "status": "RESUMABLE",
        "resume_stage": cur,
        "run_status": state["status"],
        "stop_reason": state.get("stop_reason"),
        "claim_action": claim_action,
        "claim": claim,
        "next_action": state.get("next_action", f"Continue from {cur}."),
    }
