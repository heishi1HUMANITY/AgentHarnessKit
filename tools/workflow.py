"""Machine-checkable nine-stage ticket-flow transition contract and resume logic."""
from __future__ import annotations

import copy
import hashlib
import json
import uuid

from tools.review_gate import (
    BLOCKING_SEVERITIES,
    bind_review_approval_to_head,
    evaluate_review_gate,
    validate_delivery_review_binding,
    validate_delivery_verification,
)
from tools.review_packet import FORBIDDEN_VERDICT_KEYS
from tools.workflow_config import is_protected_branch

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
IDENTITY_KEYS = ("designer_id", "designer_context", "author_id", "author_context")
STAGE_REVIEW_KINDS = {
    "design_review": "design",
    "impl_review": "implementation",
    "re_review": "re-review",
}


def _canonical_sha256(obj):
    encoded = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _is_nonempty_str(value):
    return isinstance(value, str) and bool(value.strip())


def _norm_opt_identity(value, field_name):
    if value is None:
        return None
    if not _is_nonempty_str(value):
        raise ValueError(f"{field_name} must be a non-empty string when provided.")
    return value.strip()


def _extract_identities(state):
    raw = state.get("identities")
    if raw is None:
        identities = {k: None for k in IDENTITY_KEYS}
    elif not isinstance(raw, dict):
        raise ValueError("state.identities must be an object.")
    else:
        unknown = sorted(set(raw.keys()) - set(IDENTITY_KEYS))
        if unknown:
            raise ValueError("Unknown state.identities field(s): " + ", ".join(unknown))
        identities = {k: _norm_opt_identity(raw.get(k), f"identities.{k}") for k in IDENTITY_KEYS}

    stages = state.get("stages")
    if isinstance(stages, dict):
        stage_bindings = (
            ("preflight", ("designer_id", "designer_context")),
            ("implement", ("author_id", "author_context")),
        )
        for stage_name, keys in stage_bindings:
            rec = stages.get(stage_name)
            if not isinstance(rec, dict):
                continue
            for key in keys:
                if key in rec and rec[key] is not None:
                    stage_val = _norm_opt_identity(rec[key], f"stages.{stage_name}.{key}")
                    if identities[key] is None:
                        raise ValueError(
                            f"state.identities.{key} is missing while stages.{stage_name}.{key} is {stage_val!r}."
                        )
                    if identities[key] != stage_val:
                        raise ValueError(
                            f"state.identities.{key} ({identities[key]!r}) conflicts with "
                            f"stages.{stage_name}.{key} ({stage_val!r})."
                        )
    return identities


def _merge_identities(state, ev, allowed_keys):
    """Merge identity fields into a fresh copy without mutating state in place."""
    merged = _extract_identities(state)
    for key in allowed_keys:
        if key in ev and ev[key] is not None:
            val = _norm_opt_identity(ev[key], key)
            if merged[key] is not None and merged[key] != val:
                raise ValueError(f"Cannot override recorded {key} ({merged[key]!r}) with {val!r}.")
            merged[key] = val
    return merged


def _persistable_packet_evidence(packet):
    """Extract auditable review-packet metadata and bindings for reload re-evaluation."""
    keep = (
        "version",
        "kind",
        "issue_ids",
        "work_refs",
        "base_ref",
        "base_sha",
        "head_sha",
        "working_tree_dirty",
        "candidate_tree_digest",
        "plan_sha256",
        "candidate_digest",
        "packet_digest",
        "checks_digest",
        "implementer_verdict_excluded",
    )
    out = {k: copy.deepcopy(packet[k]) for k in keep if k in packet}
    if "checks" in packet:
        pkt_checks = packet["checks"]
        if isinstance(pkt_checks, dict) and "status" in pkt_checks:
            out["checks"] = {"status": copy.deepcopy(pkt_checks["status"])}
        else:
            out["checks"] = copy.deepcopy(pkt_checks)
    for k in FORBIDDEN_VERDICT_KEYS:
        if k in packet:
            out[k] = copy.deepcopy(packet[k])
    return out


def _dedupe_dicts(items):
    out = []
    for item in items:
        if not any(existing == item for existing in out):
            out.append(copy.deepcopy(item))
    return out


def _open_blocking_count(result):
    findings = result.get("findings")
    if not isinstance(findings, list):
        return 0
    return sum(
        1
        for f in findings
        if isinstance(f, dict) and f.get("status") == "open" and f.get("severity") in BLOCKING_SEVERITIES
    )


def _format_gate_error(stage_name, gate):
    parts = [f"Stage '{stage_name}' review gate rejected ({gate.get('status')}: {gate.get('reason')})"]
    if gate.get("errors"):
        parts.append("; ".join(str(e) for e in gate["errors"]))
    if gate.get("reasons"):
        parts.append("; ".join(str(r) for r in gate["reasons"]))
    if gate.get("stalled_fingerprints"):
        parts.append("stalled=" + ", ".join(gate["stalled_fingerprints"]))
    if gate.get("expected") is not None or gate.get("actual") is not None:
        parts.append(f"expected={gate.get('expected')!r}, actual={gate.get('actual')!r}")
    return ": ".join(parts)


def init_run(
    issues,
    mode="next",
    authorization="implement",
    delivery_mode="single",
    run_id=None,
    designer_id=None,
    designer_context=None,
    author_id=None,
    author_context=None,
    protected_patterns=None,
):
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

    norm_patterns = None
    if protected_patterns is not None:
        if not isinstance(protected_patterns, (list, tuple)) or not protected_patterns or not all(
            _is_nonempty_str(p) for p in protected_patterns
        ):
            raise ValueError("protected_patterns must be a non-empty list of non-empty strings.")
        norm_patterns = [p.strip() for p in protected_patterns]

    identities = {
        "designer_id": _norm_opt_identity(designer_id, "designer_id"),
        "designer_context": _norm_opt_identity(designer_context, "designer_context"),
        "author_id": _norm_opt_identity(author_id, "author_id"),
        "author_context": _norm_opt_identity(author_context, "author_context"),
    }

    state = {
        "version": 1,
        "run_id": run_id or str(uuid.uuid4()),
        "mode": mode,
        "authorization": authorization,
        "delivery_mode": delivery_mode,
        "issues": list(issues),
        "identities": identities,
        "current_stage": "init",
        "status": "in_progress",
        "stop_reason": None,
        "next_action": "Run Stage 1 (select) to confirm eligibility.",
        "claim": None,
        "stages": {},
        "history": [],
    }
    if norm_patterns is not None:
        state["protected_patterns"] = norm_patterns
    return state


def _active_candidate_digest(state):
    fix = state["stages"].get("fix_reverify")
    if isinstance(fix, dict) and fix.get("status") not in (None, "not_needed"):
        return fix.get("candidate_digest")
    impl = state["stages"].get("implement")
    return impl.get("candidate_digest") if isinstance(impl, dict) else None


def _active_impl_stage_name(state):
    fix = state["stages"].get("fix_reverify")
    if isinstance(fix, dict) and fix.get("status") not in (None, "not_needed"):
        return "re_review"
    re_rev = state["stages"].get("re_review")
    if isinstance(re_rev, dict) and re_rev.get("status") not in (None, "not_needed"):
        return "re_review"
    return "impl_review"


def _active_impl_approval(state):
    return state["stages"].get(_active_impl_stage_name(state))


def _active_verification(state):
    fix = state["stages"].get("fix_reverify")
    if isinstance(fix, dict) and fix.get("status") not in (None, "not_needed"):
        return fix.get("verification")
    impl = state["stages"].get("implement")
    return impl.get("verification") if isinstance(impl, dict) else None


def _resolve_delivery_approval(
    active_gate,
    expected_head_sha,
    provided_head_binding=None,
    repo_root=None,
    require_persisted_binding=False,
):
    """Reconstruct and validate a delivery-bound approval from freshly re-evaluated active_gate."""
    if not isinstance(active_gate, dict) or active_gate.get("passed") is not True or active_gate.get("status") != "APPROVED":
        return None, {
            "valid": False,
            "reason": "review_approval_required",
            "errors": ["Active implementation review gate is not APPROVED."],
        }
    if require_persisted_binding and not isinstance(provided_head_binding, dict):
        return None, {
            "valid": False,
            "reason": "missing_head_binding",
            "errors": ["Persisted pr_ci_merge stage is missing required head_binding."],
        }

    if active_gate.get("working_tree_dirty") is True:
        if provided_head_binding is None and repo_root is not None:
            try:
                effective = bind_review_approval_to_head(repo_root, active_gate, expected_head_sha)
            except ValueError as exc:
                return None, {"valid": False, "reason": "head_binding_rejected", "errors": [str(exc)]}
            check = validate_delivery_review_binding(effective, expected_head_sha, repo_root=repo_root)
            return effective, check
        if provided_head_binding is not None:
            if not isinstance(provided_head_binding, dict):
                return None, {
                    "valid": False,
                    "reason": "invalid_head_binding",
                    "errors": ["head_binding must be an object."],
                }
            effective = copy.deepcopy(active_gate)
            effective["head_sha"] = provided_head_binding.get("head_sha")
            effective["head_binding"] = copy.deepcopy(provided_head_binding)
            check = validate_delivery_review_binding(effective, expected_head_sha, repo_root=repo_root)
            return effective, check
        effective = copy.deepcopy(active_gate)
        check = validate_delivery_review_binding(effective, expected_head_sha, repo_root=None)
        return effective, check

    if provided_head_binding is not None:
        if not isinstance(provided_head_binding, dict):
            return None, {
                "valid": False,
                "reason": "invalid_head_binding",
                "errors": ["head_binding must be an object."],
            }
        effective = copy.deepcopy(active_gate)
        effective["head_binding"] = copy.deepcopy(provided_head_binding)
        check = validate_delivery_review_binding(effective, expected_head_sha, repo_root=repo_root)
        return effective, check
    effective = copy.deepcopy(active_gate)
    check = validate_delivery_review_binding(effective, expected_head_sha, repo_root=repo_root)
    return effective, check


def _record_stop(state, stage, reason, next_action, detail=None):
    state["current_stage"] = stage
    state["status"] = "stopped"
    state["stop_reason"] = reason
    state["next_action"] = next_action
    state["history"].append({"stage": stage, "outcome": reason, "detail": detail or {}})
    return state


def _extract_review_evidence(stage_name, ev):
    expected_kind = STAGE_REVIEW_KINDS[stage_name]
    has_rr = "review_result" in ev and ev["review_result"] is not None
    has_r = "result" in ev and ev["result"] is not None
    if has_rr and has_r and ev["review_result"] != ev["result"]:
        raise ValueError(f"Conflicting review_result and result in Stage '{stage_name}' evidence.")
    result = ev["review_result"] if has_rr else (ev["result"] if has_r else None)

    has_rp = "review_packet" in ev and ev["review_packet"] is not None
    has_p = "packet" in ev and ev["packet"] is not None
    if has_rp and has_p and ev["review_packet"] != ev["packet"]:
        raise ValueError(f"Conflicting review_packet and packet in Stage '{stage_name}' evidence.")
    packet = ev["review_packet"] if has_rp else (ev["packet"] if has_p else None)

    if ev.get("reviewer_status") == "unavailable":
        if result is None:
            result = {"version": 1, "review_kind": expected_kind, "reviewer_status": "unavailable"}
        elif isinstance(result, dict) and result.get("reviewer_status") != "unavailable":
            raise ValueError(
                f"Conflicting reviewer_status='unavailable' and review_result in Stage '{stage_name}'."
            )

    if isinstance(result, dict) and result.get("reviewer_status") == "unavailable":
        return result, packet, True

    if not isinstance(result, dict) or not isinstance(packet, dict):
        raise ValueError(
            f"Stage '{stage_name}' requires review_result and review_packet evaluated by the shared review gate; "
            "summary flags alone cannot confer approval."
        )
    return result, packet, False


def _collect_stage_prior_results(state, stage_name, ev=None):
    priors = []
    stages = state.get("stages", {})
    if stage_name == "re_review":
        impl_rev = stages.get("impl_review")
        if isinstance(impl_rev, dict):
            impl_priors = impl_rev.get("prior_results")
            if impl_priors is not None:
                if not isinstance(impl_priors, list) or not all(isinstance(x, dict) for x in impl_priors):
                    raise ValueError("stages.impl_review.prior_results must be a list of review result objects.")
                priors.extend(impl_priors)
            if isinstance(impl_rev.get("review_result"), dict):
                priors.append(impl_rev["review_result"])

    stage_rec = stages.get(stage_name)
    if isinstance(stage_rec, dict):
        stored = stage_rec.get("prior_results")
        if stored is not None:
            if not isinstance(stored, list) or not all(isinstance(x, dict) for x in stored):
                raise ValueError(f"stages.{stage_name}.prior_results must be a list of review result objects.")
            priors.extend(stored)

    if ev and "prior_results" in ev and ev["prior_results"] is not None:
        ev_priors = ev["prior_results"]
        if not isinstance(ev_priors, list) or not all(isinstance(x, dict) for x in ev_priors):
            raise ValueError("prior_results must be a list of review result objects.")
        priors.extend(ev_priors)
    return _dedupe_dicts(priors)


def _carry_stage_priors(stage_rec, stage_name):
    if not isinstance(stage_rec, dict):
        return None
    stored = stage_rec.get("prior_results")
    if stored is not None and (not isinstance(stored, list) or not all(isinstance(x, dict) for x in stored)):
        raise ValueError(f"stages.{stage_name}.prior_results must be a list of review result objects.")
    carried = list(stored or [])
    if isinstance(stage_rec.get("review_result"), dict):
        carried.append(stage_rec["review_result"])
    return _dedupe_dicts(carried)


def _stage5_thread_id(state):
    impl_rev = state["stages"].get("impl_review")
    if not isinstance(impl_rev, dict):
        return None
    impl_res = impl_rev.get("review_result")
    if not isinstance(impl_res, dict):
        return None
    raw = impl_res.get("thread_id")
    if raw is None:
        return None
    return _norm_opt_identity(raw, "impl_review.review_result.thread_id")


def _resolve_stage7_expected_thread_id(state, ev):
    stage5_tid = _stage5_thread_id(state)
    ev_expected = _norm_opt_identity(ev.get("expected_thread_id"), "expected_thread_id") if "expected_thread_id" in ev else None
    ev_tid = _norm_opt_identity(ev.get("thread_id"), "thread_id") if "thread_id" in ev else None
    if ev_expected is not None and ev_tid is not None and ev_expected != ev_tid:
        raise ValueError("Conflicting expected_thread_id and thread_id in Stage 7 (re_review) evidence.")
    explicit_tid = ev_expected if ev_expected is not None else ev_tid
    if stage5_tid is not None and explicit_tid is not None and stage5_tid != explicit_tid:
        raise ValueError(
            f"Stage 7 (re_review) expected_thread_id ({explicit_tid!r}) conflicts with Stage 5 thread_id ({stage5_tid!r})."
        )
    return stage5_tid if stage5_tid is not None else explicit_tid


def _validate_review_stage_record(state, stage_name, identities):
    """Validate a persisted review stage record by re-running the shared review evaluator."""
    errors = []
    stages = state.get("stages", {})
    rec = stages.get(stage_name)
    if not isinstance(rec, dict):
        return [f"{stage_name} must be an object"], None, False

    status = rec.get("status")
    verdict = rec.get("verdict")
    expected_kind = STAGE_REVIEW_KINDS[stage_name]
    if "prior_results" in rec and rec["prior_results"] is not None:
        if not isinstance(rec["prior_results"], list) or not all(isinstance(x, dict) for x in rec["prior_results"]):
            errors.append(f"{stage_name}.prior_results must be a list of review result objects")

    # Per-stage non-evaluated statuses
    if stage_name == "design_review":
        if status == "unavailable":
            if verdict is not None:
                errors.append("design_review with status 'unavailable' cannot carry a verdict")
            if "implement" in stages:
                errors.append("implement stage present while design_review is unavailable")
            return errors, None, False
        if status == "stale":
            if verdict is not None:
                errors.append("design_review with status 'stale' cannot carry a verdict")
            if "implement" in stages:
                errors.append("implement stage present while design_review is stale")
            return errors, None, False
        if status == "not_needed":
            return ["design_review cannot have status 'not_needed'"], None, False
        valid_pairs = (("passed", "approved"), ("changes_requested", "changes_requested"))
    elif stage_name == "impl_review":
        if status == "unavailable":
            if verdict is not None:
                errors.append("impl_review with status 'unavailable' cannot carry a verdict")
            for later in ("fix_reverify", "re_review", "pr_ci_merge"):
                if later in stages:
                    errors.append(f"{later} present while impl_review is unavailable")
            return errors, None, False
        if status in ("not_needed", "stale"):
            return [f"impl_review cannot have status {status!r}"], None, False
        valid_pairs = (("approved", "approved"), ("changes_requested", "changes_requested"))
    else:  # re_review
        if status == "not_needed":
            if verdict is not None:
                errors.append("re_review with status 'not_needed' cannot carry a verdict")
            fix = stages.get("fix_reverify")
            if not (isinstance(fix, dict) and fix.get("status") == "not_needed"):
                errors.append("re_review can only be 'not_needed' when fix_reverify is 'not_needed'")
            ir = stages.get("impl_review")
            if not (isinstance(ir, dict) and ir.get("status") == "approved" and ir.get("verdict") == "approved"):
                errors.append("re_review can only be 'not_needed' when impl_review is approved")
            return errors, None, False
        if status in ("stale", "unavailable"):
            if verdict is not None:
                errors.append(f"re_review with status {status!r} cannot carry a verdict")
            fix = stages.get("fix_reverify", {})
            if not isinstance(fix, dict) or fix.get("status") in (None, "not_needed"):
                errors.append(f"re_review with status {status!r} requires an executed fix_reverify stage")
            pr = stages.get("pr_ci_merge", {})
            if isinstance(pr, dict) and (pr.get("merged") or pr.get("status") in ("ready_to_merge", "merged")):
                errors.append(f"pr_ci_merge cannot be ready/merged while re_review is {status!r}")
            return errors, None, False
        valid_pairs = (("approved", "approved"), ("changes_requested", "changes_requested"))

    if (status, verdict) not in valid_pairs:
        return [f"{stage_name} has invalid (status, verdict) pair: ({status!r}, {verdict!r})"], None, False

    result = rec.get("review_result")
    packet = rec.get("review_packet")
    if not isinstance(result, dict) or not isinstance(packet, dict):
        return [f"{stage_name} missing required review_result or review_packet evidence"], None, False

    preflight = stages.get("preflight")
    if not isinstance(preflight, dict) or not _is_nonempty_str(preflight.get("base_sha")):
        return [f"{stage_name} requires valid preflight.base_sha"], None, False

    expected_base_sha = preflight["base_sha"]
    expected_plan_digest = None
    expected_candidate_digest = None
    priors = None
    expected_thread_id = None

    if stage_name == "design_review":
        expected_plan_digest = preflight.get("plan_digest")
        if not _is_nonempty_str(expected_plan_digest):
            return ["design_review requires valid preflight.plan_digest"], None, False
        if rec.get("plan_digest") != expected_plan_digest:
            errors.append("design_review plan_digest does not match preflight.plan_digest")
        try:
            priors = _collect_stage_prior_results(state, "design_review")
        except ValueError as exc:
            return [str(exc)], None, False
    elif stage_name == "impl_review":
        impl = stages.get("implement")
        if not isinstance(impl, dict) or not _is_nonempty_str(impl.get("candidate_digest")):
            return ["impl_review requires valid implement.candidate_digest"], None, False
        expected_candidate_digest = impl["candidate_digest"]
        if rec.get("candidate_digest") != expected_candidate_digest:
            errors.append("impl_review candidate_digest does not match implement.candidate_digest")
        if rec.get("packet_digest") != packet.get("packet_digest"):
            errors.append("impl_review packet_digest does not match review_packet.packet_digest")
        try:
            priors = _collect_stage_prior_results(state, "impl_review")
        except ValueError as exc:
            return [str(exc)], None, False
    else:  # re_review
        fix = stages.get("fix_reverify")
        if not isinstance(fix, dict) or not _is_nonempty_str(fix.get("candidate_digest")):
            return ["re_review requires valid fix_reverify.candidate_digest"], None, False
        expected_candidate_digest = fix["candidate_digest"]
        if rec.get("candidate_digest") != expected_candidate_digest:
            errors.append("re_review candidate_digest does not match fix_reverify.candidate_digest")
        if rec.get("packet_digest") != packet.get("packet_digest"):
            errors.append("re_review packet_digest does not match review_packet.packet_digest")
        try:
            priors = _collect_stage_prior_results(state, "re_review")
            stage5_tid = _stage5_thread_id(state)
        except ValueError as exc:
            return [str(exc)], None, False
        stored_expected_tid = rec.get("expected_thread_id")
        if stored_expected_tid is not None:
            if not _is_nonempty_str(stored_expected_tid):
                errors.append("re_review expected_thread_id must be a non-empty string or null")
            elif stage5_tid is not None and stored_expected_tid.strip() != stage5_tid:
                errors.append("re_review expected_thread_id conflicts with Stage 5 thread_id")
        expected_thread_id = stage5_tid if stage5_tid is not None else (
            stored_expected_tid.strip() if _is_nonempty_str(stored_expected_tid) else None
        )

    gate = evaluate_review_gate(
        result,
        packet,
        author_id=identities["author_id"],
        author_context=identities["author_context"],
        designer_id=identities["designer_id"],
        designer_context=identities["designer_context"],
        prior_results=priors,
        expected_thread_id=expected_thread_id,
        expected_review_kind=expected_kind,
        expected_base_sha=expected_base_sha,
        expected_plan_digest=expected_plan_digest,
        expected_candidate_digest=expected_candidate_digest,
    )

    if verdict == "approved":
        if not (gate["passed"] is True and gate["status"] == "APPROVED"):
            errors.append(
                f"{stage_name} approval rejected by review gate: {gate['status']} ({gate.get('reason')})"
            )
        if stage_name in ("impl_review", "re_review") and rec.get("blocking_findings", 0) != 0:
            errors.append(f"{stage_name} cannot be approved with non-zero blocking_findings")
    else:
        if gate["status"] != "CHANGES_REQUESTED":
            errors.append(
                f"{stage_name} changes_requested rejected by review gate: {gate['status']} ({gate.get('reason')})"
            )

    return errors, gate, (len(errors) == 0 and verdict == "approved")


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
        merged_identities = _merge_identities(state, ev, ("designer_id", "designer_context"))
        base_sha = ev.get("base_sha")
        criteria = ev.get("acceptance_criteria")
        baseline = ev.get("baseline_checks")
        plan = ev.get("verification_plan")
        if not _is_nonempty_str(base_sha):
            raise ValueError("Stage 2 (preflight) requires non-empty base_sha.")
        if not isinstance(criteria, list) or not criteria:
            raise ValueError("Stage 2 (preflight) requires non-empty acceptance_criteria.")
        if not isinstance(baseline, dict) or not baseline:
            raise ValueError("Stage 2 (preflight) requires actual baseline_checks.")
        if not _is_nonempty_str(plan):
            raise ValueError("Stage 2 (preflight) requires non-empty verification_plan.")
        if "plan_digest" in ev and ev["plan_digest"] is not None:
            if not _is_nonempty_str(ev["plan_digest"]):
                raise ValueError("Stage 2 (preflight) plan_digest must be a non-empty string when provided.")
            plan_digest = ev["plan_digest"]
        else:
            plan_digest = _canonical_sha256({
                "issues": state["issues"],
                "base_sha": base_sha,
                "acceptance_criteria": criteria,
                "verification_plan": plan,
            })

        carried_dr_priors = _carry_stage_priors(state["stages"].get("design_review"), "design_review")

        state["identities"] = merged_identities
        stage_rec = {
            "status": "passed",
            "base_sha": base_sha,
            "acceptance_criteria": list(criteria),
            "baseline_checks": baseline,
            "verification_plan": plan,
            "plan_digest": plan_digest,
        }
        if merged_identities["designer_id"] is not None:
            stage_rec["designer_id"] = merged_identities["designer_id"]
        if merged_identities["designer_context"] is not None:
            stage_rec["designer_context"] = merged_identities["designer_context"]
        state["stages"]["preflight"] = stage_rec
        if carried_dr_priors is not None:
            state["stages"]["design_review"] = {
                "status": "stale",
                "prior_results": carried_dr_priors,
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
        merged_identities = _merge_identities(state, ev, IDENTITY_KEYS)
        result, packet, is_unavail = _extract_review_evidence("design_review", ev)
        preflight = state["stages"]["preflight"]
        expected_base_sha = preflight["base_sha"]
        expected_plan_digest = preflight["plan_digest"]
        priors = _collect_stage_prior_results(state, "design_review", ev)

        gate = evaluate_review_gate(
            result,
            packet,
            author_id=merged_identities["author_id"],
            author_context=merged_identities["author_context"],
            designer_id=merged_identities["designer_id"],
            designer_context=merged_identities["designer_context"],
            prior_results=priors if not is_unavail else None,
            expected_review_kind="design",
            expected_base_sha=expected_base_sha if not is_unavail else None,
            expected_plan_digest=expected_plan_digest if not is_unavail else None,
            repo_root=ev.get("repo_root") if not is_unavail else None,
            base_ref=ev.get("base_ref") if not is_unavail else None,
            plan_text=ev.get("plan_text") if not is_unavail else None,
            checks=ev.get("checks") if not is_unavail else None,
            packet_freshness=ev.get("packet_freshness") if not is_unavail else None,
        )
        if gate["status"] == "STOPPED" and gate["reason"] == "reviewer_unavailable":
            state["identities"] = merged_identities
            state["stages"]["design_review"] = {
                "status": "unavailable",
                "prior_results": priors,
            }
            return _record_stop(
                state,
                "design_review",
                "reviewer_unavailable",
                "Independent design reviewer unavailable; resume Stage 3 when available.",
            )
        if gate["status"] == "APPROVED" and gate["passed"] is True:
            verdict = "approved"
        elif gate["status"] == "CHANGES_REQUESTED":
            verdict = "changes_requested"
        else:
            raise ValueError(_format_gate_error("design_review", gate))

        state["identities"] = merged_identities
        state["stages"]["design_review"] = {
            "status": "passed" if verdict == "approved" else "changes_requested",
            "reviewer_type": "independent",
            "reviewer_id": result["reviewer"]["id"],
            "reviewer_context": result["reviewer"]["context_id"],
            "plan_digest": expected_plan_digest,
            "verdict": verdict,
            "prior_results": priors,
            "review_result": copy.deepcopy(result),
            "review_packet": _persistable_packet_evidence(packet),
            "gate_decision": copy.deepcopy(gate),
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
        merged_identities = _merge_identities(state, ev, ("author_id", "author_context"))
        dr_errors, _dr_gate, dr_approved = _validate_review_stage_record(state, "design_review", merged_identities)
        if not dr_approved or dr_errors:
            detail = "; ".join(dr_errors) if dr_errors else "Stage 3 design_review is not approved."
            raise ValueError(f"Stage 4 (implement) requires a valid approved Stage 3 design_review: {detail}")
        if not ev.get("eligibility_rechecked"):
            raise ValueError("Stage 4 (implement) requires eligibility_rechecked=True before claiming.")
        branch = ev.get("branch")
        eff_patterns = ev.get("protected_patterns") if ev.get("protected_patterns") is not None else state.get("protected_patterns")
        if eff_patterns is None:
            eff_patterns = tuple(PROTECTED_BRANCHES)
        if not _is_nonempty_str(branch) or is_protected_branch(branch, eff_patterns):
            raise ValueError("Stage 4 (implement) requires an isolated non-default, non-protected branch.")
        ext_owner = ev.get("existing_claim_owner")
        if ext_owner and ext_owner != state["run_id"]:
            raise ValueError(f"Issue already claimed by another owner: {ext_owner}")
        if state["claim"] is not None and state["claim"]["owner"] != state["run_id"]:
            raise ValueError(f"Claim owned by another run: {state['claim']['owner']}")
        candidate_digest = ev.get("candidate_digest")
        if not _is_nonempty_str(candidate_digest):
            raise ValueError("Stage 4 (implement) requires candidate_digest.")
        verif = ev.get("verification")
        if not isinstance(verif, dict) or verif.get("status") != "PASS":
            raise ValueError("Stage 4 (implement) requires verification.status == 'PASS'.")
        if verif.get("candidate_digest") != candidate_digest:
            raise ValueError("Stage 4 (implement) verification is not bound to current candidate_digest.")

        state["identities"] = merged_identities
        state["claim"] = {"owner": state["run_id"], "branch": branch.strip(), "issues": list(state["issues"])}
        impl_rec = {
            "status": "passed",
            "branch": branch.strip(),
            "eligibility_rechecked": True,
            "candidate_digest": candidate_digest,
            "verification": verif,
        }
        if merged_identities["author_id"] is not None:
            impl_rec["author_id"] = merged_identities["author_id"]
        if merged_identities["author_context"] is not None:
            impl_rec["author_context"] = merged_identities["author_context"]
        state["stages"]["implement"] = impl_rec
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
        merged_identities = _merge_identities(state, ev, IDENTITY_KEYS)
        result, packet, is_unavail = _extract_review_evidence("impl_review", ev)
        expected_base_sha = state["stages"]["preflight"]["base_sha"]
        expected_candidate = state["stages"]["implement"]["candidate_digest"]
        priors = _collect_stage_prior_results(state, "impl_review", ev)

        gate = evaluate_review_gate(
            result,
            packet,
            author_id=merged_identities["author_id"],
            author_context=merged_identities["author_context"],
            designer_id=merged_identities["designer_id"],
            designer_context=merged_identities["designer_context"],
            prior_results=priors if not is_unavail else None,
            expected_review_kind="implementation",
            expected_base_sha=expected_base_sha if not is_unavail else None,
            expected_candidate_digest=expected_candidate if not is_unavail else None,
            repo_root=ev.get("repo_root") if not is_unavail else None,
            base_ref=ev.get("base_ref") if not is_unavail else None,
            plan_text=ev.get("plan_text") if not is_unavail else None,
            checks=ev.get("checks") if not is_unavail else None,
            packet_freshness=ev.get("packet_freshness") if not is_unavail else None,
        )
        if gate["status"] == "STOPPED" and gate["reason"] == "reviewer_unavailable":
            state["identities"] = merged_identities
            state["stages"]["impl_review"] = {
                "status": "unavailable",
                "prior_results": priors,
            }
            return _record_stop(
                state,
                "impl_review",
                "reviewer_unavailable",
                "Fresh independent implementation reviewer unavailable; resume Stage 5 when available.",
            )
        if gate["status"] == "APPROVED" and gate["passed"] is True:
            verdict = "approved"
        elif gate["status"] == "CHANGES_REQUESTED":
            verdict = "changes_requested"
        else:
            raise ValueError(_format_gate_error("impl_review", gate))

        blocking = _open_blocking_count(result)
        state["identities"] = merged_identities
        state["stages"]["impl_review"] = {
            "status": "approved" if verdict == "approved" else "changes_requested",
            "reviewer_type": "independent",
            "reviewer_id": result["reviewer"]["id"],
            "reviewer_context": result["reviewer"]["context_id"],
            "packet_digest": packet["packet_digest"],
            "candidate_digest": expected_candidate,
            "head_sha": gate.get("head_sha") if verdict == "approved" else None,
            "reviewed_head_sha": gate.get("reviewed_head_sha") if verdict == "approved" else packet.get("head_sha"),
            "working_tree_dirty": gate.get("working_tree_dirty") if verdict == "approved" else bool(packet.get("working_tree_dirty", False)),
            "candidate_tree_digest": gate.get("candidate_tree_digest") if verdict == "approved" else packet.get("candidate_tree_digest"),
            "head_binding": copy.deepcopy(gate.get("head_binding")) if verdict == "approved" else None,
            "verdict": verdict,
            "blocking_findings": blocking,
            "thread_id": result.get("thread_id"),
            "prior_results": priors,
            "review_result": copy.deepcopy(result),
            "review_packet": _persistable_packet_evidence(packet),
            "gate_decision": copy.deepcopy(gate),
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
        merged_identities = _merge_identities(state, ev, ("author_id", "author_context"))
        addressed = ev.get("addressed_findings")
        if not isinstance(addressed, list) or not addressed:
            raise ValueError("Stage 6 (fix_reverify) requires non-empty addressed_findings.")
        new_digest = ev.get("candidate_digest")
        if not _is_nonempty_str(new_digest):
            raise ValueError("Stage 6 (fix_reverify) requires new candidate_digest.")
        verif = ev.get("verification")
        if not isinstance(verif, dict) or verif.get("status") != "PASS":
            raise ValueError("Stage 6 (fix_reverify) requires fresh verification.status == 'PASS'.")
        if verif.get("candidate_digest") != new_digest:
            raise ValueError("Stage 6 (fix_reverify) verification must match new candidate_digest.")

        carried_re_priors = _carry_stage_priors(state["stages"].get("re_review"), "re_review")

        state["identities"] = merged_identities
        state["stages"]["fix_reverify"] = {
            "status": "passed",
            "addressed_findings": list(addressed),
            "candidate_digest": new_digest,
            "verification": verif,
        }
        # Invalidate any prior re_review approval while retaining prior review results for stall detection
        if carried_re_priors is not None:
            state["stages"]["re_review"] = {
                "status": "stale",
                "prior_results": carried_re_priors,
            }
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
        merged_identities = _merge_identities(state, ev, IDENTITY_KEYS)
        result, packet, is_unavail = _extract_review_evidence("re_review", ev)
        expected_base_sha = state["stages"]["preflight"]["base_sha"]
        expected_candidate = state["stages"]["fix_reverify"]["candidate_digest"]
        priors = _collect_stage_prior_results(state, "re_review", ev)
        expected_thread_id = _resolve_stage7_expected_thread_id(state, ev) if not is_unavail else None

        gate = evaluate_review_gate(
            result,
            packet,
            author_id=merged_identities["author_id"],
            author_context=merged_identities["author_context"],
            designer_id=merged_identities["designer_id"],
            designer_context=merged_identities["designer_context"],
            prior_results=priors if not is_unavail else None,
            expected_thread_id=expected_thread_id,
            expected_review_kind="re-review",
            expected_base_sha=expected_base_sha if not is_unavail else None,
            expected_candidate_digest=expected_candidate if not is_unavail else None,
            repo_root=ev.get("repo_root") if not is_unavail else None,
            base_ref=ev.get("base_ref") if not is_unavail else None,
            plan_text=ev.get("plan_text") if not is_unavail else None,
            checks=ev.get("checks") if not is_unavail else None,
            packet_freshness=ev.get("packet_freshness") if not is_unavail else None,
        )
        if gate["status"] == "STOPPED" and gate["reason"] == "reviewer_unavailable":
            state["identities"] = merged_identities
            state["stages"]["re_review"] = {
                "status": "unavailable",
                "prior_results": priors,
            }
            return _record_stop(
                state,
                "re_review",
                "reviewer_unavailable",
                "Independent reviewer unavailable for Stage 7 (re_review); resume when available.",
            )
        if gate["status"] == "APPROVED" and gate["passed"] is True:
            verdict = "approved"
        elif gate["status"] == "CHANGES_REQUESTED":
            verdict = "changes_requested"
        else:
            raise ValueError(_format_gate_error("re_review", gate))

        blocking = _open_blocking_count(result)
        state["identities"] = merged_identities
        state["stages"]["re_review"] = {
            "status": "approved" if verdict == "approved" else "changes_requested",
            "reviewer_type": "independent",
            "reviewer_id": result["reviewer"]["id"],
            "reviewer_context": result["reviewer"]["context_id"],
            "packet_digest": packet["packet_digest"],
            "candidate_digest": expected_candidate,
            "head_sha": gate.get("head_sha") if verdict == "approved" else None,
            "reviewed_head_sha": gate.get("reviewed_head_sha") if verdict == "approved" else packet.get("head_sha"),
            "working_tree_dirty": gate.get("working_tree_dirty") if verdict == "approved" else bool(packet.get("working_tree_dirty", False)),
            "candidate_tree_digest": gate.get("candidate_tree_digest") if verdict == "approved" else packet.get("candidate_tree_digest"),
            "head_binding": copy.deepcopy(gate.get("head_binding")) if verdict == "approved" else None,
            "verdict": verdict,
            "blocking_findings": blocking,
            "thread_id": result.get("thread_id"),
            "expected_thread_id": expected_thread_id,
            "prior_results": priors,
            "review_result": copy.deepcopy(result),
            "review_packet": _persistable_packet_evidence(packet),
            "gate_decision": copy.deepcopy(gate),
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
        prev_pr = state["stages"].get("pr_ci_merge", {}) if isinstance(state["stages"].get("pr_ci_merge"), dict) else {}
        can_confirm_merge = (
            cur == "pr_ci_merge"
            and prev_pr.get("status") == "ready_to_merge"
        )
        if cur not in ("impl_review", "re_review") and not can_confirm_merge:
            raise ValueError(f"Cannot enter 'pr_ci_merge' from '{cur}' (independent review required).")
        identities = _extract_identities(state)
        active_stage = _active_impl_stage_name(state)
        rev_errors, rev_gate, rev_approved = _validate_review_stage_record(state, active_stage, identities)
        approval = _active_impl_approval(state)
        active_digest = _active_candidate_digest(state)
        if not rev_approved or rev_errors or not approval:
            detail = "; ".join(rev_errors) if rev_errors else "Active implementation review is not approved."
            raise ValueError(f"Stage 8 (pr_ci_merge) requires an approved independent implementation review: {detail}")
        if approval.get("candidate_digest") != active_digest:
            raise ValueError("Implementation review is stale relative to current candidate_digest.")

        pr_number = ev.get("pr_number")
        head_sha = ev.get("head_sha")
        if type(pr_number) is not int or pr_number < 1:
            raise ValueError("Stage 8 (pr_ci_merge) requires positive integer pr_number.")
        if not _is_nonempty_str(head_sha):
            raise ValueError("Stage 8 (pr_ci_merge) requires non-empty head_sha.")
        if can_confirm_merge and prev_pr.get("pr_number") != pr_number:
            raise ValueError(
                f"Stage 8 (pr_ci_merge) pr_number ({pr_number}) conflicts with ready_to_merge PR ({prev_pr.get('pr_number')!r})."
            )

        if ev.get("ci_fix_required"):
            if ev.get("candidate_digest") and ev.get("candidate_digest") != approval.get("candidate_digest"):
                raise ValueError("Candidate changed after review; re-review required before merge.")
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

        if "pr_head_sha" in ev and ev["pr_head_sha"] is not None:
            if not _is_nonempty_str(ev["pr_head_sha"]) or ev["pr_head_sha"] != head_sha:
                raise ValueError("Current PR head SHA does not match head_sha.")

        if "head_binding" in ev and ev["head_binding"] is not None:
            provided_hb = ev["head_binding"]
        elif can_confirm_merge:
            provided_hb = prev_pr.get("head_binding")
        elif (
            ev.get("merged") is True
            and isinstance(ev.get("merge_result"), dict)
            and isinstance(ev["merge_result"].get("head_binding"), dict)
        ):
            provided_hb = ev["merge_result"]["head_binding"]
        else:
            provided_hb = None

        effective_approval, rb_check = _resolve_delivery_approval(
            rev_gate,
            head_sha,
            provided_head_binding=provided_hb,
            repo_root=ev.get("repo_root"),
        )
        if not rb_check["valid"]:
            raise ValueError(
                f"Stage 8 (pr_ci_merge) review head binding rejected ({rb_check['reason']}): "
                + "; ".join(rb_check["errors"])
            )

        if "candidate_digest" in ev and ev["candidate_digest"] is not None:
            allowed_candidates = {effective_approval["candidate_digest"]}
            if effective_approval["head_binding"]["mode"] == "working_tree_to_commit":
                allowed_candidates.add(effective_approval["head_binding"]["committed_candidate_digest"])
            if ev["candidate_digest"] not in allowed_candidates:
                raise ValueError("Candidate changed after review; re-review required before merge.")

        active_verif = _active_verification(state)
        verif_check = validate_delivery_verification(active_verif, effective_approval, head_sha)
        if not verif_check["valid"]:
            raise ValueError(
                f"Stage 8 (pr_ci_merge) verification rejected ({verif_check['reason']}): "
                + "; ".join(verif_check["errors"])
            )
        if "verification" in ev and ev["verification"] is not None:
            ev_verif_check = validate_delivery_verification(ev["verification"], effective_approval, head_sha)
            if not ev_verif_check["valid"]:
                raise ValueError(
                    f"Stage 8 (pr_ci_merge) evidence verification rejected ({ev_verif_check['reason']}): "
                    + "; ".join(ev_verif_check["errors"])
                )

        ci_required = ev.get("ci_required", True)
        if ci_required is not True:
            raise ValueError("Stage 8 (pr_ci_merge) requires required CI (ci_required must be True).")

        required_checks = ev.get("required_checks")
        if required_checks is not None:
            if not isinstance(required_checks, list) or not all(_is_nonempty_str(c) for c in required_checks):
                raise ValueError("Stage 8 (pr_ci_merge) required_checks must be a list of non-empty strings.")
        ci_result = ev.get("ci_result")
        if required_checks and ci_result is None:
            raise ValueError("Stage 8 (pr_ci_merge) requires ci_result when required_checks is specified.")

        ci_status = ev.get("ci_status")
        ci_head_sha = ev.get("ci_head_sha")
        if ci_result is not None:
            if not isinstance(ci_result, dict):
                raise ValueError("Stage 8 (pr_ci_merge) ci_result must be an object.")
            res_status = ci_result.get("status")
            res_head = ci_result.get("head_sha")
            if res_status != "PASS":
                raise ValueError(
                    f"Stage 8 (pr_ci_merge) ci_result.status must be 'PASS' (got {res_status!r})."
                )
            if not _is_nonempty_str(res_head) or res_head != head_sha:
                raise ValueError(
                    f"Stage 8 (pr_ci_merge) ci_result.head_sha ({res_head!r}) must match head_sha ({head_sha!r})."
                )
            if ci_status is not None and ci_status != res_status:
                raise ValueError(
                    f"Stage 8 (pr_ci_merge) ci_status ({ci_status!r}) conflicts with ci_result.status ({res_status!r})."
                )
            if ci_head_sha is not None and ci_head_sha != res_head:
                raise ValueError(
                    f"Stage 8 (pr_ci_merge) ci_head_sha ({ci_head_sha!r}) conflicts with ci_result.head_sha ({res_head!r})."
                )
            if ci_status is None:
                ci_status = res_status
            if ci_head_sha is None:
                ci_head_sha = res_head
            if required_checks:
                passed_raw = ci_result.get("passed_checks")
                passed_set = set(passed_raw) if isinstance(passed_raw, (list, tuple, set)) else set()
                missing_checks = sorted(set(required_checks) - passed_set)
                if missing_checks:
                    raise ValueError("Stage 8 (pr_ci_merge) missing required CI checks: " + ", ".join(missing_checks))

        if ci_status != "PASS":
            raise ValueError(f"Required CI must pass before merge (got ci_status={ci_status!r}).")
        if ci_head_sha != head_sha:
            raise ValueError("Required CI head SHA does not match PR head_sha.")

        if "merged" in ev and type(ev["merged"]) is not bool:
            raise ValueError("Stage 8 (pr_ci_merge) merged must be a boolean.")
        merged = ev.get("merged", False)
        if merged and auth != "merge":
            raise ValueError("Cannot merge PR without 'merge' authorization.")
        if merged:
            if "merged_head_sha" in ev and ev["merged_head_sha"] is not None:
                if not _is_nonempty_str(ev["merged_head_sha"]) or ev["merged_head_sha"] != head_sha:
                    raise ValueError("Stage 8 (pr_ci_merge) merged_head_sha does not match PR head_sha.")
            if "merge_result" in ev and ev["merge_result"] is not None:
                mr = ev["merge_result"]
                if not isinstance(mr, dict):
                    raise ValueError("Stage 8 (pr_ci_merge) merge_result must be an object.")
                if (
                    mr.get("status") != "MERGED_AND_CLOSED"
                    or mr.get("merged") is not True
                    or mr.get("merge_confirmed") is not True
                    or mr.get("issues_closed") is not True
                ):
                    raise ValueError(
                        "Stage 8 (pr_ci_merge) merge_result must confirm MERGED_AND_CLOSED with merged, "
                        "merge_confirmed, and issues_closed equal to True."
                    )
                if mr.get("pr_number") != pr_number:
                    raise ValueError(
                        f"Stage 8 (pr_ci_merge) merge_result.pr_number ({mr.get('pr_number')!r}) does not match pr_number ({pr_number})."
                    )
                if mr.get("head_sha") != head_sha:
                    raise ValueError(
                        f"Stage 8 (pr_ci_merge) merge_result.head_sha ({mr.get('head_sha')!r}) does not match head_sha ({head_sha!r})."
                    )
                for field in (
                    "reviewer_id",
                    "reviewer_context",
                    "review_kind",
                    "candidate_digest",
                    "packet_digest",
                    "checks_digest",
                    "reviewed_head_sha",
                    "head_binding",
                ):
                    if field in mr and mr[field] != effective_approval[field]:
                        raise ValueError(
                            f"Stage 8 (pr_ci_merge) merge_result.{field} does not match approved delivery binding."
                        )

        state["stages"]["pr_ci_merge"] = {
            "status": "merged" if merged else "ready_to_merge",
            "pr_number": pr_number,
            "head_sha": head_sha,
            "reviewed_head_sha": effective_approval["reviewed_head_sha"],
            "working_tree_dirty": bool(effective_approval["working_tree_dirty"]),
            "reviewer_id": effective_approval["reviewer_id"],
            "reviewer_context": effective_approval["reviewer_context"],
            "review_kind": effective_approval["review_kind"],
            "candidate_digest": effective_approval["candidate_digest"],
            "packet_digest": effective_approval["packet_digest"],
            "checks_digest": effective_approval["checks_digest"],
            "head_binding": copy.deepcopy(effective_approval["head_binding"]),
            "verification_status": active_verif["status"],
            "verification_candidate_digest": active_verif["candidate_digest"],
            "ci_required": True,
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
        if not _is_nonempty_str(cleanup_status):
            raise ValueError("Stage 9 (reconcile_close) requires non-empty cleanup_status.")
        if not _is_nonempty_str(board_status):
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
    """Validate structural invariants and re-evaluate persisted review gates of a workflow state."""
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

    try:
        identities = _extract_identities(state)
    except ValueError as exc:
        errors.append(str(exc))
        identities = {k: None for k in IDENTITY_KEYS}

    stages = state.get("stages")
    if not isinstance(stages, dict):
        errors.append("stages must be an object")
        return {"valid": False, "errors": errors}

    review_approved = {}
    review_gates = {}
    for stage_name in ("design_review", "impl_review", "re_review"):
        if stage_name in stages:
            st_errors, st_gate, is_approved = _validate_review_stage_record(state, stage_name, identities)
            errors.extend(st_errors)
            review_approved[stage_name] = is_approved
            review_gates[stage_name] = st_gate

    if "implement" in stages:
        if "design_review" not in stages or not review_approved.get("design_review"):
            errors.append("implement stage present without valid approved design_review")
        impl_stage = stages.get("implement")
        if isinstance(impl_stage, dict):
            impl_branch = impl_stage.get("branch")
            eff_patterns = state.get("protected_patterns") or tuple(PROTECTED_BRANCHES)
            if not _is_nonempty_str(impl_branch) or is_protected_branch(impl_branch, eff_patterns):
                errors.append("implement stage branch must not be empty or match protected_patterns")

    if "fix_reverify" in stages or "re_review" in stages:
        if "impl_review" not in stages:
            errors.append("fix_reverify/re_review present without impl_review")

    if "pr_ci_merge" in stages:
        pr_stage = stages["pr_ci_merge"]
        if not isinstance(pr_stage, dict):
            errors.append("pr_ci_merge stage must be an object")
        else:
            pr_status = pr_stage.get("status")
            pr_merged = pr_stage.get("merged")
            if type(pr_merged) is not bool:
                errors.append("pr_ci_merge.merged must be a boolean")
            elif (pr_status, pr_merged) == ("ci_failed", False):
                if pr_stage.get("ci_fix_required") is not True:
                    errors.append("pr_ci_merge ci_failed stage requires ci_fix_required=True")
            elif (pr_status, pr_merged) in (("ready_to_merge", False), ("merged", True)):
                if pr_status == "merged" and state.get("authorization") != "merge":
                    errors.append("merged state present without merge authorization")
                if pr_stage.get("ci_fix_required") is True:
                    errors.append("pr_ci_merge ready_to_merge/merged stage cannot have ci_fix_required=True")
                active_name = _active_impl_stage_name(state)
                active = stages.get(active_name)
                if active_name not in stages or not review_approved.get(active_name):
                    errors.append(f"pr_ci_merge state present without valid approved {active_name}")
                elif isinstance(active, dict) and active.get("candidate_digest") != _active_candidate_digest(state):
                    errors.append("active implementation review is stale relative to current candidate_digest")
                else:
                    pr_head = pr_stage.get("head_sha")
                    if not _is_nonempty_str(pr_head):
                        errors.append("pr_ci_merge requires non-empty head_sha")
                    else:
                        effective_approval, rb_check = _resolve_delivery_approval(
                            review_gates.get(active_name),
                            pr_head,
                            provided_head_binding=pr_stage.get("head_binding"),
                            require_persisted_binding=True,
                        )
                        if not rb_check["valid"]:
                            errors.append(
                                f"pr_ci_merge review head binding invalid ({rb_check['reason']}): "
                                + "; ".join(rb_check["errors"])
                            )
                        else:
                            for field in (
                                "reviewer_id",
                                "reviewer_context",
                                "review_kind",
                                "candidate_digest",
                                "packet_digest",
                                "checks_digest",
                                "reviewed_head_sha",
                            ):
                                if pr_stage.get(field) != effective_approval.get(field):
                                    errors.append(f"pr_ci_merge.{field} does not match approved delivery binding")
                            expected_dirty = bool(effective_approval["working_tree_dirty"])
                            if (
                                type(pr_stage.get("working_tree_dirty")) is not bool
                                or pr_stage.get("working_tree_dirty") != expected_dirty
                            ):
                                errors.append("pr_ci_merge.working_tree_dirty does not match approved delivery binding")
                            active_verif = _active_verification(state)
                            verif_check = validate_delivery_verification(
                                active_verif, effective_approval, pr_head
                            )
                            if not verif_check["valid"]:
                                errors.append(
                                    f"pr_ci_merge verification invalid ({verif_check['reason']}): "
                                    + "; ".join(verif_check["errors"])
                                )
                            else:
                                if pr_stage.get("verification_status") != "PASS":
                                    errors.append("pr_ci_merge.verification_status must be 'PASS'")
                                if pr_stage.get("verification_candidate_digest") != active_verif["candidate_digest"]:
                                    errors.append(
                                        "pr_ci_merge.verification_candidate_digest does not match active verification"
                                    )
                    if pr_stage.get("ci_required") is not True:
                        errors.append("pr_ci_merge requires ci_required=True")
                    if pr_stage.get("ci_status") != "PASS":
                        errors.append("pr_ci_merge requires ci_status=='PASS'")
                    if not _is_nonempty_str(pr_head) or pr_stage.get("ci_head_sha") != pr_head:
                        errors.append("pr_ci_merge ci_head_sha does not match head_sha")
            else:
                errors.append(
                    f"pr_ci_merge has invalid (status, merged) pair: ({pr_status!r}, {pr_merged!r})"
                )

    if "reconcile_close" in stages:
        pr_stage = stages.get("pr_ci_merge")
        if not isinstance(pr_stage, dict) or pr_stage.get("status") != "merged" or pr_stage.get("merged") is not True:
            errors.append("reconcile_close stage present without merged pr_ci_merge stage")

    return {"valid": len(errors) == 0, "errors": errors}


def resume_run(state, owner=None):
    """Inspect an interrupted run and determine safe resume action without double-claiming."""
    validation = validate_run_state(state)
    if not validation["valid"]:
        raise ValueError("Cannot resume invalid state: " + "; ".join(validation["errors"]))

    identities = _extract_identities(state)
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
                "identities": identities,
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
            "identities": identities,
            "next_action": "Run already completed.",
        }

    return {
        "status": "RESUMABLE",
        "resume_stage": cur,
        "run_status": state["status"],
        "stop_reason": state.get("stop_reason"),
        "claim_action": claim_action,
        "claim": claim,
        "identities": identities,
        "next_action": state.get("next_action", f"Continue from {cur}."),
    }
