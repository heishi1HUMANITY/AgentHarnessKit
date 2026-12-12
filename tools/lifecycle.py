"""Evidence-derived adoption lifecycle evaluation, transitions, and bounded invariant explorer."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory

from tools.installer import (
    BUNDLE_DIR,
    BUNDLE_SUBDIR,
    _is_reparse_or_symlink,
    inspect_harness_layout,
    inspect_skill_bundle,
)
from tools.kit import FOLDER, MARKERS, inspect_root, regular

STATES = ("UNINITIALIZED", "ASSESSED", "PLANNED", "APPLIED", "VERIFIED", "READY")
STATE_INDEX = {name: idx for idx, name in enumerate(STATES)}


def _canonical_sha256(obj):
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def compute_target_fingerprint(root):
    """Compute a read-only SHA-256 fingerprint of root manifests and .agent-harness files."""
    target = Path(root).resolve(strict=True)
    entries = []
    manifest_names = sorted({
        p.name
        for patterns in MARKERS.values()
        for pattern in patterns
        for p in target.glob(pattern)
        if regular(p)
    })
    for name in manifest_names:
        digest = hashlib.sha256((target / name).read_bytes()).hexdigest()
        entries.append({"path": name, "sha256": digest})

    harness_dir = target / FOLDER
    if os.path.lexists(harness_dir):
        if _is_reparse_or_symlink(harness_dir) or not harness_dir.is_dir():
            entries.append({"path": FOLDER, "sha256": "NON_DIR_COLLISION"})
        else:
            entries.append({"path": FOLDER, "sha256": "DIR"})
            for item in sorted(harness_dir.iterdir(), key=lambda p: p.name):
                if regular(item):
                    digest = hashlib.sha256(item.read_bytes()).hexdigest()
                    entries.append({"path": f"{FOLDER}/{item.name}", "sha256": digest})
                elif item.name == BUNDLE_SUBDIR:
                    bundle_info = inspect_skill_bundle(target)
                    is_real_bundle_dir = not _is_reparse_or_symlink(item) and item.is_dir()
                    manifest_p = item / "manifest.json"
                    index_p = item / "INDEX.md"
                    manifest_sha = (
                        hashlib.sha256(manifest_p.read_bytes()).hexdigest()
                        if is_real_bundle_dir and regular(manifest_p)
                        else None
                    )
                    index_sha = (
                        hashlib.sha256(index_p.read_bytes()).hexdigest()
                        if is_real_bundle_dir and regular(index_p)
                        else None
                    )
                    bundle_fp = _canonical_sha256({
                        "valid": bundle_info["valid"],
                        "skills": bundle_info["skills"],
                        "errors": bundle_info["errors"],
                        "manifest_sha256": manifest_sha,
                        "index_sha256": index_sha,
                    })
                    entries.append({"path": BUNDLE_DIR, "sha256": bundle_fp})
                elif not _is_reparse_or_symlink(item) and item.is_dir():
                    entries.append({"path": f"{FOLDER}/{item.name}", "sha256": "DIR"})
                else:
                    entries.append({"path": f"{FOLDER}/{item.name}", "sha256": "OTHER"})

    return _canonical_sha256(entries)


def derive_adoption_state(
    root,
    assessment=None,
    plan=None,
    receipt=None,
    approval=None,
    policy_requires_approval=False,
    mandatory_checks=None,
):
    """Derive adoption readiness strictly from observed read-only evidence."""
    target = Path(root).resolve(strict=True)
    target_fp = compute_target_fingerprint(target)
    reasons = []

    # 1. Assessment (computed read-only if omitted)
    if assessment is None:
        computed_assessment = inspect_root(target)
        assessment_digest = _canonical_sha256(computed_assessment)
        assessed = True
    elif isinstance(assessment, dict) and assessment.get("candidates") is not None:
        if assessment.get("target_fingerprint") and assessment["target_fingerprint"] != target_fp:
            assessed = False
            assessment_digest = None
            reasons.append("stale_assessment")
        else:
            assessed = True
            assessment_digest = _canonical_sha256(assessment)
    else:
        assessed = False
        assessment_digest = None
        reasons.append("missing_or_invalid_assessment")

    # 2. Plan
    planned = False
    plan_digest = None
    planned_checks = None
    if assessed and isinstance(plan, dict):
        if plan.get("target_fingerprint") and plan["target_fingerprint"] != target_fp:
            reasons.append("stale_plan_target_changed")
        elif plan.get("assessment_digest") and plan["assessment_digest"] != assessment_digest:
            reasons.append("stale_plan_assessment_changed")
        elif not isinstance(plan.get("checks"), list):
            reasons.append("invalid_plan_checks")
        else:
            planned = True
            planned_checks = [
                c["id"] if isinstance(c, dict) else c
                for c in plan["checks"]
            ]
            plan_digest = _canonical_sha256(plan)

    # 3. Applied (.agent-harness or explicit native gate)
    layout = inspect_harness_layout(target)
    harness_dir = target / FOLDER
    checks_file = harness_dir / "checks.json"
    incomplete_install = False
    explicit_scaffold = False
    applied = False
    live_config_sha = None
    live_check_ids = []
    skill_bundle_installed = layout["bundle_valid"]
    bundle_status = layout["bundle_status"]
    bundle_only = False
    adoption_mode = "none"

    if layout["bundle_only"]:
        if planned and plan.get("native_gate_configured"):
            live_check_ids = list(planned_checks or [])
            live_config_sha = plan.get("native_config_sha256")
            if not live_check_ids:
                explicit_scaffold = True
                reasons.append("explicit_scaffold_no_checks")
            applied = True
            adoption_mode = "native_gate_and_bundle"
        else:
            bundle_only = True
            adoption_mode = "bundle_only"
            reasons.append("verification_gate_not_installed")
    elif layout["exists"]:
        if not layout["is_dir"] or not layout["gate_files_present"]:
            incomplete_install = True
            adoption_mode = "incomplete"
            reasons.append("incomplete_install")
            if bundle_status == "invalid":
                reasons.append("invalid_skill_bundle")
        else:
            try:
                raw_checks = checks_file.read_bytes()
                live_config_sha = hashlib.sha256(raw_checks).hexdigest()
                parsed = json.loads(raw_checks.decode("utf-8"))
                if parsed.get("version") not in (1, 2) or not isinstance(parsed.get("checks"), list):
                    raise ValueError("invalid checks.json")
                live_check_ids = [c["id"] for c in parsed["checks"] if isinstance(c, dict) and "id" in c]
                if len(live_check_ids) == 0:
                    explicit_scaffold = True
                    reasons.append("explicit_scaffold_no_checks")
                if bundle_status == "invalid":
                    adoption_mode = "gate_with_invalid_bundle"
                    reasons.append("invalid_skill_bundle")
                elif skill_bundle_installed:
                    adoption_mode = "gate_and_bundle"
                else:
                    adoption_mode = "gate_only"
                if planned_checks is not None and live_check_ids != planned_checks:
                    reasons.append("applied_checks_differ_from_plan")
                elif assessed and (planned or plan is None):
                    # If plan was not supplied, an intact .agent-harness still counts as applied
                    # only if no stale plan was rejected; if plan was stale, planned is False.
                    if plan is None or planned:
                        applied = True
            except (OSError, ValueError):
                incomplete_install = True
                adoption_mode = "incomplete"
                reasons.append("invalid_checks_json")
                if bundle_status == "invalid":
                    reasons.append("invalid_skill_bundle")
    elif planned and plan.get("native_gate_configured"):
        live_check_ids = list(planned_checks or [])
        live_config_sha = plan.get("native_config_sha256")
        if not live_check_ids:
            explicit_scaffold = True
            reasons.append("explicit_scaffold_no_checks")
        applied = True
        adoption_mode = "native_gate"

    # 4. Verified (fresh PASS receipt bound to live config_sha256 and mandatory checks)
    verified = False
    if applied and not explicit_scaffold and bundle_status != "invalid":
        if not isinstance(receipt, dict):
            reasons.append("missing_verification_receipt")
        elif receipt.get("status") != "PASS":
            reasons.append(f"verification_not_pass:{receipt.get('status')}")
        elif receipt.get("missing_mandatory_ids"):
            reasons.append("missing_mandatory_ids:" + ",".join(receipt["missing_mandatory_ids"]))
        elif receipt.get("scope_mismatch"):
            reasons.append("scope_mismatch")
        elif live_config_sha and receipt.get("config_sha256") != live_config_sha:
            reasons.append("stale_receipt_config_mismatch")
        else:
            results = receipt.get("results") or []
            if not results:
                reasons.append("empty_verification_results")
            elif any(isinstance(r, dict) and r.get("kind") == "junit" and r.get("tests_executed", 0) <= 0 for r in results):
                reasons.append("junit_zero_executed_tests")
            else:
                passed_ids = {
                    r.get("id") for r in results if isinstance(r, dict) and r.get("status") == "PASS"
                }
                req_ids = set(live_check_ids) | set(mandatory_checks or [])
                missing_req = sorted(req_ids - passed_ids)
                if missing_req:
                    reasons.append("missing_mandatory_checks:" + ",".join(missing_req))
                else:
                    verified = True

    # 5. Ready (policy approval if required)
    approved = True
    if policy_requires_approval:
        approved = False
        if not isinstance(approval, dict) or approval.get("approved") is not True:
            reasons.append("missing_policy_approval")
        elif approval.get("plan_digest") and plan_digest and approval["plan_digest"] != plan_digest:
            reasons.append("stale_approval_plan_mismatch")
        elif approval.get("receipt_run_id") and isinstance(receipt, dict) and approval["receipt_run_id"] != receipt.get("run"):
            reasons.append("stale_approval_receipt_mismatch")
        else:
            approved = True

    if not assessed:
        state = "UNINITIALIZED"
    elif applied and verified and approved:
        state = "READY"
    elif applied and verified:
        state = "VERIFIED"
    elif applied:
        state = "APPLIED"
    elif planned:
        state = "PLANNED"
    else:
        state = "ASSESSED"

    return {
        "version": 1,
        "root": str(target),
        "state": state,
        "target_fingerprint": target_fp,
        "assessment_digest": assessment_digest,
        "plan_digest": plan_digest,
        "incomplete_install": incomplete_install,
        "explicit_scaffold": explicit_scaffold,
        "adoption_mode": adoption_mode,
        "bundle_only": bundle_only,
        "skill_bundle_installed": skill_bundle_installed,
        "bundle_status": bundle_status,
        "invalidation_reasons": reasons,
        "evidence": {
            "assessed": assessed,
            "planned": planned,
            "applied": applied,
            "verified": verified,
            "approved": approved and verified,
        },
    }


def evaluate_transition(current_state, target_state, derived_result):
    """Enforce valid lifecycle transitions against derived evidence."""
    if current_state not in STATE_INDEX or target_state not in STATE_INDEX:
        raise ValueError("Invalid lifecycle state name.")
    cur_idx = STATE_INDEX[current_state]
    tgt_idx = STATE_INDEX[target_state]
    derived_state = derived_result["state"]
    der_idx = STATE_INDEX[derived_state]

    # Downgrade / repair transitions are allowed only down to the evidence-supported state
    if tgt_idx < cur_idx:
        if tgt_idx <= der_idx:
            return {"allowed": True, "transition": f"{current_state}->{target_state}", "reason": "downgrade_or_repair"}
        return {"allowed": False, "reason": "target_exceeds_derived_evidence"}

    # Forward transitions cannot exceed what evidence actually supports
    if tgt_idx > der_idx:
        return {
            "allowed": False,
            "reason": f"insufficient_evidence_for_{target_state}",
            "derived_state": derived_state,
            "invalidation_reasons": derived_result["invalidation_reasons"],
        }

    # Prevent skipping intermediate states unless evidence already covers all of them
    if tgt_idx - cur_idx > 1:
        ev = derived_result["evidence"]
        needed = ("assessed", "planned", "applied", "verified", "approved")
        for step_idx in range(cur_idx, tgt_idx):
            if not ev.get(needed[step_idx]):
                return {"allowed": False, "reason": f"skipped_intermediate_evidence:{needed[step_idx]}"}

    return {"allowed": True, "transition": f"{current_state}->{target_state}", "derived_state": derived_state}


def explore_lifecycle_invariants(derive_fn=None):
    """Bounded exhaustive explorer verifying lifecycle invariants across synthetic evidence vectors."""
    fn = derive_fn or derive_adoption_state
    violations = []
    checked = 0

    with TemporaryDirectory(prefix="kit-inv-") as tmp:
        root = Path(tmp)
        (root / "package.json").write_text('{"scripts":{"test":"ok"}}', encoding="utf-8")
        (root / "package-lock.json").write_text("{}", encoding="utf-8")
        fp = compute_target_fingerprint(root)
        assess = inspect_root(root)
        a_dig = _canonical_sha256(assess)
        plan = {"target_fingerprint": fp, "assessment_digest": a_dig, "checks": ["node-test"]}

        # Case 1: Assessment only -> ASSESSED (cannot reach READY)
        checked += 1
        r1 = fn(root, assessment=assess)
        if r1["state"] != "ASSESSED":
            violations.append(f"Case 1 expected ASSESSED, got {r1['state']}")

        # Case 2: Stale plan -> downgrades to ASSESSED
        checked += 1
        r2 = fn(root, assessment=assess, plan={"target_fingerprint": "stale", "checks": ["node-test"]})
        if STATE_INDEX.get(r2["state"], 99) >= STATE_INDEX["PLANNED"]:
            violations.append(f"Case 2 stale plan reached {r2['state']}")

        # Case 3: Incomplete install (.agent-harness without verify.py) -> cannot reach APPLIED
        checked += 1
        (root / FOLDER).mkdir()
        (root / FOLDER / "checks.json").write_text('{"version":1,"checks":[]}', encoding="utf-8")
        r3 = fn(root, assessment=assess, plan=plan)
        if STATE_INDEX.get(r3["state"], 99) >= STATE_INDEX["APPLIED"]:
            violations.append(f"Case 3 incomplete install reached {r3['state']}")

        # Case 4: Explicit scaffold (empty checks) -> APPLIED only, never VERIFIED/READY
        checked += 1
        (root / FOLDER / "verify.py").write_text("# stub\n", encoding="utf-8")
        scaffold_plan = {"target_fingerprint": fp, "assessment_digest": a_dig, "checks": []}
        # Recompute fp after adding .agent-harness
        fp_scaff = compute_target_fingerprint(root)
        scaffold_plan["target_fingerprint"] = fp_scaff
        r4 = fn(root, assessment=assess, plan=scaffold_plan, receipt={"status": "NOT_RUN", "results": []})
        if STATE_INDEX.get(r4["state"], 99) >= STATE_INDEX["VERIFIED"]:
            violations.append(f"Case 4 explicit scaffold reached {r4['state']}")

        # Case 5: Valid applied checks without receipt -> APPLIED only
        checked += 1
        cfg_bytes = json.dumps({"version": 1, "checks": [{"id": "node-test", "argv": ["npm", "run", "test"]}]}).encode("utf-8")
        (root / FOLDER / "checks.json").write_bytes(cfg_bytes)
        cfg_sha = hashlib.sha256(cfg_bytes).hexdigest()
        fp_app = compute_target_fingerprint(root)
        plan_app = {"target_fingerprint": fp_app, "assessment_digest": a_dig, "checks": ["node-test"]}
        r5 = fn(root, assessment=assess, plan=plan_app, receipt=None)
        if r5["state"] != "APPLIED":
            violations.append(f"Case 5 missing receipt reached {r5['state']}")

        # Case 6: Failed receipt -> cannot reach VERIFIED
        checked += 1
        r6 = fn(root, assessment=assess, plan=plan_app, receipt={"status": "FAIL", "config_sha256": cfg_sha, "results": [{"id": "node-test", "status": "FAIL"}]})
        if STATE_INDEX.get(r6["state"], 99) >= STATE_INDEX["VERIFIED"]:
            violations.append(f"Case 6 failed receipt reached {r6['state']}")

        # Case 7: Missing mandatory check -> cannot reach VERIFIED
        checked += 1
        good_receipt = {"run": "r1", "status": "PASS", "config_sha256": cfg_sha, "results": [{"id": "node-test", "status": "PASS"}]}
        r7 = fn(root, assessment=assess, plan=plan_app, receipt=good_receipt, mandatory_checks=["node-test", "lint"])
        if STATE_INDEX.get(r7["state"], 99) >= STATE_INDEX["VERIFIED"]:
            violations.append(f"Case 7 missing mandatory check reached {r7['state']}")

        # Case 8: Policy requires approval, approval missing -> VERIFIED only, not READY
        checked += 1
        r8 = fn(root, assessment=assess, plan=plan_app, receipt=good_receipt, policy_requires_approval=True, approval=None)
        if r8["state"] != "VERIFIED":
            violations.append(f"Case 8 missing approval reached {r8['state']}")

        # Case 9: Normal full path with approval -> READY
        checked += 1
        p_dig = _canonical_sha256(plan_app)
        r9 = fn(root, assessment=assess, plan=plan_app, receipt=good_receipt, policy_requires_approval=True, approval={"approved": True, "plan_digest": p_dig, "receipt_run_id": "r1"})
        if r9["state"] != "READY":
            violations.append(f"Case 9 normal path expected READY, got {r9['state']}")

    # Case 10: Valid bundle-only .agent-harness/kit/ -> partial adoption (not incomplete_install), never APPLIED/READY
    from tools.skill_bundle import apply_skill_bundle

    with TemporaryDirectory(prefix="kit-inv-bundle-") as btmp:
        broot = Path(btmp)
        (broot / "package.json").write_text('{"scripts":{"test":"ok"}}', encoding="utf-8")
        (broot / "package-lock.json").write_text("{}", encoding="utf-8")
        apply_skill_bundle(broot, skills=["verification-gate"], apply=True)
        checked += 1
        r10 = fn(
            broot,
            receipt={"run": "r-fake", "status": "PASS", "results": [{"id": "node-test", "status": "PASS"}]},
        )
        if (
            r10.get("incomplete_install") is not False
            or r10.get("bundle_only") is not True
            or r10.get("skill_bundle_installed") is not True
            or r10.get("adoption_mode") != "bundle_only"
            or "incomplete_install" in r10.get("invalidation_reasons", [])
            or STATE_INDEX.get(r10["state"], 99) >= STATE_INDEX["APPLIED"]
        ):
            violations.append(f"Case 10 bundle-only violation: {r10}")

    return {"passed": len(violations) == 0, "checked_cases": checked, "violations": violations}
