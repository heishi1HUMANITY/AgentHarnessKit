"""Bounded executable lifecycle conformance model and bidirectional trace verifier."""
from __future__ import annotations

from tools.lifecycle import STATES

ORDERED_STATES = STATES  # ("UNINITIALIZED", "ASSESSED", "PLANNED", "APPLIED", "VERIFIED", "READY")

ASSUMPTIONS = (
    "Single-target local workspace evaluated sequentially per step.",
    "Real CLI commands (kit.py, verify.py) are the ground-truth implementation under test.",
    "Live third-party PHP/Composer binaries are labeled UNEXECUTED_HOST_DEPENDENCY_ABSENT when not installed; synthetic Laravel gate tests cover the contract.",
)

UNCOVERED_TRANSITIONS = (
    "Concurrent multi-actor mutations on the same .agent-harness directory.",
    "Live remote GitHub branch-protection enforcement (mocked/local fixtures only).",
)


def next_model_state(state, action, *, scaffold_only=False, require_approval=False):
    """Return expected next lifecycle state for a bounded model action."""
    if state not in ORDERED_STATES:
        raise ValueError(f"Unknown model state: {state}")

    if action == "assess":
        return "ASSESSED" if state == "UNINITIALIZED" else state
    if action == "plan":
        if state in ("ASSESSED", "PLANNED"):
            return "PLANNED"
        raise ValueError(f"Illegal plan from {state}")
    if action == "apply":
        if state == "PLANNED":
            return "APPLIED"
        raise ValueError(f"Illegal apply from {state}")
    if action == "verify_pass":
        if state in ("APPLIED", "VERIFIED"):
            if scaffold_only:
                return "APPLIED"
            return "APPLIED" if require_approval else "READY"
        raise ValueError(f"Illegal verify_pass from {state}")
    if action == "verify_fail":
        if state in ("APPLIED", "VERIFIED", "READY"):
            return "APPLIED"
        raise ValueError(f"Illegal verify_fail from {state}")
    if action == "approve":
        if state in ("VERIFIED", "READY"):
            return "READY"
        if state == "APPLIED" and not scaffold_only:
            return "READY"
        raise ValueError(f"Illegal approve from {state}")
    if action == "corrupt_install":
        if state in ("APPLIED", "VERIFIED", "READY"):
            return "PLANNED"
        return state
    if action == "recover":
        if state in ("PLANNED", "APPLIED"):
            return "ASSESSED"
        raise ValueError(f"Illegal recover from {state}")
    raise ValueError(f"Unknown model action: {action}")


def validate_trace_against_model(trace, *, scaffold_only=False, require_approval=False):
    """Validate an observed CLI/gate trace against the bounded lifecycle model."""
    if not trace:
        raise ValueError("Trace cannot be empty.")
    state = trace[0].get("state")
    if state not in ("UNINITIALIZED", "ASSESSED"):
        raise ValueError(f"Trace must start at UNINITIALIZED or ASSESSED, got {state}")
    for idx, step in enumerate(trace[1:], start=1):
        action = step.get("action")
        observed = step.get("state")
        expected = next_model_state(
            state,
            action,
            scaffold_only=scaffold_only,
            require_approval=require_approval,
        )
        # When approval is required and verify_pass happened, lifecycle may report VERIFIED before approve
        allowed = {expected}
        if action == "verify_pass" and require_approval and not scaffold_only:
            allowed.add("VERIFIED")
        if observed not in allowed:
            raise ValueError(
                f"Conformance mismatch at step {idx} ({action} from {state}): expected {sorted(allowed)}, got {observed}"
            )
        state = observed
    return {"status": "CONFORMANT", "final_state": state, "steps": len(trace)}


def generate_model_scenarios():
    """Return bounded model-derived scenarios for driving the real CLI and gate."""
    return [
        {
            "id": "happy-path-to-ready",
            "scaffold_only": False,
            "require_approval": True,
            "actions": ["assess", "plan", "apply", "verify_pass", "approve"],
            "expected_final": "READY",
        },
        {
            "id": "scaffold-only-capped-at-applied",
            "scaffold_only": True,
            "require_approval": False,
            "actions": ["assess", "plan", "apply"],
            "expected_final": "APPLIED",
        },
        {
            "id": "corrupt-recover-and-reapply",
            "scaffold_only": False,
            "require_approval": False,
            "actions": ["assess", "plan", "apply", "corrupt_install", "recover"],
            "expected_final": "ASSESSED",
        },
    ]


def execution_environment_report(has_php=False, has_composer=False):
    """Explicitly label executed vs unexecuted environment-dependent scenarios."""
    return {
        "core_stdlib_suite": "EXECUTED_LOCAL",
        "synthetic_laravel_gate": "EXECUTED_SYNTHETIC",
        "live_php_composer_binary": (
            "EXECUTED_LIVE" if (has_php and has_composer) else "UNEXECUTED_HOST_DEPENDENCY_ABSENT"
        ),
        "assumptions": list(ASSUMPTIONS),
        "uncovered_transitions": list(UNCOVERED_TRANSITIONS),
    }
