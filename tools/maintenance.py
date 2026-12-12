"""Read-only harness diagnostics and non-destructive reviewed upgrades."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

from tools.installer import validate_output_path, validate_target_root
from tools.kit import FOLDER, compute_input_snapshot, inspect_root, regular

KIT = Path(__file__).resolve().parents[1]


def _sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def _canonical_sha256(obj):
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return _sha256_bytes(raw)


def _is_known_legacy_verify(raw_bytes):
    text = raw_bytes.decode("utf-8", errors="replace")
    return (
        '"""Run the reviewed local checks. Print one receipt to stdout, progress to stderr."""' in text
        and "HERE = Path(__file__).resolve().parent" in text
        and "load_checks" in text
        and "missing_mandatory_ids" not in text
    )


def _harness_snapshot(root):
    snap = compute_input_snapshot(root)
    for fname in ("checks.json", "verify.py"):
        p = root / FOLDER / fname
        snap[f"{FOLDER}/{fname}"] = _sha256_bytes(p.read_bytes()) if regular(p) else None
    return snap


def diagnose_harness(root, policy=None):
    """Read-only diagnostic of an installed harness without writing or executing target scripts."""
    target = Path(root).resolve(strict=True)
    harness_dir = target / FOLDER
    issues = []
    recommendations = []

    agents_path = target / "AGENTS.md"
    if regular(agents_path):
        atext = agents_path.read_text(encoding="utf-8", errors="replace")
        guidance_status = "present_referenced" if (FOLDER in atext or "verify.py" in atext) else "present_unreferenced"
    else:
        guidance_status = "absent"

    if not os.path.lexists(harness_dir):
        return {
            "status": "NOT_INSTALLED",
            "template_status": "missing",
            "configured_checks": [],
            "missing_checks": [],
            "obsolete_checks": [],
            "moved_modules": [],
            "guidance_status": guidance_status,
            "issues": ["No .agent-harness directory found."],
            "recommendations": ["Run kit.py plan and kit.py apply to install a harness."],
        }

    checks_path = harness_dir / "checks.json"
    verify_path = harness_dir / "verify.py"
    if not harness_dir.is_dir() or not regular(checks_path) or not regular(verify_path):
        return {
            "status": "INCOMPLETE",
            "template_status": "missing" if not regular(verify_path) else "present",
            "configured_checks": [],
            "missing_checks": [],
            "obsolete_checks": [],
            "moved_modules": [],
            "guidance_status": guidance_status,
            "issues": ["Incomplete .agent-harness installation (missing checks.json or verify.py)."],
            "recommendations": ["Run kit.py recover or repair missing files before upgrading."],
        }

    try:
        cfg = json.loads(checks_path.read_text(encoding="utf-8"))
        if not isinstance(cfg, dict) or cfg.get("version") not in (1, 2) or not isinstance(cfg.get("checks"), list):
            raise ValueError("invalid checks.json")
    except (OSError, ValueError):
        return {
            "status": "INCOMPLETE",
            "template_status": "present",
            "configured_checks": [],
            "missing_checks": [],
            "obsolete_checks": [],
            "moved_modules": [],
            "guidance_status": guidance_status,
            "issues": ["Invalid checks.json configuration."],
            "recommendations": ["Fix or recover checks.json before running verify.py."],
        }

    tpl_bytes = (KIT / "templates/verify.py").read_bytes()
    cur_verify_bytes = verify_path.read_bytes()
    if cur_verify_bytes == tpl_bytes:
        template_status = "current"
    elif _is_known_legacy_verify(cur_verify_bytes):
        template_status = "outdated_known"
        issues.append("verify.py uses an older kit template.")
        recommendations.append("Run upgrade-plan to update verify.py while retaining custom checks.")
    else:
        template_status = "manually_edited"
        issues.append("verify.py was manually edited and differs from known templates.")
        recommendations.append("Resolve verify.py customization manually before replacing.")

    configured = [c["id"] for c in cfg["checks"] if isinstance(c, dict) and "id" in c]
    obsolete = []
    for chk in cfg["checks"]:
        argv = chk.get("argv") or []
        for arg in argv:
            if isinstance(arg, str) and arg.endswith((".py", ".php")) and not arg.startswith("-") and "/" in arg:
                if not (target / arg).exists():
                    obsolete.append(chk["id"])

    inv = inspect_root(target)
    moved_modules = [
        mod for mod in sorted(inv.get("nested", {}))
        if not any(mod in " ".join(c.get("argv", [])) for c in cfg["checks"])
    ]
    missing_checks = []
    if policy:
        req_ids = [c["id"] for c in policy.get("mandatory_checks", [])]
        missing_checks = [cid for cid in req_ids if cid not in configured]
        if missing_checks:
            issues.append(f"Missing mandatory policy checks: {missing_checks}")
    elif not configured:
        missing_checks = sorted(inv.get("candidates", {}).keys())
        if missing_checks:
            issues.append("checks.json has no configured checks while stack candidates exist.")

    if guidance_status == "present_unreferenced":
        issues.append("AGENTS.md does not reference .agent-harness.")
        recommendations.append("Add a reference to .agent-harness/verify.py in AGENTS.md.")

    if template_status == "manually_edited":
        status = "CONFLICT"
    elif template_status == "outdated_known" or cfg.get("version") == 1 or missing_checks or obsolete:
        status = "OUTDATED"
    else:
        status = "CURRENT"

    return {
        "status": status,
        "template_status": template_status,
        "config_version": cfg["version"],
        "configured_checks": configured,
        "missing_checks": missing_checks,
        "obsolete_checks": obsolete,
        "moved_modules": moved_modules,
        "guidance_status": guidance_status,
        "issues": issues,
        "recommendations": recommendations,
    }


def plan_upgrade(root, policy=None, policy_digest=None):
    """Build a non-destructive reviewed upgrade plan without mutating target."""
    target = validate_target_root(root, kit_root=KIT)
    diag = diagnose_harness(target, policy=policy)
    if diag["status"] in ("NOT_INSTALLED", "INCOMPLETE"):
        raise ValueError(f"Cannot plan upgrade when harness status is {diag['status']}.")

    conflicts = []
    if diag["template_status"] == "manually_edited":
        conflicts.append(".agent-harness/verify.py")

    checks_path = target / FOLDER / "checks.json"
    cfg = json.loads(checks_path.read_text(encoding="utf-8"))
    changes = {}
    tpl_verify = (KIT / "templates/verify.py").read_text(encoding="utf-8")
    if diag["template_status"] == "outdated_known":
        changes[f"{FOLDER}/verify.py"] = tpl_verify

    if cfg.get("version") == 1:
        upgraded_checks = [
            {"id": c["id"], "argv": c["argv"], "kind": c.get("kind", "command")}
            for c in cfg["checks"]
        ]
        new_cfg = {"version": 2, "checks": upgraded_checks}
        changes[f"{FOLDER}/checks.json"] = json.dumps(new_cfg, indent=2) + "\n"

    status = "CONFLICT" if conflicts else ("ALREADY_CURRENT" if not changes else "UPGRADE_PLANNED")
    body = {
        "version": 1,
        "status": status,
        "target_root_sha256": _sha256_bytes(str(target).encode("utf-8")),
        "input_snapshot": _harness_snapshot(target),
        "policy_digest": policy_digest,
        "conflicts": conflicts,
        "retained_checks": [c["id"] for c in cfg["checks"]],
        "outputs": {k: _sha256_bytes(v.encode("utf-8")) for k, v in sorted(changes.items())},
        "changes": changes,
        "rollback_actions": [f"Restore previous {k} from VCS or backup." for k in sorted(changes)],
    }
    body["plan_digest"] = _canonical_sha256({k: v for k, v in body.items() if k != "changes"})
    return body


def apply_upgrade(root, upgrade_plan, policy_digest=None, apply=False):
    """Verify exact upgrade plan bindings and apply non-destructive changes when authorized."""
    target = validate_target_root(root, kit_root=KIT)
    check_copy = {k: v for k, v in upgrade_plan.items() if k not in ("plan_digest", "changes")}
    if _canonical_sha256(check_copy) != upgrade_plan.get("plan_digest"):
        raise ValueError("Upgrade plan digest mismatch (plan was tampered with).")
    if upgrade_plan.get("target_root_sha256") != _sha256_bytes(str(target).encode("utf-8")):
        raise ValueError("Upgrade plan target_root_sha256 does not match target.")
    if upgrade_plan.get("input_snapshot") != _harness_snapshot(target):
        raise ValueError("Target manifests or harness files changed since upgrade-plan; re-run upgrade-plan.")
    if upgrade_plan.get("policy_digest") != policy_digest:
        raise ValueError("Policy changed since upgrade-plan; re-run upgrade-plan.")
    changes = upgrade_plan.get("changes")
    if not isinstance(changes, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in changes.items()):
        raise ValueError("Upgrade plan changes must be a mapping of path to text.")
    actual_outputs = {k: _sha256_bytes(v.encode("utf-8")) for k, v in sorted(changes.items())}
    if actual_outputs != upgrade_plan.get("outputs"):
        raise ValueError("Upgrade plan changes do not match reviewed outputs digest.")
    if upgrade_plan.get("conflicts"):
        return {
            "status": "CONFLICT",
            "conflicts": upgrade_plan["conflicts"],
            "mutated": False,
        }
    if not changes:
        return {"status": "ALREADY_CURRENT", "updated": [], "mutated": False}
    if not apply:
        return {
            "status": "PREVIEW",
            "would_update": sorted(changes.keys()),
            "retained_checks": upgrade_plan["retained_checks"],
            "mutated": False,
        }

    updated = []
    for rel, content in sorted(changes.items()):
        dest = validate_output_path(target, rel)
        dest.write_text(content, encoding="utf-8", newline="\n")
        updated.append(rel)
    return {
        "status": "UPGRADED",
        "updated": updated,
        "retained_checks": upgrade_plan["retained_checks"],
        "mutated": bool(updated),
    }
