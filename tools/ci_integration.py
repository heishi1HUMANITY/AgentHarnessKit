"""Read-only existing CI inspection, opt-in integration proposals, and protected-change verification."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re

DEFAULT_PROTECTED_SURFACES = (
    "runner",
    "policy",
    "fixtures",
    "test_skips",
    "model_bounds",
    "expected_ids",
)


def _sha256_obj(obj):
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _extract_github_jobs(text):
    jobs = []
    in_jobs = False
    jobs_indent = None
    job_indent = None
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        stripped = line.strip()
        if not in_jobs:
            if re.match(r"^jobs\s*:", stripped):
                in_jobs = True
                jobs_indent = indent
            continue
        if indent <= jobs_indent:
            break
        m = re.match(r"^([A-Za-z0-9_.-]+)\s*:", stripped)
        if m:
            if job_indent is None or indent == job_indent:
                job_indent = indent
                jobs.append(m.group(1))
    return jobs


def _extract_gitlab_jobs(text):
    reserved = {"stages", "variables", "image", "default", "include", "workflow", "cache", "before_script", "after_script"}
    jobs = []
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#") or line.startswith((" ", "\t", ".")):
            continue
        m = re.match(r"^([A-Za-z0-9_.-]+)\s*:", line)
        if m and m.group(1) not in reserved:
            jobs.append(m.group(1))
    return jobs


def inspect_existing_ci(root):
    """Inspect existing CI workflows read-only and extract preserved job names."""
    target = Path(root).resolve(strict=True)
    workflows = []

    gh_dir = target / ".github" / "workflows"
    if gh_dir.is_dir():
        for wf in sorted(gh_dir.iterdir()):
            if wf.is_file() and wf.suffix.lower() in (".yml", ".yaml"):
                rel = wf.relative_to(target).as_posix()
                jobs = _extract_github_jobs(wf.read_text(encoding="utf-8", errors="replace"))
                workflows.append({"provider": "github-actions", "path": rel, "jobs": jobs})

    gitlab = target / ".gitlab-ci.yml"
    if gitlab.is_file():
        jobs = _extract_gitlab_jobs(gitlab.read_text(encoding="utf-8", errors="replace"))
        workflows.append({"provider": "gitlab-ci", "path": ".gitlab-ci.yml", "jobs": jobs})

    azure = target / "azure-pipelines.yml"
    if azure.is_file():
        workflows.append({"provider": "azure-pipelines", "path": "azure-pipelines.yml", "jobs": ["azure-pipeline"]})

    jenkins = target / "Jenkinsfile"
    if jenkins.is_file():
        stages = re.findall(r"stage\(\s*['\"]([^'\"]+)['\"]\s*\)", jenkins.read_text(encoding="utf-8", errors="replace"))
        workflows.append({"provider": "jenkins", "path": "Jenkinsfile", "jobs": stages or ["jenkins-pipeline"]})

    preserved_jobs = []
    for wf in workflows:
        for j in wf["jobs"]:
            if j not in preserved_jobs:
                preserved_jobs.append(j)
    return {
        "has_existing_ci": bool(workflows),
        "workflows": workflows,
        "preserved_jobs": preserved_jobs,
    }


PINNED_CHECKOUT_ACTION = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1"
PINNED_SETUP_PYTHON_ACTION = "actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0"
_SAFE_EXTERNAL_POLICY_PATH_RE = re.compile(r"^(?:\$RUNNER_TEMP|\$\{RUNNER_TEMP\}|)/[A-Za-z0-9_./-]+$")


def _validate_external_gate_policy_path(gate_policy_path):
    if not isinstance(gate_policy_path, str) or not gate_policy_path:
        raise ValueError("gate_policy_path must be a non-empty string when provided.")
    lowered = gate_policy_path.lower()
    if any(ch in gate_policy_path for ch in ("\n", "\r", ";", "&", "|", "`", ">", "<", "'", '"', " ", "\t")):
        raise ValueError("gate_policy_path must not contain whitespace, newlines, or shell metacharacters.")
    if "$(" in gate_policy_path or "github_workspace" in lowered or "github.workspace" in lowered:
        raise ValueError("gate_policy_path must not reference PR workspace variables or command substitutions.")
    if ".." in gate_policy_path.split("/") or ".agent-harness" in lowered.split("/"):
        raise ValueError("gate_policy_path must stay outside .agent-harness and must not contain '..'.")
    if lowered.endswith("/ci-policy.json") or lowered == "ci-policy.json":
        raise ValueError("Do not pass ci-policy.json to verify.py --policy; keep ci-verify policy separate.")
    if not _SAFE_EXTERNAL_POLICY_PATH_RE.fullmatch(gate_policy_path):
        raise ValueError(
            "gate_policy_path must be an external trusted path ($RUNNER_TEMP/<rel>, ${RUNNER_TEMP}/<rel>, or absolute path)."
        )
    return gate_policy_path


def _minimal_workflow_yaml(gate_policy_path=None):
    verify_cmd = "python .agent-harness/verify.py"
    if gate_policy_path is not None:
        safe_path = _validate_external_gate_policy_path(gate_policy_path)
        verify_cmd = f"python .agent-harness/verify.py --policy {safe_path}"
    return (
        "name: AgentHarness Gate\n\n"
        "on:\n"
        "  pull_request:\n"
        "  push:\n"
        "    branches: [main]\n\n"
        "permissions:\n"
        "  contents: read\n\n"
        "jobs:\n"
        "  harness-gate:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        f"      - uses: {PINNED_CHECKOUT_ACTION}\n"
        f"      - uses: {PINNED_SETUP_PYTHON_ACTION}\n"
        "        with:\n"
        "          python-version: '3.12'\n"
        "      # Never pass a PR-workspace policy file or ci-policy.json to verify.py --policy.\n"
        "      # To enforce a Team Policy (schemas/team-policy.schema.json), fetch it from the\n"
        "      # protected base branch or an external store into $RUNNER_TEMP before running verify.py.\n"
        "      # Run protected-surface kit.py ci-verify (schemas/ci-policy.schema.json) separately.\n"
        f"      - run: {verify_cmd}\n"
    )


def propose_ci_integration(root, policy=None):
    """Build an opt-in, non-mutating CI integration proposal preserving existing jobs."""
    existing = inspect_existing_ci(root)
    pol = validate_ci_policy(policy) if policy is not None else {}
    required_jobs = list(pol.get("required_jobs") or existing["preserved_jobs"] or ["harness-gate"])
    if "harness-gate" not in required_jobs:
        required_jobs.append("harness-gate")

    if existing["has_existing_ci"]:
        proposal_kind = "existing_workflow_proposal"
        target_workflow = existing["workflows"][0]["path"]
        note = (
            "Preserve all existing CI jobs verbatim and add an opt-in `harness-gate` job "
            "as a separate non-destructive reviewable change."
        )
    else:
        proposal_kind = "minimal_new_workflow"
        target_workflow = ".github/workflows/agent-harness-gate.yml"
        note = (
            "No existing CI found. Propose a minimal opt-in workflow running only the target "
            "harness gate (never coupled to AgentHarnessKit's own kit-ci.yml)."
        )

    return {
        "version": 1,
        "mutated": False,
        "opt_in_required": True,
        "kit_ci_isolated": True,
        "pinned_actions": True,
        "policy_trust_boundary": {
            "gate_policy_schema": "schemas/team-policy.schema.json",
            "gate_policy_source": "external_or_protected_base_only",
            "protected_surface_policy_schema": "schemas/ci-policy.schema.json",
            "protected_surface_check_command": "kit.py ci-verify",
            "never_read_pr_workspace_policy": True,
        },
        "proposal_kind": proposal_kind,
        "target_workflow": target_workflow,
        "existing_ci": existing,
        "preserved_jobs": existing["preserved_jobs"],
        "required_jobs": required_jobs,
        "proposed_job": {
            "id": "harness-gate",
            "command": "python .agent-harness/verify.py",
            "runs_on": "ubuntu-latest",
        },
        "proposed_workflow_yaml": _minimal_workflow_yaml(),
        "note": note,
    }


def validate_ci_policy(policy):
    """Validate trusted CI policy structure and fail closed on missing or invalid fields."""
    if not isinstance(policy, dict):
        raise ValueError("CI policy must be a JSON object.")
    if type(policy.get("version")) is not int or policy["version"] != 1:
        raise ValueError("CI policy version must be 1.")
    for key in ("required_jobs", "protected_surfaces", "owner_authority_source"):
        if key not in policy:
            raise ValueError(f"CI policy missing required field: {key}")
    if not isinstance(policy["required_jobs"], list) or not all(isinstance(x, str) and x for x in policy["required_jobs"]):
        raise ValueError("CI policy required_jobs must be a list of non-empty strings.")
    if not isinstance(policy["protected_surfaces"], list) or not policy["protected_surfaces"] or not all(
        isinstance(x, str) and x for x in policy["protected_surfaces"]
    ):
        raise ValueError("CI policy protected_surfaces must be a non-empty list of strings.")
    if not isinstance(policy["owner_authority_source"], str) or not policy["owner_authority_source"]:
        raise ValueError("CI policy owner_authority_source must be a non-empty string.")
    return policy


def evaluate_protected_changes(
    baseline_manifest,
    candidate_manifest,
    receipt,
    approval=None,
    policy=None,
    external_checks=None,
):
    """Compare protected surfaces against a trusted baseline and verify owner approval & CI jobs."""
    pol = validate_ci_policy(policy) if policy else {}
    surfaces = list(dict.fromkeys(pol.get("protected_surfaces") or DEFAULT_PROTECTED_SURFACES))
    required_jobs = list(pol.get("required_jobs") or [])
    required_external = list(pol.get("external_or_device_checks") or [])
    expected_authority = pol.get("owner_authority_source")

    base_surfaces = baseline_manifest.get("surfaces") or {}
    cand_surfaces = candidate_manifest.get("surfaces") or {}

    protected_changes = []
    for surface in surfaces:
        b_val = base_surfaces.get(surface)
        c_val = cand_surfaces.get(surface)
        b_dig = _sha256_obj(b_val)
        c_dig = _sha256_obj(c_val)
        if b_dig != c_dig:
            protected_changes.append({
                "surface": surface,
                "baseline_digest": b_dig,
                "candidate_digest": c_dig,
            })

    reasons = []
    self_review = False
    cand_rev = candidate_manifest.get("revision")
    cand_diff_digest = candidate_manifest.get("diff_digest")
    if not isinstance(cand_rev, str) or not cand_rev:
        reasons.append("missing_candidate_revision")
    if not isinstance(cand_diff_digest, str) or not cand_diff_digest:
        reasons.append("missing_candidate_diff_digest")

    # Reject candidate-controlled policy digest override
    if pol.get("policy_digest"):
        if candidate_manifest.get("policy_digest") != pol.get("policy_digest"):
            reasons.append("candidate_controlled_policy_digest")
        if isinstance(receipt, dict) and receipt.get("policy_digest") != pol.get("policy_digest"):
            reasons.append("receipt_policy_digest_mismatch")

    # Validate receipt freshness and status
    if not isinstance(receipt, dict) or receipt.get("status") != "PASS":
        reasons.append("receipt_not_pass")
    else:
        if not cand_rev or receipt.get("revision") != cand_rev:
            reasons.append("stale_receipt_revision")
        if not cand_diff_digest or receipt.get("diff_digest") != cand_diff_digest:
            reasons.append("stale_receipt_diff")

    # Validate required CI jobs (never allow silent skip)
    ci_jobs = (receipt or {}).get("ci_jobs") or {}
    for job in required_jobs:
        state = ci_jobs.get(job)
        if state != "pass":
            reasons.append(f"required_job_not_passed:{job}:{state or 'missing'}")

    # Validate external or device checks
    observed_external = dict((receipt or {}).get("external_checks") or {})
    if external_checks:
        observed_external.update(external_checks)
    missing_external = []
    for ext in required_external:
        if observed_external.get(ext) != "pass":
            missing_external.append(ext)
            reasons.append(f"missing_external_or_device_check:{ext}")

    # Evaluate owner approval when protected surfaces changed
    if protected_changes:
        if not isinstance(approval, dict):
            reasons.append("missing_owner_approval")
        else:
            auth_src = approval.get("authority_source")
            if auth_src in ("candidate", "candidate_workspace", "candidate_controlled") or approval.get("stored_in_candidate"):
                reasons.append("candidate_controlled_approval_authority")
            if expected_authority and auth_src != expected_authority:
                reasons.append("untrusted_approval_authority_source")

            if approval.get("reviewer_kind") == "self" or approval.get("self_review") is True:
                self_review = True
                reasons.append("self_review_cannot_grant_unqualified_pass")

            if approval.get("decision") != "approved":
                reasons.append(f"approval_not_approved:{approval.get('decision') or 'missing'}")

            if cand_rev and approval.get("reviewed_revision") != cand_rev:
                reasons.append("post_approval_revision_change")
            if cand_diff_digest and approval.get("reviewed_diff_digest") != cand_diff_digest:
                reasons.append("post_approval_diff_change")

            approved_surfaces = approval.get("approved_surfaces")
            if isinstance(approved_surfaces, list):
                changed_names = {c["surface"] for c in protected_changes}
                uncovered = sorted(changed_names - set(approved_surfaces))
                if uncovered:
                    reasons.append("unapproved_protected_surfaces:" + ",".join(uncovered))

    if reasons:
        status = "SELF_REVIEW_ONLY" if self_review and len(reasons) == 1 else "BLOCKED"
        unqualified_pass = False
    else:
        status = "PASS"
        unqualified_pass = True

    return {
        "version": 1,
        "status": status,
        "unqualified_pass": unqualified_pass,
        "self_review": self_review,
        "protected_changes": protected_changes,
        "missing_external_checks": missing_external,
        "preserved_jobs": [j for j in sorted(ci_jobs) if ci_jobs.get(j) == "pass"],
        "reasons": reasons,
        "audit_summary": {
            "baseline_revision": baseline_manifest.get("revision"),
            "candidate_revision": cand_rev,
            "diff_digest": cand_diff_digest,
            "receipt_revision": (receipt or {}).get("revision"),
            "approval_revision": (approval or {}).get("reviewed_revision") if isinstance(approval, dict) else None,
            "approval_diff_digest": (approval or {}).get("reviewed_diff_digest") if isinstance(approval, dict) else None,
            "owner_authority_source": expected_authority,
        },
    }
