"""Automated issue triage, deduplication, dependency wiring, and wave validation."""
from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import subprocess

from tools.backlog import (
    DEFAULT_PHASE_ORDER,
    analyze_backlog,
    detect_github_remote,
    detect_github_repo,
    fetch_github_backlog,
    normalize_snapshot,
    resolve_phase_rank,
)
from tools.workflow_config import (
    DEFAULT_GITHUB_HOSTS,
    DEFAULT_WORKFLOW_CONFIG,
    validate_hostname,
    validate_priority_config,
    validate_workflow_config,
)

PREVENTION_LAYERS = (
    "representation",
    "static_check",
    "executable_test",
    "bounded_model",
    "prose_policy",
)
VALID_PRIORITIES = ("P0", "P1", "P2")


def _effective_config(workflow_config=None):
    if workflow_config is None:
        return copy.deepcopy(DEFAULT_WORKFLOW_CONFIG)
    return validate_workflow_config(workflow_config)


def _canonical_priority(raw_priority, priority_config=None):
    if not isinstance(raw_priority, str) or not raw_priority.strip():
        return None
    norm = validate_priority_config(priority_config)
    by_upper = {name.upper(): name for name in norm["order"]}
    return by_upper.get(raw_priority.strip().upper())


def _canonical_hash(obj):
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:16]


def compute_idempotency_key(proposal):
    """Compute a deterministic idempotency key for a triage proposal."""
    if proposal.get("idempotency_key"):
        return str(proposal["idempotency_key"]).strip()
    return "ahktriage-" + _canonical_hash({
        "title": proposal.get("title", "").strip().lower(),
        "track": proposal.get("track", "").strip().lower(),
        "area": proposal.get("area", "").strip().lower(),
    })


def render_issue_body(proposal, idempotency_key=None):
    """Render a structured issue body preserving track, area, acceptance criteria, layer, and idempotency marker."""
    key = idempotency_key or compute_idempotency_key(proposal)
    lines = []
    if proposal.get("parent"):
        lines.append(f"Parent: #{proposal['parent']}")
        lines.append("")
    track = str(proposal.get("track", "")).strip()
    area = str(proposal.get("area", "")).strip()
    if track or area:
        if track:
            lines.append(f"- Track: `{track}`")
        if area:
            lines.append(f"- Area: `{area}`")
        lines.append("")
    lines.append("## Observed behavior")
    lines.append(proposal["observed_behavior"].strip())
    lines.append("")
    lines.append("## Evidence paths")
    for path in proposal["evidence_paths"]:
        lines.append(f"- `{path}`")
    lines.append("")
    lines.append("## Acceptance criteria")
    for ac in proposal["acceptance_criteria"]:
        lines.append(f"- [ ] {ac}")
    lines.append("")
    lines.append("## Lowest practical prevention layer")
    lines.append(f"- `{proposal['prevention_layer']}`")
    lines.append("")
    lines.append("## Verification steps")
    for step in proposal["verification_steps"]:
        lines.append(f"- `{step}`")
    if proposal.get("priority_preferences"):
        lines.append("")
        lines.append("## Priority preferences (non-blocking)")
        for pref in proposal["priority_preferences"]:
            lines.append(f"- {pref}")
    lines.append("")
    lines.append(f"<!-- idempotency-key: {key} -->")
    return "\n".join(lines) + "\n"


def _resolve_milestone(raw_milestone, milestones):
    if not raw_milestone:
        return None
    if isinstance(raw_milestone, dict):
        num = raw_milestone.get("number")
        title = raw_milestone.get("title", "")
        for ms in milestones:
            if ms.get("number") == num or (title and ms.get("title", "").lower() == title.lower()):
                return ms
        return None
    if isinstance(raw_milestone, str):
        needle = raw_milestone.strip().lower()
        for ms in milestones:
            if ms.get("title", "").strip().lower() == needle:
                return ms
        for ms in milestones:
            if ms.get("title", "").strip().lower().startswith(needle):
                return ms
    return None


def _extract_pref_issue_ids(priority_preferences):
    ids = set()
    for pref in priority_preferences or []:
        if type(pref) is int and pref >= 1:
            ids.add(pref)
        elif isinstance(pref, str):
            for match in re.findall(r"#(\d+)", pref):
                ids.add(int(match))
            if pref.strip().isdigit():
                ids.add(int(pref.strip()))
    return ids


def _tokenize(text):
    return {t for t in re.findall(r"[a-z0-9_]+", text.lower()) if len(t) >= 3}


def _build_synthetic_backlog(proposal, resolved_ms, context, temp_id):
    base_snap = context.get("backlog")
    if base_snap is None:
        base_snap = {
            "version": 1,
            "source": "fixture",
            "complete": True,
            "issues": context.get("issues", []),
        }
    snap = copy.deepcopy(base_snap)
    issues = snap.get("issues", [])
    by_id = {item["id"]: item for item in issues}

    target_id = proposal.get("reuses_issue") or temp_id
    blocked_by = list(proposal.get("blocked_by") or [])
    if target_id in by_id:
        existing_deps = [
            d["id"] if isinstance(d, dict) else d
            for d in by_id[target_id].get("blocked_by", [])
        ]
        by_id[target_id]["blocked_by"] = sorted(set(existing_deps) | set(blocked_by))
    else:
        issues.append({
            "id": target_id,
            "title": proposal["title"],
            "state": "open",
            "labels": list(proposal.get("labels") or []),
            "priority": proposal["priority"],
            "milestone": resolved_ms,
            "phase": resolved_ms["title"] if resolved_ms else None,
            "blocked_by": blocked_by,
            "is_checkpoint": bool(proposal.get("is_checkpoint", False)),
            "group": proposal.get("group") or proposal.get("area"),
        })
        by_id[target_id] = issues[-1]

    for dep_id in proposal.get("blocks") or []:
        if dep_id in by_id:
            dep_item = by_id[dep_id]
            existing_deps = [
                d["id"] if isinstance(d, dict) else d
                for d in dep_item.get("blocked_by", [])
            ]
            if target_id not in existing_deps:
                existing_deps.append(target_id)
            dep_item["blocked_by"] = existing_deps

    snap["issues"] = issues
    return snap, target_id


def suggest_p2_group(proposal, context, workflow_config=None):
    """Suggest ready, related, non-checkpoint wave-priority peers for an explicit wave."""
    cfg = _effective_config(workflow_config)
    prio_cfg = cfg["priorities"]
    wave_priority = prio_cfg.get("wave_priority")
    canon_prio = _canonical_priority(proposal.get("priority"), prio_cfg)
    if not wave_priority or canon_prio != wave_priority or proposal.get("is_checkpoint"):
        return []
    backlog = context.get("backlog")
    if not backlog:
        return []
    eff_phase_order = context.get("phase_order") or (cfg["phase_order"] if workflow_config is not None else None)
    analysis = analyze_backlog(backlog, phase_order=eff_phase_order, priority_config=prio_cfg)
    if analysis["status"] != "OK":
        return []
    resolved_ms = _resolve_milestone(proposal.get("milestone"), context.get("milestones", []))
    phase_order = analysis["phase_order"]
    prop_phase, _ = resolve_phase_rank(
        {"milestone": resolved_ms, "title": proposal.get("title", ""), "labels": proposal.get("labels", [])},
        phase_order,
        phase_order == list(DEFAULT_PHASE_ORDER),
    )
    prop_group = (proposal.get("group") or proposal.get("area") or "").strip().lower()
    if not prop_group:
        return []
    peers = []
    for item in analysis["ready"]:
        if item["priority"] == wave_priority and not item["is_checkpoint"]:
            if item["phase_rank"] == prop_phase and (item.get("group") or "").lower() == prop_group:
                peers.append({"id": item["id"], "title": item["title"]})
    return peers[:3]


def validate_proposal(proposal, context, workflow_config=None):
    """Validate proposal fields, milestone policy, priority config, dependency direction, and cycle safety."""
    errors = []
    if not isinstance(proposal, dict) or proposal.get("version") != 1:
        return {"valid": False, "errors": ["Proposal must be a JSON object with version 1."]}

    cfg = _effective_config(workflow_config)
    prio_cfg = cfg["priorities"]
    if workflow_config is not None:
        milestones_required = cfg["milestones"]["required"]
    elif "milestones_required" in context:
        milestones_required = bool(context["milestones_required"])
    else:
        milestones_required = True

    for field in ("title", "track", "area", "observed_behavior"):
        val = proposal.get(field)
        if not isinstance(val, str) or not val.strip():
            errors.append(f"Missing or empty '{field}'.")
    canon_prio = _canonical_priority(proposal.get("priority"), prio_cfg)
    if canon_prio is None:
        errors.append(f"priority must be one of {', '.join(prio_cfg['order'])}.")
    if proposal.get("prevention_layer") not in PREVENTION_LAYERS:
        errors.append("Invalid prevention_layer.")
    for list_field in ("evidence_paths", "acceptance_criteria", "verification_steps"):
        val = proposal.get(list_field)
        if not isinstance(val, list) or not val or not all(isinstance(x, str) and x.strip() for x in val):
            errors.append(f"{list_field} must be a non-empty list of strings.")

    milestones = context.get("milestones", [])
    raw_ms = proposal.get("milestone")
    has_explicit_ms = raw_ms is not None and (not isinstance(raw_ms, str) or bool(raw_ms.strip()))
    resolved_ms = _resolve_milestone(raw_ms, milestones) if has_explicit_ms else None
    if has_explicit_ms and resolved_ms is None:
        errors.append("missing_milestone: milestone is missing or does not exist in tracker context.")
    elif not has_explicit_ms and milestones_required:
        errors.append("missing_milestone: milestone is missing or does not exist in tracker context.")

    blocked_by = list(proposal.get("blocked_by") or [])
    blocks = list(proposal.get("blocks") or [])
    pref_ids = _extract_pref_issue_ids(proposal.get("priority_preferences"))

    if set(blocked_by) & set(blocks):
        errors.append("wrong_direction: same issue cannot appear in both blocked_by and blocks.")
    if (set(blocked_by) | set(blocks)) & pref_ids:
        errors.append("priority_preference_conflated: priority_preferences must not be wired as technical blockers.")

    self_id = proposal.get("reuses_issue")
    if self_id is not None and (self_id in blocked_by or self_id in blocks):
        errors.append("wrong_direction: issue cannot block or be blocked by itself.")

    # Check direction against existing graph & phase order
    existing_issues = {item["id"]: item for item in context.get("issues", [])}
    eff_phase_order = context.get("phase_order") or (cfg["phase_order"] if workflow_config is not None else None)
    phase_order = list(eff_phase_order or DEFAULT_PHASE_ORDER)
    using_default = eff_phase_order is None
    prop_phase, _ = resolve_phase_rank(
        {"milestone": resolved_ms, "title": proposal.get("title", ""), "labels": proposal.get("labels", [])},
        phase_order,
        using_default,
    )

    for prereq_id in blocked_by:
        prereq = existing_issues.get(prereq_id)
        if prereq:
            prereq_deps = [d["id"] if isinstance(d, dict) else d for d in prereq.get("blocked_by", [])]
            if self_id and self_id in prereq_deps:
                errors.append(f"wrong_direction: #{prereq_id} is already blocked by #{self_id}.")
            prereq_phase, _ = resolve_phase_rank(prereq, phase_order, using_default)
            if prop_phase < prereq_phase < 1_000_000:
                errors.append(
                    f"wrong_direction: prerequisite #{prereq_id} is in a later phase than proposal."
                )

    for dep_id in blocks:
        dep = existing_issues.get(dep_id)
        if dep:
            dep_phase, _ = resolve_phase_rank(dep, phase_order, using_default)
            if dep_phase < prop_phase < 1_000_000:
                errors.append(
                    f"wrong_direction: dependent #{dep_id} is in an earlier phase than proposal."
                )

    if not errors:
        max_id = max(existing_issues.keys(), default=0)
        syn_prop = dict(proposal)
        syn_prop["priority"] = canon_prio
        syn_snap, _ = _build_synthetic_backlog(syn_prop, resolved_ms, context, max_id + 1000)
        analysis = analyze_backlog(syn_snap, phase_order=eff_phase_order, priority_config=prio_cfg)
        if analysis["status"] == "INVALID_GRAPH":
            errors.append(f"cycle_detected: dependency wiring creates cycle(s): {analysis['cycles']}")
        elif analysis["status"] == "INCOMPLETE_DATA":
            errors.append("incomplete_backlog: cannot validate graph on incomplete data.")

    return {
        "valid": len(errors) == 0,
        "errors": errors,
        "resolved_milestone": resolved_ms,
        "idempotency_key": compute_idempotency_key(proposal),
        "p2_group_suggestions": suggest_p2_group(proposal, context, workflow_config=workflow_config),
    }


def _criterion_covered_by_record(criterion, record):
    explicit = [c.strip().lower() for c in record.get("covered_criteria", []) if isinstance(c, str)]
    if criterion.strip().lower() in explicit:
        return True
    crit_tokens = _tokenize(criterion)
    if not crit_tokens:
        return False
    haystack = " ".join([
        str(record.get("title", "")),
        str(record.get("body", "")),
        " ".join(record.get("files", [])),
    ])
    hay_tokens = _tokenize(haystack)
    overlap = len(crit_tokens & hay_tokens) / len(crit_tokens)
    return overlap >= 0.65


def assess_finding(proposal, context):
    """Compare finding against default branch commits, merged PRs, and open/closed issues."""
    key = compute_idempotency_key(proposal)
    title_norm = proposal["title"].strip().lower()
    prop_tokens = _tokenize(proposal["title"] + " " + proposal["observed_behavior"])

    # 1. Check open issues for duplicates
    for issue in context.get("issues", []):
        if issue.get("state", "open").lower() != "open":
            continue
        body = issue.get("body", "")
        if proposal.get("reuses_issue") == issue["id"] or key in body or issue.get("idempotency_key") == key:
            return {
                "classification": "DUPLICATE",
                "action": "reuse_issue",
                "matched_issue_id": issue["id"],
                "remaining_criteria": list(proposal["acceptance_criteria"]),
                "matched_refs": [f"issue#{issue['id']}"],
            }
        issue_tokens = _tokenize(issue.get("title", "") + " " + body)
        if issue.get("title", "").strip().lower() == title_norm or (
            prop_tokens and issue_tokens and len(prop_tokens & issue_tokens) / len(prop_tokens) >= 0.75
        ):
            return {
                "classification": "DUPLICATE",
                "action": "reuse_issue",
                "matched_issue_id": issue["id"],
                "remaining_criteria": list(proposal["acceptance_criteria"]),
                "matched_refs": [f"issue#{issue['id']}"],
            }

    # 2. Check closed issues, merged PRs, and recent default-branch commits for already/partially fixed
    fix_records = []
    for issue in context.get("issues", []):
        if issue.get("state", "open").lower() == "closed":
            fix_records.append(("issue#" + str(issue["id"]), issue))
    for pr in context.get("merged_prs", []):
        fix_records.append(("pr#" + str(pr["number"]), pr))
    for commit in context.get("recent_commits", []):
        fix_records.append(("commit:" + str(commit.get("sha", ""))[:7], commit))

    covered = []
    remaining = []
    matched_refs = []
    for criterion in proposal["acceptance_criteria"]:
        hit = False
        for ref, rec in fix_records:
            if _criterion_covered_by_record(criterion, rec):
                hit = True
                if ref not in matched_refs:
                    matched_refs.append(ref)
        if hit:
            covered.append(criterion)
        else:
            remaining.append(criterion)

    if covered and not remaining:
        return {
            "classification": "ALREADY_FIXED",
            "action": "skip_already_fixed",
            "matched_issue_id": None,
            "remaining_criteria": [],
            "matched_refs": matched_refs,
        }
    if covered and remaining:
        return {
            "classification": "PARTIALLY_FIXED",
            "action": "file_remaining_gap",
            "matched_issue_id": None,
            "remaining_criteria": remaining,
            "covered_criteria": covered,
            "matched_refs": matched_refs,
        }
    return {
        "classification": "NEW",
        "action": "create_issue",
        "matched_issue_id": None,
        "remaining_criteria": list(proposal["acceptance_criteria"]),
        "matched_refs": [],
    }


def validate_wave_candidate(issue_ids, analysis, workflow_config=None):
    """Validate that an explicit wave contains 2-4 ready, related, non-checkpoint wave-priority issues."""
    reasons = []
    if analysis.get("status") != "OK":
        return {"valid": False, "reasons": [f"Backlog analysis not OK: {analysis.get('status')}"], "issues": []}
    if workflow_config is not None:
        target_prio = _effective_config(workflow_config)["priorities"].get("wave_priority")
    else:
        target_prio = analysis.get("wave_priority", "P2")
    if not target_prio:
        return {"valid": False, "reasons": ["Wave delivery is disabled by workflow priority configuration."], "issues": []}
    if len(issue_ids) < 2 or len(issue_ids) > 4:
        reasons.append(f"Wave must contain 2-4 issues (got {len(issue_ids)}).")
    if len(set(issue_ids)) != len(issue_ids):
        reasons.append("Wave contains duplicate issue IDs.")

    selected = []
    phases = set()
    groups = set()
    for issue_id in issue_ids:
        item = analysis["issues"].get(issue_id)
        if item is None:
            reasons.append(f"Issue #{issue_id} not found.")
            continue
        selected.append(item)
        if item["eligibility"] != "READY":
            reasons.append(f"Issue #{issue_id} is not READY ({item['eligibility']}).")
        if item["is_checkpoint"]:
            reasons.append(f"Issue #{issue_id} is a checkpoint and cannot join a wave.")
        if item["priority"] != target_prio:
            reasons.append(f"Issue #{issue_id} has priority {item['priority']}; waves allow {target_prio} only.")
        phases.add(item["phase_rank"])
        if not item.get("group"):
            reasons.append(f"Issue #{issue_id} has no group/area for relatedness check.")
        else:
            groups.add(item["group"])

    if len(phases) > 1:
        reasons.append("Wave issues span multiple phases.")
    if len(groups) > 1:
        reasons.append(f"Wave issues are unrelated (groups: {sorted(groups)}).")

    return {"valid": len(reasons) == 0, "reasons": reasons, "issues": [i["id"] for i in selected]}


def evaluate_unlocks_after_close(snapshot, closed_issue_id, phase_order=None, priority_config=None):
    """Determine which downstream issues become newly ready when closed_issue_id is closed."""
    before = analyze_backlog(snapshot, phase_order=phase_order, priority_config=priority_config)
    if before["status"] != "OK":
        return {"status": before["status"], "newly_unlocked": []}
    before_ready = {item["id"] for item in before["ready"]}

    updated = copy.deepcopy(snapshot)
    found = False
    for issue in updated.get("issues", []):
        if issue["id"] == closed_issue_id:
            issue["state"] = "closed"
            found = True
    if not found:
        raise ValueError(f"Issue #{closed_issue_id} not found in snapshot.")

    after = analyze_backlog(updated, phase_order=phase_order, priority_config=priority_config)
    if after["status"] != "OK":
        return {"status": after["status"], "newly_unlocked": []}
    after_ready = {item["id"] for item in after["ready"]}
    return {
        "status": "OK",
        "closed_issue_id": closed_issue_id,
        "newly_unlocked": sorted(after_ready - before_ready),
        "ready_after": sorted(after_ready),
    }


def _desired_labels(proposal, workflow_config=None):
    cfg = _effective_config(workflow_config)
    prio_cfg = cfg["priorities"]
    labels = set(proposal.get("labels") or [])
    canon = _canonical_priority(proposal.get("priority"), prio_cfg)
    if canon is not None and canon in prio_cfg["labels"] and prio_cfg["labels"][canon]:
        labels.add(prio_cfg["labels"][canon][0])
    elif proposal.get("priority"):
        labels.add(f"priority:{str(proposal['priority']).lower()}")
    if proposal.get("track"):
        labels.add(proposal["track"])
    if proposal.get("is_checkpoint"):
        labels.add("checkpoint")
    return sorted(labels)


def plan_triage_operations(proposal, context, workflow_config=None):
    """Build a read-only preview of tracker operations without mutating anything."""
    validation = validate_proposal(proposal, context, workflow_config=workflow_config)
    if not validation["valid"]:
        return {
            "status": "INVALID",
            "valid": False,
            "errors": validation["errors"],
            "assessment": None,
            "operations": [],
        }
    assessment = assess_finding(proposal, context)
    if assessment["action"] == "skip_already_fixed":
        return {
            "status": "SKIPPED_ALREADY_FIXED",
            "valid": True,
            "errors": [],
            "assessment": assessment,
            "operations": [],
        }

    eff_proposal = copy.deepcopy(proposal)
    eff_proposal["acceptance_criteria"] = assessment["remaining_criteria"]
    key = validation["idempotency_key"]
    body = render_issue_body(eff_proposal, idempotency_key=key)
    ops = []
    if assessment["action"] == "reuse_issue":
        ops.append({"op": "reuse_issue", "issue_id": assessment["matched_issue_id"], "idempotency_key": key})
    else:
        ops.append({
            "op": "create_issue",
            "title": eff_proposal["title"],
            "body": body,
            "track": eff_proposal.get("track"),
            "area": eff_proposal.get("area"),
            "idempotency_key": key,
        })
    ops.append({"op": "merge_labels", "labels": _desired_labels(eff_proposal, workflow_config=workflow_config)})
    if validation["resolved_milestone"] is not None:
        ops.append({"op": "set_milestone", "milestone": validation["resolved_milestone"]})
    if eff_proposal.get("parent"):
        ops.append({"op": "attach_sub_issue", "parent_id": eff_proposal["parent"]})
    for prereq in eff_proposal.get("blocked_by") or []:
        ops.append({"op": "add_blocked_by", "issue": "TARGET", "blocked_by": prereq})
    for dep in eff_proposal.get("blocks") or []:
        ops.append({"op": "add_blocked_by", "issue": dep, "blocked_by": "TARGET"})

    return {
        "status": "PLANNED",
        "valid": True,
        "errors": [],
        "assessment": assessment,
        "idempotency_key": key,
        "track": eff_proposal.get("track"),
        "area": eff_proposal.get("area"),
        "p2_group_suggestions": validation["p2_group_suggestions"],
        "operations": ops,
    }


class InMemoryTrackerAdapter:
    """Isolated in-memory tracker adapter with optional fault injection for tests."""

    def __init__(self, issues=None, milestones=None, fail_on_op=None):
        self.issues = {item["id"]: copy.deepcopy(item) for item in (issues or [])}
        self.milestones = list(milestones or [])
        self.sub_issues = {}  # parent_id -> set(child_id)
        self.fail_on_op = fail_on_op
        self.mutation_log = []
        self._next_id = max(self.issues.keys(), default=0) + 1

    def _maybe_fail(self, op_name):
        if self.fail_on_op == op_name:
            self.fail_on_op = None  # one-shot fault injection for retry testing
            raise RuntimeError(f"Injected tracker failure on {op_name}")

    def find_issue_by_key_or_title(self, key, title):
        for issue_id in sorted(self.issues):
            item = self.issues[issue_id]
            if item.get("idempotency_key") == key or key in item.get("body", ""):
                return copy.deepcopy(item)
            if item.get("title", "").strip().lower() == title.strip().lower():
                return copy.deepcopy(item)
        return None

    def get_issue(self, issue_id):
        item = self.issues.get(issue_id)
        return copy.deepcopy(item) if item else None

    def create_issue(self, title, body, idempotency_key):
        self._maybe_fail("create_issue")
        issue_id = self._next_id
        self._next_id += 1
        self.issues[issue_id] = {
            "id": issue_id,
            "title": title,
            "body": body,
            "state": "open",
            "labels": [],
            "milestone": None,
            "blocked_by": [],
            "idempotency_key": idempotency_key,
        }
        self.mutation_log.append(("create_issue", issue_id))
        return issue_id

    def merge_labels(self, issue_id, labels):
        self._maybe_fail("merge_labels")
        item = self.issues[issue_id]
        merged = sorted(set(item.get("labels", [])) | set(labels))
        item["labels"] = merged
        self.mutation_log.append(("merge_labels", issue_id, merged))
        return merged

    def set_milestone(self, issue_id, milestone):
        self._maybe_fail("set_milestone")
        self.issues[issue_id]["milestone"] = copy.deepcopy(milestone)
        self.mutation_log.append(("set_milestone", issue_id, milestone["number"]))

    def attach_sub_issue(self, parent_id, child_id):
        self._maybe_fail("attach_sub_issue")
        children = self.sub_issues.setdefault(parent_id, set())
        children.add(child_id)
        if parent_id in self.issues:
            self.issues[parent_id]["sub_issues_count"] = len(children)
            self.issues[parent_id]["is_tracking"] = True
        self.mutation_log.append(("attach_sub_issue", parent_id, child_id))

    def add_blocked_by(self, issue_id, blocker_id):
        self._maybe_fail("add_blocked_by")
        deps = self.issues[issue_id].setdefault("blocked_by", [])
        if blocker_id not in deps:
            deps.append(blocker_id)
        self.mutation_log.append(("add_blocked_by", issue_id, blocker_id))

    def snapshot(self, priority_config=None):
        return normalize_snapshot({
            "version": 1,
            "source": "fixture",
            "complete": True,
            "issues": [
                {
                    "id": item["id"],
                    "title": item["title"],
                    "state": item["state"],
                    "labels": item.get("labels", []),
                    "milestone": item.get("milestone"),
                    "sub_issues_count": item.get("sub_issues_count", 0),
                    "is_tracking": item.get("is_tracking", False),
                    "blocked_by": item.get("blocked_by", []),
                }
                for item in self.issues.values()
            ],
        }, priority_config=priority_config)


class GitHubTrackerAdapter:
    """GitHub/GHES CLI adapter for authorized issue creation, wiring, and read-back."""

    def __init__(self, repo, host=None, priority_config=None):
        self.repo = repo
        self.host = validate_hostname(host, "host") if host else None
        self.priority_config = priority_config

    def _gh_env(self):
        env = dict(os.environ)
        if self.host and self.host != "github.com":
            env["GH_HOST"] = self.host
        return env

    def _with_host_args(self, args):
        if args and args[0] == "api" and self.host and self.host != "github.com":
            return ["api", "--hostname", self.host, *args[1:]]
        return list(args)

    def _gh(self, args, input_text=None):
        proc = subprocess.run(
            ["gh", *self._with_host_args(args)],
            input=input_text,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            env=self._gh_env(),
        )
        if proc.returncode != 0:
            raise RuntimeError(proc.stderr.strip() or f"gh failed: {args}")
        return proc.stdout

    def find_issue_by_key_or_title(self, key, title):
        page = 1
        while True:
            raw = self._gh([
                "api", f"repos/{self.repo}/issues?state=all&per_page=100&page={page}",
            ])
            batch = json.loads(raw)
            if not batch:
                break
            for item in batch:
                if item.get("pull_request"):
                    continue
                body = item.get("body") or ""
                if key in body or item.get("title", "").strip().lower() == title.strip().lower():
                    return {
                        "id": item["number"],
                        "title": item["title"],
                        "body": body,
                        "state": item["state"],
                        "labels": [lbl["name"] for lbl in item.get("labels", [])],
                        "milestone": (
                            {"number": item["milestone"]["number"], "title": item["milestone"]["title"]}
                            if item.get("milestone") else None
                        ),
                    }
            if len(batch) < 100 or page >= 50:
                break
            page += 1
        return None

    def get_issue(self, issue_id):
        raw = self._gh(["api", f"repos/{self.repo}/issues/{issue_id}"])
        item = json.loads(raw)
        deps_raw = self._gh(["api", f"repos/{self.repo}/issues/{issue_id}/dependencies/blocked_by"])
        deps = [d["number"] for d in json.loads(deps_raw)]
        return {
            "id": item["number"],
            "title": item["title"],
            "state": item["state"],
            "labels": [lbl["name"] for lbl in item.get("labels", [])],
            "milestone": (
                {"number": item["milestone"]["number"], "title": item["milestone"]["title"]}
                if item.get("milestone") else None
            ),
            "blocked_by": deps,
        }

    def create_issue(self, title, body, idempotency_key):
        payload = json.dumps({"title": title, "body": body})
        raw = self._gh(
            ["api", "--method", "POST", f"repos/{self.repo}/issues", "--input", "-"],
            input_text=payload,
        )
        return json.loads(raw)["number"]

    def merge_labels(self, issue_id, labels):
        existing = self.get_issue(issue_id)["labels"]
        merged = sorted(set(existing) | set(labels))
        payload = json.dumps({"labels": merged})
        self._gh(
            ["api", "--method", "PATCH", f"repos/{self.repo}/issues/{issue_id}", "--input", "-"],
            input_text=payload,
        )
        return merged

    def set_milestone(self, issue_id, milestone):
        self._gh([
            "api", "--method", "PATCH", f"repos/{self.repo}/issues/{issue_id}",
            "-F", f"milestone={milestone['number']}",
        ])

    def attach_sub_issue(self, parent_id, child_id):
        child_node = json.loads(self._gh(["api", f"repos/{self.repo}/issues/{child_id}"]))["id"]
        self._gh([
            "api", "--method", "POST", f"repos/{self.repo}/issues/{parent_id}/sub_issues",
            "-F", f"sub_issue_id={child_node}",
        ])

    def add_blocked_by(self, issue_id, blocker_id):
        blocker_node = json.loads(self._gh(["api", f"repos/{self.repo}/issues/{blocker_id}"]))["id"]
        self._gh([
            "api", "--method", "POST", f"repos/{self.repo}/issues/{issue_id}/dependencies/blocked_by",
            "-F", f"issue_id={blocker_node}",
        ])

    def snapshot(self, priority_config=None):
        eff_prio = priority_config if priority_config is not None else self.priority_config
        return fetch_github_backlog(repo=self.repo, host=self.host, priority_config=eff_prio)


def apply_triage_plan(proposal, context, adapter, authorized=False, workflow_config=None):
    """Apply triage operations idempotently with read-back and graph validation."""
    cfg = _effective_config(workflow_config)
    prio_cfg = cfg["priorities"]
    eff_phase_order = context.get("phase_order") or (cfg["phase_order"] if workflow_config is not None else None)
    plan = plan_triage_operations(proposal, context, workflow_config=workflow_config)
    if not plan["valid"]:
        return {"status": "INVALID", "errors": plan["errors"], "completed_ops": []}
    if plan["status"] == "SKIPPED_ALREADY_FIXED":
        return {"status": "SKIPPED_ALREADY_FIXED", "assessment": plan["assessment"], "completed_ops": []}
    if authorized is not True:
        return {
            "status": "PREVIEW_ONLY",
            "reason": "Authorization required to mutate tracker.",
            "plan": plan,
            "completed_ops": [],
        }

    completed = []
    target_id = None
    try:
        key = plan["idempotency_key"]
        existing = None
        if plan["assessment"]["action"] == "reuse_issue":
            target_id = plan["assessment"]["matched_issue_id"]
            existing = adapter.get_issue(target_id)
        if existing is None:
            existing = adapter.find_issue_by_key_or_title(key, proposal["title"])
        if existing is not None:
            target_id = existing["id"]
            completed.append({"op": "reuse_issue", "issue_id": target_id})
        else:
            create_op = next(op for op in plan["operations"] if op["op"] == "create_issue")
            target_id = adapter.create_issue(create_op["title"], create_op["body"], key)
            completed.append({"op": "create_issue", "issue_id": target_id})

        for op in plan["operations"]:
            kind = op["op"]
            if kind in ("create_issue", "reuse_issue"):
                continue
            if kind == "merge_labels":
                adapter.merge_labels(target_id, op["labels"])
                completed.append({"op": "merge_labels", "issue_id": target_id})
            elif kind == "set_milestone":
                adapter.set_milestone(target_id, op["milestone"])
                completed.append({"op": "set_milestone", "issue_id": target_id})
            elif kind == "attach_sub_issue":
                adapter.attach_sub_issue(op["parent_id"], target_id)
                completed.append({"op": "attach_sub_issue", "parent_id": op["parent_id"], "child_id": target_id})
            elif kind == "add_blocked_by":
                issue_ref = target_id if op["issue"] == "TARGET" else op["issue"]
                blocker_ref = target_id if op["blocked_by"] == "TARGET" else op["blocked_by"]
                adapter.add_blocked_by(issue_ref, blocker_ref)
                completed.append({"op": "add_blocked_by", "issue": issue_ref, "blocked_by": blocker_ref})

        # Read back and verify graph
        readback = adapter.get_issue(target_id)
        if not readback:
            raise RuntimeError(f"Read-back failed for issue #{target_id}")
        desired_labels = set(_desired_labels(proposal, workflow_config=workflow_config))
        if not desired_labels.issubset(set(readback.get("labels", []))):
            raise RuntimeError("Read-back label verification failed.")
        try:
            snap = adapter.snapshot(priority_config=prio_cfg)
        except TypeError:
            snap = adapter.snapshot()
        graph = analyze_backlog(snap, phase_order=eff_phase_order, priority_config=prio_cfg)
        if graph["status"] != "OK":
            raise RuntimeError(f"Post-write graph validation failed: {graph['status']}")
        return {
            "status": "APPLIED",
            "issue_id": target_id,
            "completed_ops": completed,
            "readback": readback,
            "graph_status": graph["status"],
        }
    except Exception as exc:
        return {
            "status": "INCOMPLETE",
            "issue_id": target_id,
            "completed_ops": completed,
            "error": str(exc),
        }


def fetch_github_triage_context(
    repo=None,
    phase_order=None,
    runner=None,
    host=None,
    allowed_hosts=None,
    repo_root=None,
    priority_config=None,
):
    """Read-only context loader from GitHub/GHES (default branch commits, merged PRs, milestones, backlog)."""
    effective_host = validate_hostname(host, "host") if host else None
    if repo is None:
        effective_hosts = list(allowed_hosts or DEFAULT_GITHUB_HOSTS)
        if effective_host and effective_host not in effective_hosts:
            effective_hosts.append(effective_host)
        remote_info = detect_github_remote(repo_root=repo_root, allowed_hosts=effective_hosts)
        repo = remote_info["repo"]
        if effective_host is None:
            effective_host = remote_info["host"]
    backlog = fetch_github_backlog(
        repo=repo,
        phase_order=phase_order,
        runner=runner,
        host=effective_host,
        allowed_hosts=allowed_hosts,
        repo_root=repo_root,
        priority_config=priority_config,
    )

    def _gh_json(endpoint):
        cmd = ["gh", "api"]
        env = dict(os.environ)
        if effective_host and effective_host != "github.com":
            cmd.extend(["--hostname", effective_host])
            env["GH_HOST"] = effective_host
        cmd.append(endpoint)
        proc = subprocess.run(
            cmd,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            env=env,
        )
        if proc.returncode != 0:
            raise RuntimeError(proc.stderr.strip() or f"gh api {endpoint} failed")
        return json.loads(proc.stdout)

    milestones_raw = _gh_json(f"repos/{repo}/milestones?state=open&per_page=100")
    prs_raw = _gh_json(f"repos/{repo}/pulls?state=closed&per_page=30")
    commits_raw = _gh_json(f"repos/{repo}/commits?per_page=30")

    milestones = [{"number": m["number"], "title": m["title"]} for m in milestones_raw]
    merged_prs = [
        {"number": pr["number"], "title": pr["title"], "body": pr.get("body") or ""}
        for pr in prs_raw
        if pr.get("merged_at")
    ]
    recent_commits = [
        {"sha": c["sha"], "title": (c.get("commit") or {}).get("message", "").splitlines()[0]}
        for c in commits_raw
    ]
    return {
        "repo": repo,
        "host": effective_host,
        "phase_order": phase_order,
        "backlog": backlog,
        "issues": backlog["issues"],
        "milestones": milestones,
        "merged_prs": merged_prs,
        "recent_commits": recent_commits,
    }
