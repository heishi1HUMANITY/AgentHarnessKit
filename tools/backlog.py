"""Provider-neutral backlog graph analysis, deterministic ranking, and read-only GitHub reader."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import subprocess
from urllib.parse import urlparse

from tools.workflow_config import (
    DEFAULT_GITHUB_HOSTS,
    DEFAULT_PRIORITY_LABELS,
    DEFAULT_PRIORITY_ORDER,
    DEFAULT_WAVE_PRIORITY,
    validate_hostname,
    validate_priority_config,
)

DEFAULT_PHASE_ORDER = ("Phase 0", "Phase 1", "Phase 2", "Phase 3")
UNKNOWN_PHASE_RANK = 1_000_000
PRIORITY_RANKS = {"P0": 0, "P1": 1, "P2": 2}
UNKNOWN_PRIORITY_RANK = 3
CLAIMED_STATUSES = {"in_progress", "in progress", "claimed", "wip"}
CLAIMED_LABELS = {"in-progress", "in progress", "claimed", "wip"}
IGNORED_GROUP_LABELS = {"enhancement", "bug", "tracking", "checkpoint", "documentation", "docs"}
_REPO_SEGMENT_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_SCP_REMOTE_RE = re.compile(r"^(?:[^@\s:/]+@)?([A-Za-z0-9.-]+):([^\s]+)$")


def _resolve_priority_spec(priority_config=None):
    norm = validate_priority_config(priority_config)
    order = norm["order"]
    labels = norm["labels"]
    by_upper = {name.upper(): name for name in order}
    ranks = {name: idx for idx, name in enumerate(order)}
    label_to_prio = {}
    all_label_aliases = set()
    for name in order:
        label_to_prio[name.lower()] = name
        all_label_aliases.add(name.lower())
        for alias in labels[name]:
            low = alias.lower()
            label_to_prio[low] = name
            all_label_aliases.add(low)
    return {
        "order": order,
        "by_upper": by_upper,
        "ranks": ranks,
        "unknown_rank": len(order),
        "label_to_prio": label_to_prio,
        "all_label_aliases": all_label_aliases,
        "wave_priority": norm["wave_priority"],
    }


def _clean_str_list(values, field_name):
    if values is None:
        return []
    if not isinstance(values, list) or not all(isinstance(v, str) for v in values):
        raise ValueError(f"Expected list of strings for {field_name}")
    return [v for v in values]


def _extract_priority(raw_priority, labels, title, priority_config=None):
    spec = _resolve_priority_spec(priority_config)
    if raw_priority is not None:
        if not isinstance(raw_priority, str):
            raise ValueError("priority must be a string or null")
        canon = spec["by_upper"].get(raw_priority.strip().upper())
        if canon is None:
            raise ValueError(f"Unsupported priority: {raw_priority}")
        return canon
    for label in labels:
        lower = label.strip().lower()
        if lower in spec["label_to_prio"]:
            return spec["label_to_prio"][lower]
    for match in re.findall(r"\[([^\]]+)\]", title):
        canon = spec["by_upper"].get(match.strip().upper())
        if canon is not None:
            return canon
    return None


def _extract_group(raw_group, labels, title, priority_config=None):
    spec = _resolve_priority_spec(priority_config)
    if raw_group is not None:
        if not isinstance(raw_group, str):
            raise ValueError("group must be a string or null")
        cleaned = raw_group.strip()
        return cleaned.lower() if cleaned else None
    for label in labels:
        lower = label.strip().lower()
        if lower.startswith("area:"):
            return lower
        if lower.startswith("priority:") or lower in spec["all_label_aliases"] or lower in IGNORED_GROUP_LABELS:
            continue
        if lower.startswith("phase"):
            continue
        if lower:
            return lower
    for match in re.findall(r"\[([^\]]+)\]", title):
        token = match.strip()
        lower = token.lower()
        if token.upper() in spec["by_upper"]:
            continue
        if lower == "checkpoint" or re.match(r"^phase\s+\d+$", lower):
            continue
        if lower:
            return lower
    return None


def _normalize_blocked_by(raw_blockers):
    if raw_blockers is None:
        return []
    if not isinstance(raw_blockers, list):
        raise ValueError("blocked_by must be a list")
    normalized = []
    for entry in raw_blockers:
        if type(entry) is int and entry >= 1:
            normalized.append({"id": entry, "repo": None})
        elif isinstance(entry, dict):
            ref_id = entry.get("id")
            if type(ref_id) is not int or ref_id < 1:
                raise ValueError(f"Invalid blocked_by entry: {entry!r}")
            repo = entry.get("repo")
            if repo is not None and not isinstance(repo, str):
                raise ValueError(f"Invalid blocked_by repo: {entry!r}")
            normalized.append({"id": ref_id, "repo": repo})
        else:
            raise ValueError(f"Invalid blocked_by entry: {entry!r}")
    return normalized


def _normalize_open_prs(raw_prs):
    if raw_prs is None:
        return []
    if not isinstance(raw_prs, list):
        raise ValueError("linked_open_prs must be a list")
    normalized = []
    for pr in raw_prs:
        if not isinstance(pr, dict) or type(pr.get("number")) is not int or pr["number"] < 1:
            raise ValueError(f"Invalid linked_open_prs entry: {pr!r}")
        normalized.append({
            "number": pr["number"],
            "title": str(pr.get("title", "")),
            "head_ref": str(pr.get("head_ref", "")),
            "is_draft": bool(pr.get("is_draft", False)),
        })
    return normalized


def normalize_snapshot(data, priority_config=None):
    """Validate and normalize a provider-neutral backlog snapshot."""
    if not isinstance(data, dict):
        raise ValueError("Backlog snapshot must be a JSON object")
    if data.get("version") != 1 or type(data.get("version")) is not int:
        raise ValueError("Backlog snapshot requires integer version 1")
    source = data.get("source")
    if source not in ("fixture", "github"):
        raise ValueError("Backlog snapshot source must be 'fixture' or 'github'")
    complete = data.get("complete")
    if type(complete) is not bool:
        raise ValueError("Backlog snapshot requires boolean 'complete'")
    incomplete_reasons = _clean_str_list(data.get("incomplete_reasons"), "incomplete_reasons")
    phase_order = data.get("phase_order")
    if phase_order is not None:
        phase_order = _clean_str_list(phase_order, "phase_order")
        if not phase_order:
            raise ValueError("phase_order must not be empty when provided")

    raw_issues = data.get("issues")
    if not isinstance(raw_issues, list):
        raise ValueError("Backlog snapshot requires 'issues' list")

    issues = []
    seen_ids = set()
    for raw in raw_issues:
        if not isinstance(raw, dict):
            raise ValueError("Each issue must be a JSON object")
        issue_id = raw.get("id")
        if type(issue_id) is not int or issue_id < 1:
            raise ValueError(f"Issue id must be a positive integer: {issue_id!r}")
        if issue_id in seen_ids:
            raise ValueError(f"Duplicate issue id: {issue_id}")
        seen_ids.add(issue_id)

        title = raw.get("title")
        if not isinstance(title, str) or not title.strip():
            raise ValueError(f"Issue #{issue_id} requires a non-empty title")
        state = raw.get("state")
        if not isinstance(state, str) or state.lower() not in ("open", "closed"):
            raise ValueError(f"Issue #{issue_id} state must be 'open' or 'closed'")
        state = state.lower()

        labels = _clean_str_list(raw.get("labels"), f"issue #{issue_id} labels")
        assignees = _clean_str_list(raw.get("assignees"), f"issue #{issue_id} assignees")
        status = raw.get("status")
        if status is not None and not isinstance(status, str):
            raise ValueError(f"Issue #{issue_id} status must be a string or null")

        milestone = raw.get("milestone")
        if milestone is not None:
            if (not isinstance(milestone, dict) or type(milestone.get("number")) is not int
                    or milestone["number"] < 1 or not isinstance(milestone.get("title"), str)):
                raise ValueError(f"Issue #{issue_id} has invalid milestone")
            milestone = {"number": milestone["number"], "title": milestone["title"]}

        phase = raw.get("phase")
        if phase is not None and not isinstance(phase, str):
            raise ValueError(f"Issue #{issue_id} phase must be a string or null")

        sub_issues_count = raw.get("sub_issues_count", 0)
        if type(sub_issues_count) is not int or sub_issues_count < 0:
            raise ValueError(f"Issue #{issue_id} sub_issues_count must be >= 0")

        lower_labels = {lbl.strip().lower() for lbl in labels}
        is_tracking = bool(raw.get("is_tracking", False)) or "tracking" in lower_labels or sub_issues_count > 0
        is_checkpoint = (
            bool(raw.get("is_checkpoint", False))
            or "checkpoint" in lower_labels
            or "[checkpoint]" in title.lower()
        )
        linked_open_prs = _normalize_open_prs(raw.get("linked_open_prs"))
        already_implemented = bool(raw.get("already_implemented", False))
        claimed = bool(assignees) or (
            status is not None and status.strip().lower() in CLAIMED_STATUSES
        ) or bool(lower_labels & CLAIMED_LABELS)

        priority = _extract_priority(raw.get("priority"), labels, title, priority_config=priority_config)
        group = _extract_group(raw.get("group"), labels, title, priority_config=priority_config)

        issues.append({
            "id": issue_id,
            "title": title,
            "state": state,
            "labels": labels,
            "priority": priority,
            "milestone": milestone,
            "phase": phase,
            "assignees": assignees,
            "status": status,
            "is_tracking": is_tracking,
            "is_checkpoint": is_checkpoint,
            "sub_issues_count": sub_issues_count,
            "blocked_by": _normalize_blocked_by(raw.get("blocked_by")),
            "linked_open_prs": linked_open_prs,
            "already_implemented": already_implemented,
            "claimed": claimed,
            "group": group,
        })

    return {
        "version": 1,
        "source": source,
        "complete": complete,
        "incomplete_reasons": incomplete_reasons,
        "phase_order": phase_order,
        "issues": issues,
    }


def load_backlog_fixture(path, priority_config=None):
    """Load and normalize a backlog JSON fixture from disk without mutating anything."""
    raw = Path(path).read_text(encoding="utf-8")
    data = json.loads(raw)
    return normalize_snapshot(data, priority_config=priority_config)


def _phase_matches(candidate, configured_phase):
    c_low = candidate.strip().lower()
    p_low = configured_phase.strip().lower()
    if not c_low or not p_low:
        return False
    if c_low == p_low:
        return True
    if c_low.startswith(p_low):
        rest = c_low[len(p_low):]
        return rest[0] in (" ", "-", ":", "/")
    return False


def resolve_phase_rank(issue, phase_order, using_default_order):
    """Resolve explicit phase rank without ever sorting by remote milestone number."""
    candidates = []
    if issue.get("phase"):
        candidates.append(issue["phase"])
    if issue.get("milestone") and issue["milestone"].get("title"):
        candidates.append(issue["milestone"]["title"])
    for label in issue.get("labels", []):
        if label.strip().lower().startswith("phase"):
            candidates.append(label)
    for tag in re.findall(r"\[([^\]]+)\]", issue.get("title", "")):
        if tag.strip().lower().startswith("phase"):
            candidates.append(tag)

    for candidate in candidates:
        for idx, configured in enumerate(phase_order):
            if _phase_matches(candidate, configured):
                return idx, configured

    if using_default_order:
        for candidate in candidates:
            match = re.match(r"^phase\s+(\d+)\b", candidate.strip(), re.IGNORECASE)
            if match:
                num = int(match.group(1))
                return len(phase_order) + num, f"Phase {num}"

    return UNKNOWN_PHASE_RANK, None


def _detect_cycles(issues_by_id):
    """Return all elementary/representative cycles in the blocked_by dependency graph."""
    # Edge direction: prerequisite -> dependent
    adj = {issue_id: [] for issue_id in issues_by_id}
    for issue_id, issue in issues_by_id.items():
        for dep in issue["blocked_by"]:
            if dep["repo"] is None and dep["id"] in issues_by_id:
                adj[dep["id"]].append(issue_id)
    for key in adj:
        adj[key].sort()

    state = {}  # 0/absent=unvisited, 1=visiting, 2=done
    stack = []
    cycles = []
    seen_cycles = set()

    def dfs(node):
        state[node] = 1
        stack.append(node)
        for nxt in adj[node]:
            nxt_state = state.get(nxt, 0)
            if nxt_state == 0:
                dfs(nxt)
            elif nxt_state == 1:
                idx = stack.index(nxt)
                cyc = stack[idx:] + [nxt]
                # Canonicalize rotation for deduplication
                core = cyc[:-1]
                min_pos = core.index(min(core))
                canon = tuple(core[min_pos:] + core[:min_pos])
                if canon not in seen_cycles:
                    seen_cycles.add(canon)
                    cycles.append(cyc)
        stack.pop()
        state[node] = 2

    for node in sorted(issues_by_id):
        if state.get(node, 0) == 0:
            dfs(node)
    return cycles


def analyze_backlog(snapshot, phase_order=None, priority_config=None):
    """Analyze backlog graph, detect hazards, compute DAG metrics, and rank ready work."""
    prio_spec = _resolve_priority_spec(priority_config)
    norm = normalize_snapshot(snapshot, priority_config=priority_config)
    if phase_order is not None:
        effective_order = list(phase_order)
        using_default_order = False
    elif norm["phase_order"] is not None:
        effective_order = list(norm["phase_order"])
        using_default_order = False
    else:
        effective_order = list(DEFAULT_PHASE_ORDER)
        using_default_order = True

    if not norm["complete"] or norm["incomplete_reasons"]:
        return {
            "status": "INCOMPLETE_DATA",
            "source": norm["source"],
            "complete": False,
            "incomplete_reasons": norm["incomplete_reasons"] or ["Snapshot marked incomplete."],
            "phase_order": effective_order,
            "priority_order": list(prio_spec["order"]),
            "wave_priority": prio_spec["wave_priority"],
            "cycles": [],
            "unknown_blockers": [],
            "ready": [],
            "issues": {},
        }

    issues_by_id = {issue["id"]: dict(issue) for issue in norm["issues"]}
    for issue in issues_by_id.values():
        p_rank, p_label = resolve_phase_rank(issue, effective_order, using_default_order)
        issue["phase_rank"] = p_rank
        issue["phase_label"] = p_label
        issue["priority_rank"] = prio_spec["ranks"].get(issue["priority"], prio_spec["unknown_rank"])

    cycles = _detect_cycles(issues_by_id)
    if cycles:
        return {
            "status": "INVALID_GRAPH",
            "source": norm["source"],
            "complete": True,
            "incomplete_reasons": [],
            "phase_order": effective_order,
            "priority_order": list(prio_spec["order"]),
            "wave_priority": prio_spec["wave_priority"],
            "cycles": cycles,
            "unknown_blockers": [],
            "ready": [],
            "issues": issues_by_id,
        }

    # Unknown / missing blockers
    unknown_blockers = []
    for issue_id in sorted(issues_by_id):
        issue = issues_by_id[issue_id]
        missing = []
        for dep in issue["blocked_by"]:
            if dep["repo"] is not None or dep["id"] not in issues_by_id:
                missing.append(dep)
                unknown_blockers.append({"issue": issue_id, "blocker": dep})
        issue["missing_blockers"] = missing

    # Earliest open checkpoint phase among open non-tracking checkpoints
    open_checkpoint_phases = [
        issue["phase_rank"]
        for issue in issues_by_id.values()
        if issue["state"] == "open"
        and not issue["is_tracking"]
        and issue["is_checkpoint"]
        and issue["phase_rank"] < UNKNOWN_PHASE_RANK
    ]
    earliest_checkpoint_phase = min(open_checkpoint_phases) if open_checkpoint_phases else None
    checkpoint_ids_at_earliest = sorted(
        issue["id"]
        for issue in issues_by_id.values()
        if issue["state"] == "open"
        and not issue["is_tracking"]
        and issue["is_checkpoint"]
        and earliest_checkpoint_phase is not None
        and issue["phase_rank"] == earliest_checkpoint_phase
    )

    # Open non-tracking subgraph for DAG metrics
    open_work_ids = {
        issue_id
        for issue_id, issue in issues_by_id.items()
        if issue["state"] == "open" and not issue["is_tracking"]
    }
    dependents = {issue_id: [] for issue_id in open_work_ids}
    for issue_id in open_work_ids:
        for dep in issues_by_id[issue_id]["blocked_by"]:
            if dep["repo"] is None and dep["id"] in open_work_ids:
                dependents[dep["id"]].append(issue_id)

    longest_memo = {}
    downstream_memo = {}

    def longest_path(node_id):
        if node_id in longest_memo:
            return longest_memo[node_id]
        children = dependents[node_id]
        val = 0 if not children else 1 + max(longest_path(c) for c in children)
        longest_memo[node_id] = val
        return val

    def downstream_set(node_id):
        if node_id in downstream_memo:
            return downstream_memo[node_id]
        reach = set()
        for child in dependents[node_id]:
            reach.add(child)
            reach.update(downstream_set(child))
        downstream_memo[node_id] = reach
        return reach

    ready = []
    for issue_id in sorted(issues_by_id):
        issue = issues_by_id[issue_id]
        if issue_id in open_work_ids:
            issue["longest_remaining_path"] = longest_path(issue_id)
            issue["distinct_downstream_count"] = len(downstream_set(issue_id))
        else:
            issue["longest_remaining_path"] = 0
            issue["distinct_downstream_count"] = 0

        open_blockers = []
        in_progress_blockers = []
        for dep in issue["blocked_by"]:
            if dep["repo"] is None and dep["id"] in issues_by_id:
                prereq = issues_by_id[dep["id"]]
                if prereq["state"] == "open":
                    open_blockers.append(prereq["id"])
                    if prereq["claimed"] or prereq["linked_open_prs"]:
                        in_progress_blockers.append(prereq["id"])

        checkpoint_blockers = []
        if (
            issue["state"] == "open"
            and not issue["is_tracking"]
            and earliest_checkpoint_phase is not None
            and issue["phase_rank"] > earliest_checkpoint_phase
        ):
            checkpoint_blockers = list(checkpoint_ids_at_earliest)

        issue["open_blockers"] = sorted(open_blockers)
        issue["in_progress_blockers"] = sorted(in_progress_blockers)
        issue["checkpoint_blockers"] = checkpoint_blockers

        if issue["state"] == "closed":
            issue["eligibility"] = "CLOSED"
        elif issue["is_tracking"]:
            issue["eligibility"] = "EXCLUDED_TRACKING"
        elif issue["already_implemented"]:
            issue["eligibility"] = "EXCLUDED_ALREADY_IMPLEMENTED"
        elif issue["linked_open_prs"]:
            issue["eligibility"] = "IN_FLIGHT_PR"
        elif issue["claimed"]:
            issue["eligibility"] = "CLAIMED"
        elif issue["open_blockers"] or issue["missing_blockers"] or issue["checkpoint_blockers"]:
            issue["eligibility"] = "BLOCKED"
        else:
            issue["eligibility"] = "READY"
            ready.append(issue)

    ready.sort(
        key=lambda item: (
            item["phase_rank"],
            item["priority_rank"],
            -item["longest_remaining_path"],
            -item["distinct_downstream_count"],
            item["id"],
        )
    )
    for idx, item in enumerate(ready, start=1):
        item["rank"] = idx

    return {
        "status": "OK",
        "source": norm["source"],
        "complete": True,
        "incomplete_reasons": [],
        "phase_order": effective_order,
        "priority_order": list(prio_spec["order"]),
        "wave_priority": prio_spec["wave_priority"],
        "cycles": [],
        "unknown_blockers": unknown_blockers,
        "ready": ready,
        "issues": issues_by_id,
    }


def _issue_summary(issue):
    return {
        "id": issue["id"],
        "title": issue["title"],
        "priority": issue["priority"],
        "phase": issue["phase_label"],
        "phase_rank": issue["phase_rank"],
        "is_checkpoint": issue["is_checkpoint"],
        "longest_remaining_path": issue["longest_remaining_path"],
        "distinct_downstream_count": issue["distinct_downstream_count"],
        "group": issue["group"],
    }


def select_next(analysis):
    """Select the single highest-ranked ready issue, or report why none is eligible."""
    if analysis["status"] != "OK":
        return {
            "status": analysis["status"],
            "delivery_mode": "single",
            "selected": None,
            "reason": "; ".join(analysis["incomplete_reasons"]) if analysis["incomplete_reasons"] else "Graph contains cycles.",
            "cycles": analysis["cycles"],
            "next_action": "Resolve incomplete backlog data or dependency cycles before selecting work.",
        }
    if not analysis["ready"]:
        return {
            "status": "NO_READY_WORK",
            "delivery_mode": "single",
            "selected": None,
            "reason": "No unblocked, unclaimed open non-tracking issues are ready.",
            "next_action": "Inspect open blockers, active PRs, or checkpoints.",
        }
    top = analysis["ready"][0]
    return {
        "status": "READY",
        "delivery_mode": "single",
        "selected": _issue_summary(top),
        "ready_count": len(analysis["ready"]),
        "unknown_blockers": analysis["unknown_blockers"],
        "next_action": f"Start Stage 2 preflight for issue #{top['id']}.",
    }


def _find_ready_prerequisite(analysis, issue_id):
    visited = set()
    queue = list(analysis["issues"][issue_id]["open_blockers"])
    ready_candidates = []
    while queue:
        cur = queue.pop(0)
        if cur in visited or cur not in analysis["issues"]:
            continue
        visited.add(cur)
        node = analysis["issues"][cur]
        if node["eligibility"] == "READY":
            ready_candidates.append(node)
        else:
            queue.extend(node["open_blockers"])
    if not ready_candidates:
        return None
    ready_candidates.sort(key=lambda item: item["rank"])
    return ready_candidates[0]["id"]


def select_named(analysis, issue_id):
    """Evaluate eligibility for a specific named issue, returning blockers and next valid action."""
    if analysis["status"] != "OK":
        return {
            "status": analysis["status"],
            "issue_id": issue_id,
            "reason": "; ".join(analysis["incomplete_reasons"]) if analysis["incomplete_reasons"] else "Graph contains cycles.",
            "cycles": analysis["cycles"],
            "next_action": "Resolve incomplete backlog data or dependency cycles first.",
        }
    issue = analysis["issues"].get(issue_id)
    if issue is None:
        return {
            "status": "NOT_FOUND",
            "issue_id": issue_id,
            "reason": f"Issue #{issue_id} was not found in the backlog snapshot.",
            "next_action": "Verify the issue number or refresh the backlog snapshot.",
        }
    elig = issue["eligibility"]
    if elig == "READY":
        return {
            "status": "READY",
            "delivery_mode": "single",
            "selected": _issue_summary(issue),
            "rank": issue["rank"],
            "next_action": f"Start Stage 2 preflight for issue #{issue_id}.",
        }
    if elig == "BLOCKED":
        ready_prereq = _find_ready_prerequisite(analysis, issue_id)
        if ready_prereq is not None:
            next_act = f"Complete ready prerequisite #{ready_prereq} before starting #{issue_id}."
        elif issue["checkpoint_blockers"]:
            next_act = f"Complete phase checkpoint #{issue['checkpoint_blockers'][0]} before starting #{issue_id}."
        else:
            next_act = f"Resolve missing/blocked prerequisites for #{issue_id}."
        return {
            "status": "BLOCKED",
            "issue_id": issue_id,
            "blockers": {
                "open": issue["open_blockers"],
                "in_progress": issue["in_progress_blockers"],
                "missing": issue["missing_blockers"],
                "checkpoint": issue["checkpoint_blockers"],
            },
            "next_action": next_act,
        }
    if elig == "IN_FLIGHT_PR":
        prs = [pr["number"] for pr in issue["linked_open_prs"]]
        return {
            "status": "IN_FLIGHT",
            "issue_id": issue_id,
            "linked_open_prs": issue["linked_open_prs"],
            "reason": f"Issue #{issue_id} already has open PR(s): {prs}.",
            "next_action": f"Inspect or resume open PR #{prs[0]} instead of starting a new branch.",
        }
    if elig == "CLAIMED":
        return {
            "status": "CLAIMED",
            "issue_id": issue_id,
            "assignees": issue["assignees"],
            "reason": f"Issue #{issue_id} is already claimed or in progress.",
            "next_action": f"Resume the existing claim for #{issue_id} or coordinate with the owner.",
        }
    return {
        "status": elig,
        "issue_id": issue_id,
        "reason": f"Issue #{issue_id} is not eligible ({elig}).",
        "next_action": "Select a ready issue with `next`.",
    }


def select_wave(analysis, wave_priority=None):
    """Select an explicit wave of 2-4 ready, related, non-checkpoint wave-priority items."""
    if analysis["status"] != "OK":
        return {
            "status": analysis["status"],
            "delivery_mode": "wave",
            "selected": [],
            "reason": "; ".join(analysis["incomplete_reasons"]) if analysis["incomplete_reasons"] else "Graph contains cycles.",
            "next_action": "Resolve incomplete backlog data or dependency cycles first.",
        }
    target_priority = wave_priority if wave_priority is not None else analysis.get("wave_priority", DEFAULT_WAVE_PRIORITY)
    if not target_priority:
        return {
            "status": "WAVE_INELIGIBLE",
            "delivery_mode": "wave",
            "selected": [],
            "reason": "Wave delivery is disabled by workflow priority configuration (wave_priority is null).",
            "next_action": "Use single-issue delivery (`next` without `--wave`).",
        }
    eligible_p2 = [
        item for item in analysis["ready"]
        if item["priority"] == target_priority and not item["is_checkpoint"] and item["group"] is not None
    ]
    groups = {}
    for item in eligible_p2:
        key = (item["phase_rank"], item["group"])
        groups.setdefault(key, []).append(item)

    viable = [(key, items) for key, items in groups.items() if len(items) >= 2]
    if not viable:
        return {
            "status": "WAVE_INELIGIBLE",
            "delivery_mode": "wave",
            "selected": [],
            "reason": f"No group of 2-4 ready, related, non-checkpoint {target_priority} issues is available.",
            "next_action": "Use single-issue delivery (`next` without `--wave`).",
        }
    viable.sort(
        key=lambda entry: (
            entry[1][0]["phase_rank"],
            -entry[1][0]["longest_remaining_path"],
            -entry[1][0]["distinct_downstream_count"],
            entry[1][0]["id"],
        )
    )
    (_, group_name), chosen = viable[0]
    wave_items = chosen[:4]
    return {
        "status": "READY",
        "delivery_mode": "wave",
        "group": group_name,
        "selected": [_issue_summary(item) for item in wave_items],
        "next_action": "Start Stage 2 preflight for wave: " + ", ".join(f"#{i['id']}" for i in wave_items),
    }


ISSUES_PAGE_QUERY = """
query($owner:String!, $repo:String!, $cursor:String) {
  repository(owner:$owner, name:$repo) {
    issues(first:100, states:[OPEN, CLOSED], after:$cursor) {
      pageInfo { hasNextPage endCursor }
      nodes {
        number
        title
        state
        labels(first:50) { pageInfo { hasNextPage endCursor } nodes { name } }
        assignees(first:20) { pageInfo { hasNextPage endCursor } nodes { login } }
        milestone { number title state }
        subIssuesSummary { total completed }
        blockedBy(first:50) {
          pageInfo { hasNextPage endCursor }
          nodes { number state repository { nameWithOwner } }
        }
      }
    }
  }
}
"""

BLOCKED_BY_PAGE_QUERY = """
query($owner:String!, $repo:String!, $number:Int!, $cursor:String) {
  repository(owner:$owner, name:$repo) {
    issue(number:$number) {
      blockedBy(first:50, after:$cursor) {
        pageInfo { hasNextPage endCursor }
        nodes { number state repository { nameWithOwner } }
      }
    }
  }
}
"""

PRS_PAGE_QUERY = """
query($owner:String!, $repo:String!, $cursor:String) {
  repository(owner:$owner, name:$repo) {
    pullRequests(first:100, states:[OPEN], after:$cursor) {
      pageInfo { hasNextPage endCursor }
      nodes {
        number
        title
        headRefName
        isDraft
        closingIssuesReferences(first:50) {
          pageInfo { hasNextPage endCursor }
          nodes { number repository { nameWithOwner } }
        }
      }
    }
  }
}
"""

PR_CLOSING_PAGE_QUERY = """
query($owner:String!, $repo:String!, $number:Int!, $cursor:String) {
  repository(owner:$owner, name:$repo) {
    pullRequest(number:$number) {
      closingIssuesReferences(first:50, after:$cursor) {
        pageInfo { hasNextPage endCursor }
        nodes { number repository { nameWithOwner } }
      }
    }
  }
}
"""


def parse_github_remote_url(url, allowed_hosts=None):
    """Parse HTTPS, SSH URL, or SCP-style GitHub/GHES remote URL into {'host', 'repo'}."""
    if not isinstance(url, str) or not url.strip():
        raise ValueError("Remote URL must be a non-empty string.")
    raw = url.strip()
    hosts = {validate_hostname(h, "allowed host") for h in (allowed_hosts or DEFAULT_GITHUB_HOSTS)}

    host = None
    path_part = None
    if "://" in raw:
        parsed = urlparse(raw)
        if parsed.scheme not in ("https", "http", "ssh"):
            raise ValueError(f"Unsupported origin remote URL scheme for GitHub detection: {raw}")
        if not parsed.hostname:
            raise ValueError(f"Unsupported origin remote URL for GitHub detection: {raw}")
        host = parsed.hostname.lower()
        path_part = parsed.path.lstrip("/")
    else:
        match = _SCP_REMOTE_RE.match(raw)
        if not match:
            raise ValueError(f"Unsupported origin remote URL for GitHub detection: {raw}")
        host = match.group(1).lower()
        path_part = match.group(2).lstrip("/")

    if host not in hosts:
        raise ValueError(
            f"Unsupported origin remote host {host!r} (allowed: {', '.join(sorted(hosts))}). "
            "Configure github.hosts or pass --host to allow a GitHub Enterprise Server domain."
        )

    cleaned_path = path_part.rstrip("/")
    if cleaned_path.endswith(".git"):
        cleaned_path = cleaned_path[:-4]
    parts = [p for p in cleaned_path.split("/") if p]
    if len(parts) != 2 or any(p in (".", "..") or not _REPO_SEGMENT_RE.match(p) for p in parts):
        raise ValueError(f"Unsupported origin remote URL for GitHub detection: {raw}")
    return {"host": host, "repo": f"{parts[0]}/{parts[1]}"}


def detect_github_remote(repo_root=None, allowed_hosts=None, remote="origin"):
    """Detect {'host', 'repo'} from a git remote URL constrained to allowed GitHub/GHES hosts."""
    cwd = str(repo_root) if repo_root else None
    result = subprocess.run(
        ["git", "remote", "get-url", remote],
        cwd=cwd,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=5,
    )
    if result.returncode != 0:
        raise ValueError("Could not detect git origin remote; pass --repo OWNER/REPO explicitly.")
    return parse_github_remote_url(result.stdout.strip(), allowed_hosts=allowed_hosts)


def detect_github_repo(repo_root=None, allowed_hosts=None, remote="origin"):
    """Detect owner/repo from git remote URL for configured GitHub/GHES hosts."""
    return detect_github_remote(repo_root=repo_root, allowed_hosts=allowed_hosts, remote=remote)["repo"]


def _gh_api_host_args(host):
    if host and validate_hostname(host, "host") != "github.com":
        return ["--hostname", validate_hostname(host, "host")]
    return []


def _gh_subprocess_env(host):
    env = dict(os.environ)
    if host and validate_hostname(host, "host") != "github.com":
        env["GH_HOST"] = validate_hostname(host, "host")
    return env


def _default_gh_graphql_runner(query, variables, host=None):
    cmd = ["gh", "api", "graphql", *_gh_api_host_args(host), "-f", f"query={query}"]
    for key, val in variables.items():
        if val is None:
            continue
        if isinstance(val, int):
            cmd.extend(["-F", f"{key}={val}"])
        else:
            cmd.extend(["-f", f"{key}={val}"])
    proc = subprocess.run(
        cmd,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
        env=_gh_subprocess_env(host),
    )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or f"gh exited with {proc.returncode}")
    return json.loads(proc.stdout)


def fetch_github_backlog(
    repo=None,
    phase_order=None,
    runner=None,
    max_pages=50,
    host=None,
    allowed_hosts=None,
    repo_root=None,
    priority_config=None,
):
    """Read-only paginated GitHub/GHES GraphQL backlog reader."""
    effective_host = validate_hostname(host, "host") if host else None
    if repo is None:
        effective_hosts = list(allowed_hosts or DEFAULT_GITHUB_HOSTS)
        if effective_host and effective_host not in effective_hosts:
            effective_hosts.append(effective_host)
        remote_info = detect_github_remote(repo_root=repo_root, allowed_hosts=effective_hosts)
        repo = remote_info["repo"]
        if effective_host is None:
            effective_host = remote_info["host"]
    if "/" not in repo:
        raise ValueError(f"Expected OWNER/REPO format, got: {repo}")
    owner, name = repo.split("/", 1)
    if runner is not None:
        call_graphql = runner
    else:
        call_graphql = lambda q, v: _default_gh_graphql_runner(q, v, host=effective_host)

    incomplete_reasons = []
    raw_issues = []
    pr_links_by_issue = {}

    def run_query(query, variables):
        payload = call_graphql(query, variables)
        if not isinstance(payload, dict):
            raise RuntimeError("Invalid GraphQL response payload")
        if payload.get("errors"):
            msgs = [str(err.get("message", err)) for err in payload["errors"]]
            raise RuntimeError("GraphQL errors: " + "; ".join(msgs))
        return payload.get("data", {})

    try:
        # 1. Paginate issues
        cursor = None
        pages = 0
        while True:
            pages += 1
            if pages > max_pages:
                incomplete_reasons.append(f"Issues pagination exceeded max_pages={max_pages}.")
                break
            data = run_query(ISSUES_PAGE_QUERY, {"owner": owner, "repo": name, "cursor": cursor})
            conn = (data.get("repository") or {}).get("issues")
            if not conn:
                incomplete_reasons.append("Repository issues data missing from GraphQL response.")
                break
            for node in conn.get("nodes") or []:
                blocked_nodes = list((node.get("blockedBy") or {}).get("nodes") or [])
                b_page = (node.get("blockedBy") or {}).get("pageInfo") or {}
                b_pages = 1
                b_cursor = b_page.get("endCursor")
                while b_page.get("hasNextPage"):
                    b_pages += 1
                    if b_pages > max_pages:
                        incomplete_reasons.append(
                            f"Issue #{node['number']} blockedBy pagination exceeded max_pages={max_pages}."
                        )
                        break
                    sub = run_query(
                        BLOCKED_BY_PAGE_QUERY,
                        {"owner": owner, "repo": name, "number": node["number"], "cursor": b_cursor},
                    )
                    sub_conn = ((sub.get("repository") or {}).get("issue") or {}).get("blockedBy") or {}
                    blocked_nodes.extend(sub_conn.get("nodes") or [])
                    b_page = sub_conn.get("pageInfo") or {}
                    b_cursor = b_page.get("endCursor")

                if ((node.get("labels") or {}).get("pageInfo") or {}).get("hasNextPage"):
                    incomplete_reasons.append(f"Issue #{node['number']} has truncated labels.")
                if ((node.get("assignees") or {}).get("pageInfo") or {}).get("hasNextPage"):
                    incomplete_reasons.append(f"Issue #{node['number']} has truncated assignees.")

                blocked_by = []
                for dep in blocked_nodes:
                    dep_repo = (dep.get("repository") or {}).get("nameWithOwner")
                    if dep_repo and dep_repo.lower() == repo.lower():
                        blocked_by.append(dep["number"])
                    else:
                        blocked_by.append({"id": dep["number"], "repo": dep_repo})

                raw_issues.append({
                    "id": node["number"],
                    "title": node["title"],
                    "state": node["state"].lower(),
                    "labels": [lbl["name"] for lbl in ((node.get("labels") or {}).get("nodes") or [])],
                    "assignees": [a["login"] for a in ((node.get("assignees") or {}).get("nodes") or [])],
                    "milestone": (
                        {"number": node["milestone"]["number"], "title": node["milestone"]["title"]}
                        if node.get("milestone") else None
                    ),
                    "sub_issues_count": (node.get("subIssuesSummary") or {}).get("total", 0),
                    "blocked_by": blocked_by,
                    "linked_open_prs": [],
                })
            p_info = conn.get("pageInfo") or {}
            if not p_info.get("hasNextPage"):
                break
            cursor = p_info.get("endCursor")

        # 2. Paginate open PRs and closing issue references
        pr_cursor = None
        pr_pages = 0
        while True:
            pr_pages += 1
            if pr_pages > max_pages:
                incomplete_reasons.append(f"Open PR pagination exceeded max_pages={max_pages}.")
                break
            data = run_query(PRS_PAGE_QUERY, {"owner": owner, "repo": name, "cursor": pr_cursor})
            pr_conn = (data.get("repository") or {}).get("pullRequests")
            if not pr_conn:
                incomplete_reasons.append("Repository pullRequests data missing from GraphQL response.")
                break
            for pr in pr_conn.get("nodes") or []:
                closing_nodes = list((pr.get("closingIssuesReferences") or {}).get("nodes") or [])
                c_page = (pr.get("closingIssuesReferences") or {}).get("pageInfo") or {}
                c_pages = 1
                c_cursor = c_page.get("endCursor")
                while c_page.get("hasNextPage"):
                    c_pages += 1
                    if c_pages > max_pages:
                        incomplete_reasons.append(
                            f"PR #{pr['number']} closingIssuesReferences exceeded max_pages={max_pages}."
                        )
                        break
                    sub = run_query(
                        PR_CLOSING_PAGE_QUERY,
                        {"owner": owner, "repo": name, "number": pr["number"], "cursor": c_cursor},
                    )
                    sub_conn = ((sub.get("repository") or {}).get("pullRequest") or {}).get(
                        "closingIssuesReferences"
                    ) or {}
                    closing_nodes.extend(sub_conn.get("nodes") or [])
                    c_page = sub_conn.get("pageInfo") or {}
                    c_cursor = c_page.get("endCursor")

                pr_info = {
                    "number": pr["number"],
                    "title": pr.get("title", ""),
                    "head_ref": pr.get("headRefName", ""),
                    "is_draft": bool(pr.get("isDraft", False)),
                }
                for ref in closing_nodes:
                    ref_repo = (ref.get("repository") or {}).get("nameWithOwner")
                    if not ref_repo or ref_repo.lower() == repo.lower():
                        pr_links_by_issue.setdefault(ref["number"], []).append(pr_info)

            p_info = pr_conn.get("pageInfo") or {}
            if not p_info.get("hasNextPage"):
                break
            pr_cursor = p_info.get("endCursor")
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as exc:
        incomplete_reasons.append(f"GitHub read failed: {exc}")

    for issue in raw_issues:
        issue["linked_open_prs"] = pr_links_by_issue.get(issue["id"], [])

    snapshot = {
        "version": 1,
        "source": "github",
        "complete": len(incomplete_reasons) == 0,
        "incomplete_reasons": incomplete_reasons,
        "issues": raw_issues,
    }
    if phase_order is not None:
        snapshot["phase_order"] = list(phase_order)
    return normalize_snapshot(snapshot, priority_config=priority_config)
