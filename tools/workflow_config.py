"""Declarative workflow configuration loader, validator, and policy helpers."""
from __future__ import annotations

import copy
import fnmatch
import json
import os
from pathlib import Path
import re
import sys

DEFAULT_CONFIG_RELPATH = ".agent-harness/ticket-flow.json"
DEFAULT_GITHUB_HOSTS = ("github.com",)
DEFAULT_PHASE_ORDER = ("Phase 0", "Phase 1", "Phase 2", "Phase 3")
DEFAULT_PRIORITY_ORDER = ("P0", "P1", "P2")
DEFAULT_PRIORITY_LABELS = {
    "P0": ("priority:p0", "p0"),
    "P1": ("priority:p1", "p1"),
    "P2": ("priority:p2", "p2"),
}
DEFAULT_WAVE_PRIORITY = "P2"
DEFAULT_BRANCH_PREFIX = "feat/issue-"
DEFAULT_PROTECTED_PATTERNS = ("main", "master")
VALID_SKIP_POLICIES = ("forbid", "allow_partial")

DEFAULT_WORKFLOW_CONFIG = {
    "version": 1,
    "github": {
        "hosts": list(DEFAULT_GITHUB_HOSTS),
        "host": None,
    },
    "milestones": {
        "required": True,
    },
    "phase_order": list(DEFAULT_PHASE_ORDER),
    "priorities": {
        "order": list(DEFAULT_PRIORITY_ORDER),
        "labels": {k: list(v) for k, v in DEFAULT_PRIORITY_LABELS.items()},
        "wave_priority": DEFAULT_WAVE_PRIORITY,
    },
    "branches": {
        "prefix": DEFAULT_BRANCH_PREFIX,
        "protected_patterns": list(DEFAULT_PROTECTED_PATTERNS),
    },
    "verification": {
        "command": None,
        "affected_command": None,
        "require_executed_tests": True,
        "skip_policy": "forbid",
    },
}

_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?$")
_BRANCH_BAD_RE = re.compile(r"[\x00-\x20\x7f~^:?*\[\\]")
_TOP_KEYS = frozenset({"version", "github", "milestones", "phase_order", "priorities", "branches", "verification"})
_GITHUB_KEYS = frozenset({"hosts", "host"})
_MILESTONE_KEYS = frozenset({"required"})
_PRIORITY_KEYS = frozenset({"order", "labels", "wave_priority"})
_BRANCH_KEYS = frozenset({"prefix", "protected_patterns"})
_VERIF_KEYS = frozenset({"command", "affected_command", "require_executed_tests", "skip_policy"})


def _is_nonempty_str(value):
    return isinstance(value, str) and bool(value.strip())


def validate_hostname(host, field_name="host"):
    """Validate and normalize a GitHub/GHES hostname (no scheme, port, or path)."""
    if not _is_nonempty_str(host):
        raise ValueError(f"{field_name} must be a non-empty hostname string.")
    cleaned = host.strip().lower()
    if ".." in cleaned or not _HOSTNAME_RE.match(cleaned):
        raise ValueError(f"Invalid {field_name}: {host!r}")
    return cleaned


def validate_branch_prefix(prefix):
    """Validate a configured git branch prefix."""
    if not isinstance(prefix, str) or not prefix:
        raise ValueError("branches.prefix must be a non-empty string.")
    if _BRANCH_BAD_RE.search(prefix) or ".." in prefix or "//" in prefix or "@{" in prefix:
        raise ValueError(f"Invalid branches.prefix: {prefix!r}")
    if prefix.startswith(("/", "-", ".")) or prefix.endswith(".lock"):
        raise ValueError(f"Invalid branches.prefix: {prefix!r}")
    return prefix


def _validate_command_argv(raw, field_name):
    if raw is None:
        return None
    if (
        not isinstance(raw, list)
        or not raw
        or not all(isinstance(arg, str) and arg and "\0" not in arg for arg in raw)
    ):
        raise ValueError(f"{field_name} must be null or a non-empty list of non-empty strings.")
    return list(raw)


def _check_unknown_keys(mapping, allowed, section):
    unknown = sorted(set(mapping.keys()) - allowed)
    if unknown:
        raise ValueError(f"Unknown key(s) in {section}: {', '.join(unknown)}")


def validate_priority_config(raw_priorities):
    """Validate and normalize a priorities configuration block."""
    if raw_priorities is None:
        return copy.deepcopy(DEFAULT_WORKFLOW_CONFIG["priorities"])
    if not isinstance(raw_priorities, dict):
        raise ValueError("priorities must be an object.")
    _check_unknown_keys(raw_priorities, _PRIORITY_KEYS, "priorities")

    raw_order = raw_priorities.get("order")
    custom_order = raw_order is not None
    if raw_order is None:
        order = list(DEFAULT_PRIORITY_ORDER)
    else:
        if not isinstance(raw_order, list) or not raw_order:
            raise ValueError("priorities.order must be a non-empty list of strings.")
        order = []
        seen_upper = set()
        for entry in raw_order:
            if not _is_nonempty_str(entry):
                raise ValueError("priorities.order entries must be non-empty strings.")
            cleaned = entry.strip()
            upper = cleaned.upper()
            if upper in seen_upper:
                raise ValueError(f"Duplicate priority in priorities.order: {cleaned!r}")
            seen_upper.add(upper)
            order.append(cleaned)

    by_upper = {name.upper(): name for name in order}
    raw_labels = raw_priorities.get("labels")
    labels = {}
    if raw_labels is not None:
        if not isinstance(raw_labels, dict):
            raise ValueError("priorities.labels must be an object.")
        for key, aliases in raw_labels.items():
            if not _is_nonempty_str(key):
                raise ValueError("priorities.labels keys must be non-empty strings.")
            canon = by_upper.get(key.strip().upper())
            if canon is None:
                raise ValueError(f"priorities.labels key {key!r} is not present in priorities.order.")
            if canon in labels:
                raise ValueError(f"Duplicate priority key in priorities.labels: {key!r}")
            if not isinstance(aliases, list) or not aliases or not all(_is_nonempty_str(a) for a in aliases):
                raise ValueError(f"priorities.labels[{key!r}] must be a non-empty list of strings.")
            deduped = []
            seen_a = set()
            for a in aliases:
                val = a.strip()
                low = val.lower()
                if low not in seen_a:
                    seen_a.add(low)
                    deduped.append(val)
            labels[canon] = deduped

    for name in order:
        if name not in labels:
            if not custom_order and name in DEFAULT_PRIORITY_LABELS:
                labels[name] = list(DEFAULT_PRIORITY_LABELS[name])
            else:
                low = name.lower()
                labels[name] = [f"priority:{low}", low]

    # Detect case-insensitive label alias collisions across distinct priorities.
    claimed_aliases = {}
    for name in order:
        for alias in labels[name]:
            low = alias.lower()
            prev = claimed_aliases.get(low)
            if prev is not None and prev != name:
                raise ValueError(
                    f"Priority label alias {alias!r} collides between {prev!r} and {name!r}."
                )
            claimed_aliases[low] = name

    if "wave_priority" in raw_priorities:
        raw_wave = raw_priorities["wave_priority"]
        if raw_wave is None:
            wave_priority = None
        else:
            if not _is_nonempty_str(raw_wave):
                raise ValueError("priorities.wave_priority must be a non-empty string or null.")
            canon_wave = by_upper.get(raw_wave.strip().upper())
            if canon_wave is None:
                raise ValueError(f"priorities.wave_priority {raw_wave!r} is not in priorities.order.")
            wave_priority = canon_wave
    else:
        wave_priority = order[-1] if custom_order else DEFAULT_WAVE_PRIORITY

    return {
        "order": order,
        "labels": labels,
        "wave_priority": wave_priority,
    }


def validate_workflow_config(raw):
    """Validate and merge a declarative workflow configuration onto defaults."""
    if not isinstance(raw, dict):
        raise ValueError("Workflow config must be a JSON object.")
    _check_unknown_keys(raw, _TOP_KEYS, "workflow config")
    ver = raw.get("version")
    if type(ver) is not int or ver != 1:
        raise ValueError("Workflow config requires integer version 1.")

    cfg = copy.deepcopy(DEFAULT_WORKFLOW_CONFIG)

    if "github" in raw:
        gh = raw["github"]
        if not isinstance(gh, dict):
            raise ValueError("github must be an object.")
        _check_unknown_keys(gh, _GITHUB_KEYS, "github")
        if "hosts" in gh:
            raw_hosts = gh["hosts"]
            if not isinstance(raw_hosts, list) or not raw_hosts:
                raise ValueError("github.hosts must be a non-empty list of hostnames.")
            hosts = []
            seen = set()
            for h in raw_hosts:
                norm = validate_hostname(h, "github.hosts entry")
                if norm not in seen:
                    seen.add(norm)
                    hosts.append(norm)
            cfg["github"]["hosts"] = hosts
        if "host" in gh:
            raw_host = gh["host"]
            if raw_host is None:
                cfg["github"]["host"] = None
            else:
                norm_host = validate_hostname(raw_host, "github.host")
                cfg["github"]["host"] = norm_host
                if norm_host not in cfg["github"]["hosts"]:
                    cfg["github"]["hosts"].append(norm_host)

    if "milestones" in raw:
        ms = raw["milestones"]
        if not isinstance(ms, dict):
            raise ValueError("milestones must be an object.")
        _check_unknown_keys(ms, _MILESTONE_KEYS, "milestones")
        if "required" in ms:
            if type(ms["required"]) is not bool:
                raise ValueError("milestones.required must be a boolean.")
            cfg["milestones"]["required"] = ms["required"]

    if "phase_order" in raw:
        raw_po = raw["phase_order"]
        if raw_po is None:
            cfg["phase_order"] = list(DEFAULT_PHASE_ORDER)
        else:
            if not isinstance(raw_po, list) or not raw_po or not all(_is_nonempty_str(p) for p in raw_po):
                raise ValueError("phase_order must be a non-empty list of strings.")
            cfg["phase_order"] = [p.strip() for p in raw_po]

    if "priorities" in raw:
        cfg["priorities"] = validate_priority_config(raw["priorities"])

    if "branches" in raw:
        br = raw["branches"]
        if not isinstance(br, dict):
            raise ValueError("branches must be an object.")
        _check_unknown_keys(br, _BRANCH_KEYS, "branches")
        if "prefix" in br:
            cfg["branches"]["prefix"] = validate_branch_prefix(br["prefix"])
        if "protected_patterns" in br:
            raw_pats = br["protected_patterns"]
            if not isinstance(raw_pats, list) or not raw_pats or not all(_is_nonempty_str(p) for p in raw_pats):
                raise ValueError("branches.protected_patterns must be a non-empty list of strings.")
            cfg["branches"]["protected_patterns"] = [p.strip() for p in raw_pats]

    if "verification" in raw:
        vf = raw["verification"]
        if not isinstance(vf, dict):
            raise ValueError("verification must be an object.")
        _check_unknown_keys(vf, _VERIF_KEYS, "verification")
        if "command" in vf:
            cfg["verification"]["command"] = _validate_command_argv(vf["command"], "verification.command")
        if "affected_command" in vf:
            cfg["verification"]["affected_command"] = _validate_command_argv(
                vf["affected_command"], "verification.affected_command"
            )
        if "require_executed_tests" in vf:
            if type(vf["require_executed_tests"]) is not bool:
                raise ValueError("verification.require_executed_tests must be a boolean.")
            cfg["verification"]["require_executed_tests"] = vf["require_executed_tests"]
        if "skip_policy" in vf:
            if vf["skip_policy"] not in VALID_SKIP_POLICIES:
                raise ValueError(f"verification.skip_policy must be one of {VALID_SKIP_POLICIES}.")
            cfg["verification"]["skip_policy"] = vf["skip_policy"]

    return cfg


def load_workflow_config(config_path=None, repo_root=None):
    """Load explicit --config, auto-discover .agent-harness/ticket-flow.json, or return defaults."""
    if config_path is not None:
        path = Path(config_path)
        data = json.loads(path.read_text(encoding="utf-8"))
        return validate_workflow_config(data)
    if repo_root is not None:
        root = Path(repo_root).resolve(strict=True)
        candidate = root / DEFAULT_CONFIG_RELPATH
        if os.path.lexists(candidate):
            resolved = candidate.resolve(strict=True)
            if not resolved.is_relative_to(root):
                raise ValueError(f"Workflow config symlink escapes repo_root: {candidate}")
            if not resolved.is_file():
                raise ValueError(f"Workflow config path is not a regular file: {candidate}")
            data = json.loads(resolved.read_text(encoding="utf-8"))
            return validate_workflow_config(data)
    return copy.deepcopy(DEFAULT_WORKFLOW_CONFIG)


def is_protected_branch(branch, protected_patterns=None):
    """Return True if branch is blank or matches any configured protected branch pattern."""
    if not _is_nonempty_str(branch):
        return True
    name = branch.strip()
    patterns = protected_patterns if protected_patterns is not None else DEFAULT_PROTECTED_PATTERNS
    for pat in patterns:
        if not _is_nonempty_str(pat):
            continue
        cleaned = pat.strip()
        if name == cleaned or fnmatch.fnmatchcase(name, cleaned):
            return True
    return False


def effective_allowed_hosts(config=None, extra_host=None):
    """Return deduplicated lowercase allowed GitHub/GHES hosts from config and optional --host."""
    hosts = []
    seen = set()
    cfg_gh = (config or {}).get("github", {}) if isinstance(config, dict) else {}
    raw_list = list(cfg_gh.get("hosts") or DEFAULT_GITHUB_HOSTS)
    if cfg_gh.get("host"):
        raw_list.append(cfg_gh["host"])
    if extra_host:
        raw_list.append(extra_host)
    for item in raw_list:
        norm = validate_hostname(item, "allowed host")
        if norm not in seen:
            seen.add(norm)
            hosts.append(norm)
    return tuple(hosts)


def resolve_verification_argv(raw_argv):
    """Expand {python} placeholder in a configured verification command argv."""
    argv = _validate_command_argv(raw_argv, "verification command")
    return [sys.executable if arg == "{python}" else arg for arg in argv]
