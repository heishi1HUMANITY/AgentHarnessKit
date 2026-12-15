"""Declarative team policy parser, precedence merger, exception validator, and check binder."""
from __future__ import annotations

import datetime
import hashlib
import json
import re

ALLOWED_TOP = frozenset({
    "version", "scope", "owner", "review_required", "mandatory_checks", "remove_checks", "exceptions",
})
ALLOWED_CHECK = frozenset({"id", "min_evidence", "skip_policy"})
ALLOWED_EXC = frozenset({
    "id", "check_id", "reason", "approved_by", "expires_on", "allow_min_evidence", "allow_skip_policy",
})
EVIDENCE_RANK = {"command": 1, "junit": 2}
SKIP_RANK = {"allow_partial": 1, "forbid": 2}
_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def _parse_iso_date(value, label="date"):
    if not isinstance(value, str) or not _ISO_DATE_RE.fullmatch(value):
        raise ValueError(f"Invalid {label} date: {value!r}")
    try:
        return datetime.date.fromisoformat(value)
    except ValueError as err:
        raise ValueError(f"Invalid {label} date: {value!r}") from err


def _canonical_exception_binding(exc):
    item = {
        "id": exc["id"],
        "check_id": exc["check_id"],
        "approved_by": exc["approved_by"],
        "expires_on": exc["expires_on"],
    }
    if "allow_min_evidence" in exc:
        item["allow_min_evidence"] = exc["allow_min_evidence"]
    if "allow_skip_policy" in exc:
        item["allow_skip_policy"] = exc["allow_skip_policy"]
    return item


def _unique_pairs(pairs):
    out = dict(pairs)
    if len(out) != len(pairs):
        raise ValueError("Duplicate JSON key in policy.")
    return out


def _canonical_sha256(obj):
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def parse_policy(raw_bytes):
    """Parse and strictly validate a versioned team policy JSON document."""
    text = raw_bytes.decode("utf-8") if isinstance(raw_bytes, (bytes, bytearray)) else raw_bytes
    data = json.loads(text, object_pairs_hook=_unique_pairs)
    if not isinstance(data, dict):
        raise ValueError("Policy must be a JSON object.")
    unknown = sorted(set(data.keys()) - ALLOWED_TOP)
    if unknown:
        raise ValueError(f"Unknown policy field(s): {unknown}")
    if data.get("version") != 1 or type(data.get("version")) is not int:
        raise ValueError("Policy version must be integer 1.")
    for req in ("scope", "owner"):
        if not isinstance(data.get(req), str) or not data[req].strip():
            raise ValueError(f"Policy '{req}' must be a non-empty string.")
    if "review_required" in data and type(data["review_required"]) is not bool:
        raise ValueError("Policy 'review_required' must be a boolean.")

    checks = data.get("mandatory_checks")
    if not isinstance(checks, list):
        raise ValueError("Policy 'mandatory_checks' must be a list.")
    seen_checks = set()
    norm_checks = []
    for item in checks:
        if not isinstance(item, dict):
            raise ValueError("Each mandatory check must be an object.")
        if not {"id", "min_evidence"}.issubset(item.keys()) or set(item.keys()) - ALLOWED_CHECK:
            raise ValueError(f"Invalid mandatory check fields: {item!r}")
        cid = item["id"]
        if not isinstance(cid, str) or not cid.strip() or cid in seen_checks:
            raise ValueError(f"Duplicate or empty check id: {cid!r}")
        seen_checks.add(cid)
        if item["min_evidence"] not in EVIDENCE_RANK:
            raise ValueError(f"Invalid min_evidence: {item['min_evidence']!r}")
        sp = item.get("skip_policy", "forbid")
        if sp not in SKIP_RANK:
            raise ValueError(f"Invalid skip_policy: {sp!r}")
        norm_checks.append({"id": cid, "min_evidence": item["min_evidence"], "skip_policy": sp})

    remove_checks = data.get("remove_checks", [])
    if not isinstance(remove_checks, list) or not all(isinstance(x, str) and x.strip() for x in remove_checks):
        raise ValueError("remove_checks must be a list of non-empty strings.")

    exceptions = data.get("exceptions", [])
    if not isinstance(exceptions, list):
        raise ValueError("exceptions must be a list.")
    seen_exc = set()
    norm_exc = []
    for exc in exceptions:
        if not isinstance(exc, dict):
            raise ValueError("Each exception must be an object.")
        req_exc = {"id", "check_id", "reason", "approved_by", "expires_on"}
        if not req_exc.issubset(exc.keys()) or set(exc.keys()) - ALLOWED_EXC:
            raise ValueError(f"Invalid exception fields: {exc!r}")
        eid = exc["id"]
        if not isinstance(eid, str) or not eid.strip() or eid in seen_exc:
            raise ValueError(f"Duplicate or empty exception id: {eid!r}")
        seen_exc.add(eid)
        for sfield in ("check_id", "reason", "approved_by"):
            if not isinstance(exc[sfield], str) or not exc[sfield].strip():
                raise ValueError(f"Exception '{sfield}' must be non-empty.")
        _parse_iso_date(exc["expires_on"], "expires_on")
        if "allow_min_evidence" in exc and exc["allow_min_evidence"] not in EVIDENCE_RANK:
            raise ValueError("Invalid allow_min_evidence.")
        if "allow_skip_policy" in exc and exc["allow_skip_policy"] not in SKIP_RANK:
            raise ValueError("Invalid allow_skip_policy.")
        norm_exc.append(dict(exc))

    return {
        "version": 1,
        "scope": data["scope"].strip(),
        "owner": data["owner"].strip(),
        "review_required": data.get("review_required", False),
        "mandatory_checks": norm_checks,
        "remove_checks": list(remove_checks),
        "exceptions": norm_exc,
    }


def merge_policies(org_baseline=None, project_overlay=None, as_of=None, require_org_baseline=False):
    """Merge kit defaults, organization baseline, and project overlay with exception checks."""
    today = _parse_iso_date(as_of, "as_of") if as_of is not None else datetime.date.today()
    errors = []
    if require_org_baseline and org_baseline is None:
        return {
            "status": "INVALID",
            "effective_policy": None,
            "effective_policy_digest": None,
            "active_exceptions": [],
            "errors": ["missing_mandatory_policy: organization baseline is required."],
        }
    if org_baseline is None and project_overlay is None:
        return {
            "status": "INVALID",
            "effective_policy": None,
            "effective_policy_digest": None,
            "active_exceptions": [],
            "errors": ["At least one policy (org_baseline or project_overlay) is required."],
        }

    # Check all exceptions for expiry, org-owner approval, and cross-layer duplicate IDs
    all_exceptions = []
    seen_exc_ids = set()
    for src, pol in (("org", org_baseline), ("project", project_overlay)):
        if not pol:
            continue
        for exc in pol.get("exceptions", []):
            if exc["id"] in seen_exc_ids:
                errors.append(f"duplicate_exception_id: {exc['id']} defined in both org baseline and project overlay.")
                continue
            seen_exc_ids.add(exc["id"])
            exp_date = _parse_iso_date(exc["expires_on"], "expires_on")
            if exp_date < today:
                errors.append(f"expired_exception: {exc['id']} expired on {exc['expires_on']}.")
            elif src == "project" and org_baseline and exc["approved_by"] != org_baseline["owner"]:
                errors.append(
                    f"unapproved_exception: {exc['id']} approved_by '{exc['approved_by']}' != org owner '{org_baseline['owner']}'."
                )
            else:
                all_exceptions.append(exc)

    exc_by_check = {}
    for exc in all_exceptions:
        exc_by_check.setdefault(exc["check_id"], []).append(exc)

    merged_checks = {}
    if org_baseline:
        for chk in org_baseline["mandatory_checks"]:
            merged_checks[chk["id"]] = dict(chk)

    if project_overlay:
        for rem in project_overlay.get("remove_checks", []):
            if rem in merged_checks:
                errors.append(f"cannot_delete_org_check: project cannot remove '{rem}'.")
        for chk in project_overlay["mandatory_checks"]:
            cid = chk["id"]
            if cid in merged_checks:
                base_chk = merged_checks[cid]
                check_excs = exc_by_check.get(cid, [])
                if EVIDENCE_RANK[chk["min_evidence"]] < EVIDENCE_RANK[base_chk["min_evidence"]]:
                    allowed = any(e.get("allow_min_evidence") == chk["min_evidence"] for e in check_excs)
                    if not allowed:
                        errors.append(f"conflict_weaken_evidence: '{cid}' cannot weaken {base_chk['min_evidence']} -> {chk['min_evidence']}.")
                        continue
                if SKIP_RANK[chk["skip_policy"]] < SKIP_RANK[base_chk["skip_policy"]]:
                    allowed = any(e.get("allow_skip_policy") == chk["skip_policy"] for e in check_excs)
                    if not allowed:
                        errors.append(f"conflict_weaken_skip_policy: '{cid}' cannot weaken {base_chk['skip_policy']} -> {chk['skip_policy']}.")
                        continue
                merged_checks[cid] = dict(chk)
            else:
                merged_checks[cid] = dict(chk)

    if org_baseline and project_overlay and project_overlay["scope"] != org_baseline["scope"]:
        scope = f"{org_baseline['scope']}/{project_overlay['scope']}"
    else:
        scope = (project_overlay or org_baseline)["scope"]

    effective = {
        "version": 1,
        "scope": scope,
        "owner": (org_baseline or project_overlay)["owner"],
        "review_required": bool(
            (org_baseline or {}).get("review_required", False)
            or (project_overlay or {}).get("review_required", False)
        ),
        "mandatory_checks": [merged_checks[k] for k in sorted(merged_checks)],
        "active_exceptions": [
            _canonical_exception_binding(e)
            for e in sorted(all_exceptions, key=lambda x: (x["id"], x["check_id"]))
        ],
    }
    return {
        "status": "OK" if not errors else "INVALID",
        "effective_policy": effective if not errors else None,
        "effective_policy_digest": _canonical_sha256(effective) if not errors else None,
        "active_exceptions": all_exceptions,
        "errors": errors,
    }


def resolve_effective_policy(raw_bytes=None, *, org_raw_bytes=None, as_of=None, require_org_baseline=False):
    """Parse and merge organization baseline and/or project overlay policies, failing closed on any error."""
    org_parsed = parse_policy(org_raw_bytes) if org_raw_bytes is not None else None
    proj_parsed = parse_policy(raw_bytes) if raw_bytes is not None else None
    merged = merge_policies(
        org_baseline=org_parsed,
        project_overlay=proj_parsed,
        as_of=as_of,
        require_org_baseline=require_org_baseline,
    )
    if merged["status"] != "OK":
        raise ValueError("; ".join(merged["errors"]))
    return merged["effective_policy"], merged["effective_policy_digest"], merged["active_exceptions"]


def _resolve_active_exception_list(effective_policy, active_exceptions=None):
    if active_exceptions is not None:
        return [e for e in active_exceptions if isinstance(e, dict) and "check_id" in e]
    return [
        e for e in (effective_policy.get("active_exceptions", []) if isinstance(effective_policy, dict) else [])
        if isinstance(e, dict) and "check_id" in e
    ]


def effective_check_requirements(effective_policy, active_exceptions=None):
    """Return per-check effective min_evidence and skip_policy after applying matching active exceptions."""
    exc_by_check = {}
    for exc in _resolve_active_exception_list(effective_policy, active_exceptions):
        exc_by_check.setdefault(exc["check_id"], []).append(exc)

    reqs = {}
    for req in effective_policy.get("mandatory_checks", []):
        cid = req["id"]
        eff_ev = req["min_evidence"]
        eff_sp = req.get("skip_policy", "forbid")
        for exc in exc_by_check.get(cid, []):
            allow_ev = exc.get("allow_min_evidence")
            if allow_ev in EVIDENCE_RANK and EVIDENCE_RANK[allow_ev] < EVIDENCE_RANK[eff_ev]:
                eff_ev = allow_ev
            allow_sp = exc.get("allow_skip_policy")
            if allow_sp in SKIP_RANK and SKIP_RANK[allow_sp] < SKIP_RANK[eff_sp]:
                eff_sp = allow_sp
        reqs[cid] = {"id": cid, "min_evidence": eff_ev, "skip_policy": eff_sp}
    return reqs


def validate_checks_against_policy(
    checks_config,
    effective_policy,
    active_exceptions=None,
    *,
    require_scope=False,
    expected_policy_digest=None,
):
    """Verify checks.json satisfies mandatory_checks, min_evidence, skip_policy, scope, and policy_digest."""
    errors = []
    if not isinstance(checks_config, dict):
        return {"valid": False, "errors": ["invalid_checks_config"]}

    expected_scope = effective_policy.get("scope")
    if expected_scope is not None and (require_scope or "scope" in checks_config):
        if checks_config.get("scope") != expected_scope:
            errors.append("scope_mismatch")

    if expected_policy_digest is not None:
        if checks_config.get("policy_digest") != expected_policy_digest:
            errors.append("applied_policy_digest_mismatch")

    by_id = {c["id"]: c for c in checks_config.get("checks", []) if isinstance(c, dict) and "id" in c}
    eff_reqs = effective_check_requirements(effective_policy, active_exceptions)

    for req in effective_policy.get("mandatory_checks", []):
        cid = req["id"]
        eff = eff_reqs[cid]
        if cid not in by_id:
            errors.append(f"missing_mandatory_check:{cid}")
            continue
        chk = by_id[cid]
        raw_kind = chk.get("kind", "command")
        actual_kind = raw_kind if isinstance(raw_kind, str) else "command"
        if EVIDENCE_RANK.get(actual_kind, 0) < EVIDENCE_RANK[eff["min_evidence"]]:
            errors.append(f"weak_evidence:{cid} requires {eff['min_evidence']}, got {actual_kind}")
        raw_sp = chk.get("skip_policy", "forbid")
        actual_sp = raw_sp if isinstance(raw_sp, str) else ""
        if SKIP_RANK.get(actual_sp, 0) < SKIP_RANK[eff["skip_policy"]]:
            errors.append(f"weak_skip_policy:{cid} requires {eff['skip_policy']}, got {raw_sp}")
    return {"valid": len(errors) == 0, "errors": errors}
