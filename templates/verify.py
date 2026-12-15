"""Run the reviewed local checks. Print one receipt to stdout, progress to stderr."""
import argparse
import datetime
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import uuid
import xml.etree.ElementTree as ET

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent

_PROTECTED_PATHS = frozenset({".agent-harness/checks.json", ".agent-harness/verify.py"})
_EVIDENCE_RANK = {"command": 1, "junit": 2}
_SKIP_RANK = {"allow_partial": 1, "forbid": 2}
_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_TEAM_POLICY_TOP = frozenset({
    "version", "scope", "owner", "review_required", "mandatory_checks", "remove_checks", "exceptions",
})
_TEAM_POLICY_CHECK = frozenset({"id", "min_evidence", "skip_policy"})
_TEAM_POLICY_EXC = frozenset({
    "id", "check_id", "reason", "approved_by", "expires_on", "allow_min_evidence", "allow_skip_policy",
})
_LEGACY_POLICY_TOP = frozenset({"version", "mandatory_ids", "expected_scope", "default_skip_policy"})
_TRANSIENT_CACHE_DIRS = frozenset({
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".hypothesis",
    ".tox",
    ".nox",
    ".nyc_output",
})
_TRANSIENT_CACHE_FILES = frozenset({".phpunit.result.cache", ".coverage"})
_TRANSIENT_CACHE_SUFFIXES = (".pyc", ".pyo")


def unique_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate JSON field in JSON config")
    return fields


def _canonical_sha256(obj):
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _parse_iso_date(value, label="date"):
    if not isinstance(value, str) or not _ISO_DATE_RE.fullmatch(value):
        raise ValueError(f"Invalid {label} date: {value!r}")
    try:
        return datetime.date.fromisoformat(value)
    except ValueError as err:
        raise ValueError(f"Invalid {label} date: {value!r}") from err


def load_checks(raw):
    data = json.loads(raw, object_pairs_hook=unique_fields)
    if not isinstance(data, dict) or not {"version", "checks"}.issubset(data.keys()):
        raise ValueError("expected version and checks")
    version = data["version"]
    if type(version) is not int or version not in (1, 2):
        raise ValueError("expected version 1 or 2")
    if version == 1 and set(data.keys()) != {"version", "checks"}:
        raise ValueError("v1 checks.json allows only version and checks")
    if version == 2 and not set(data.keys()).issubset({"version", "scope", "policy_digest", "checks"}):
        raise ValueError("unexpected top-level field in v2 checks.json")
    scope = data.get("scope")
    if scope is not None and not isinstance(scope, str):
        raise ValueError("scope must be a string or null")
    policy_digest = data.get("policy_digest")
    if policy_digest is not None and (not isinstance(policy_digest, str) or not _SHA256_RE.fullmatch(policy_digest)):
        raise ValueError("policy_digest must be a 64-char hex string or null")
    checks = data["checks"]
    if not isinstance(checks, list):
        raise ValueError("expected an array of checks")
    seen = set()
    allowed_v2 = {"id", "argv", "kind", "report_path", "skip_policy", "require_executed_tests"}
    for check in checks:
        if not isinstance(check, dict):
            raise ValueError("each check must be an object")
        if version == 1 and set(check.keys()) != {"id", "argv"}:
            raise ValueError("use only id and argv for each v1 required check")
        if version == 2 and (not {"id", "argv"}.issubset(check.keys()) or not set(check.keys()).issubset(allowed_v2)):
            raise ValueError("invalid fields in v2 check")
        key, argv = check["id"], check["argv"]
        if not isinstance(key, str) or not key.strip() or key in seen:
            raise ValueError("check IDs must be unique nonempty strings")
        seen.add(key)
        if not isinstance(argv, list) or not argv or not all(
            isinstance(s, str) and s and "\0" not in s for s in argv
        ):
            raise ValueError("expected a nonempty argument list")
        kind = check.get("kind", "command")
        if kind not in ("command", "junit"):
            raise ValueError("check kind must be 'command' or 'junit'")
        if kind == "junit":
            rp = check.get("report_path")
            if not isinstance(rp, str) or not rp.strip():
                raise ValueError("junit check requires non-empty report_path")
        if "skip_policy" in check and check["skip_policy"] not in ("forbid", "allow_partial"):
            raise ValueError("skip_policy must be 'forbid' or 'allow_partial'")
        if "require_executed_tests" in check and type(check["require_executed_tests"]) is not bool:
            raise ValueError("require_executed_tests must be a boolean")
    return scope, policy_digest, checks


def _parse_team_policy_doc(data):
    unknown = sorted(set(data.keys()) - _TEAM_POLICY_TOP)
    if unknown:
        raise ValueError(f"Unknown policy field(s): {unknown}")
    if type(data.get("version")) is not int or data["version"] != 1:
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
        if not {"id", "min_evidence"}.issubset(item.keys()) or set(item.keys()) - _TEAM_POLICY_CHECK:
            raise ValueError(f"Invalid mandatory check fields: {item!r}")
        cid = item["id"]
        if not isinstance(cid, str) or not cid.strip() or cid in seen_checks:
            raise ValueError(f"Duplicate or empty check id: {cid!r}")
        seen_checks.add(cid)
        if item["min_evidence"] not in _EVIDENCE_RANK:
            raise ValueError(f"Invalid min_evidence: {item['min_evidence']!r}")
        sp = item.get("skip_policy", "forbid")
        if sp not in _SKIP_RANK:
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
        if not req_exc.issubset(exc.keys()) or set(exc.keys()) - _TEAM_POLICY_EXC:
            raise ValueError(f"Invalid exception fields: {exc!r}")
        eid = exc["id"]
        if not isinstance(eid, str) or not eid.strip() or eid in seen_exc:
            raise ValueError(f"Duplicate or empty exception id: {eid!r}")
        seen_exc.add(eid)
        for sfield in ("check_id", "reason", "approved_by"):
            if not isinstance(exc[sfield], str) or not exc[sfield].strip():
                raise ValueError(f"Exception '{sfield}' must be non-empty.")
        _parse_iso_date(exc["expires_on"], "expires_on")
        if "allow_min_evidence" in exc and exc["allow_min_evidence"] not in _EVIDENCE_RANK:
            raise ValueError("Invalid allow_min_evidence.")
        if "allow_skip_policy" in exc and exc["allow_skip_policy"] not in _SKIP_RANK:
            raise ValueError("Invalid allow_skip_policy.")
        norm_exc.append(dict(exc))

    return {
        "version": 1,
        "scope": data["scope"].strip(),
        "owner": data["owner"].strip(),
        "review_required": bool(data.get("review_required", False)),
        "mandatory_checks": norm_checks,
        "remove_checks": list(remove_checks),
        "exceptions": norm_exc,
    }


def _merge_team_policies(org_baseline=None, project_overlay=None, as_of=None, require_org_baseline=False):
    today = _parse_iso_date(as_of, "as_of") if as_of is not None else datetime.date.today()
    errors = []
    if require_org_baseline and org_baseline is None:
        raise ValueError("missing_mandatory_policy: organization baseline is required.")
    if org_baseline is None and project_overlay is None:
        raise ValueError("At least one policy (org_baseline or project_overlay) is required.")

    active_exceptions = []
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
                active_exceptions.append(exc)

    exc_by_check = {}
    for exc in active_exceptions:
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
                if _EVIDENCE_RANK[chk["min_evidence"]] < _EVIDENCE_RANK[base_chk["min_evidence"]]:
                    allowed = any(e.get("allow_min_evidence") == chk["min_evidence"] for e in check_excs)
                    if not allowed:
                        errors.append(
                            f"conflict_weaken_evidence: '{cid}' cannot weaken {base_chk['min_evidence']} -> {chk['min_evidence']}."
                        )
                        continue
                if _SKIP_RANK[chk["skip_policy"]] < _SKIP_RANK[base_chk["skip_policy"]]:
                    allowed = any(e.get("allow_skip_policy") == chk["skip_policy"] for e in check_excs)
                    if not allowed:
                        errors.append(
                            f"conflict_weaken_skip_policy: '{cid}' cannot weaken {base_chk['skip_policy']} -> {chk['skip_policy']}."
                        )
                        continue
                merged_checks[cid] = dict(chk)
            else:
                merged_checks[cid] = dict(chk)

    if errors:
        raise ValueError("; ".join(errors))

    if org_baseline and project_overlay and project_overlay["scope"] != org_baseline["scope"]:
        scope = f"{org_baseline['scope']}/{project_overlay['scope']}"
    else:
        scope = (project_overlay or org_baseline)["scope"]

    exc_bindings = []
    for exc in sorted(active_exceptions, key=lambda x: (x["id"], x["check_id"])):
        binding = {
            "id": exc["id"],
            "check_id": exc["check_id"],
            "approved_by": exc["approved_by"],
            "expires_on": exc["expires_on"],
        }
        if "allow_min_evidence" in exc:
            binding["allow_min_evidence"] = exc["allow_min_evidence"]
        if "allow_skip_policy" in exc:
            binding["allow_skip_policy"] = exc["allow_skip_policy"]
        exc_bindings.append(binding)

    effective = {
        "version": 1,
        "scope": scope,
        "owner": (org_baseline or project_overlay)["owner"],
        "review_required": bool(
            (org_baseline or {}).get("review_required", False)
            or (project_overlay or {}).get("review_required", False)
        ),
        "mandatory_checks": [merged_checks[k] for k in sorted(merged_checks)],
        "active_exceptions": exc_bindings,
    }
    policy_digest = _canonical_sha256(effective)

    eff_reqs = {}
    for req in effective["mandatory_checks"]:
        cid = req["id"]
        eff_ev = req["min_evidence"]
        eff_sp = req["skip_policy"]
        for exc in exc_by_check.get(cid, []):
            allow_ev = exc.get("allow_min_evidence")
            if allow_ev in _EVIDENCE_RANK and _EVIDENCE_RANK[allow_ev] < _EVIDENCE_RANK[eff_ev]:
                eff_ev = allow_ev
            allow_sp = exc.get("allow_skip_policy")
            if allow_sp in _SKIP_RANK and _SKIP_RANK[allow_sp] < _SKIP_RANK[eff_sp]:
                eff_sp = allow_sp
        eff_reqs[cid] = {"id": cid, "min_evidence": eff_ev, "skip_policy": eff_sp}

    return {
        "format": "team_policy",
        "policy_digest": policy_digest,
        "expected_scope": effective["scope"],
        "default_skip_policy": "forbid",
        "review_required": effective["review_required"],
        "mandatory_checks": eff_reqs,
        "active_exceptions": active_exceptions,
    }


def _decode_policy_json(raw):
    text = raw.decode("utf-8") if isinstance(raw, (bytes, bytearray)) else raw
    data = json.loads(text, object_pairs_hook=unique_fields)
    if not isinstance(data, dict):
        raise ValueError("invalid policy JSON")
    has_team = "mandatory_checks" in data
    has_legacy = "mandatory_ids" in data
    if has_team and has_legacy:
        raise ValueError("policy cannot mix mandatory_checks and legacy mandatory_ids")
    if not has_team and not has_legacy:
        raise ValueError("invalid policy JSON")
    return data, has_team


def load_effective_policy(project_raw=None, org_raw=None, *, as_of=None, require_org_baseline=False):
    """Load and merge optional organization baseline and project overlay policies."""
    if org_raw is None and not require_org_baseline:
        if project_raw is None:
            raise ValueError("At least one policy (org_baseline or project_overlay) is required.")
        return load_policy(project_raw, as_of=as_of)
    if require_org_baseline and org_raw is None:
        raise ValueError("missing_mandatory_policy: organization baseline is required.")
    org_data, org_is_team = _decode_policy_json(org_raw)
    if not org_is_team:
        raise ValueError("--org-policy must use team policy format (mandatory_checks).")
    org_parsed = _parse_team_policy_doc(org_data)
    proj_parsed = None
    if project_raw is not None:
        proj_data, proj_is_team = _decode_policy_json(project_raw)
        if not proj_is_team:
            raise ValueError("--policy combined with --org-policy must use team policy format (mandatory_checks).")
        proj_parsed = _parse_team_policy_doc(proj_data)
    return _merge_team_policies(
        org_baseline=org_parsed,
        project_overlay=proj_parsed,
        as_of=as_of,
        require_org_baseline=require_org_baseline,
    )


def load_policy(raw, as_of=None):
    data, has_team = _decode_policy_json(raw)
    if has_team:
        parsed = _parse_team_policy_doc(data)
        return _merge_team_policies(org_baseline=None, project_overlay=parsed, as_of=as_of)

    # Deprecated legacy verify-policy format (mandatory_ids)
    unknown = sorted(set(data.keys()) - _LEGACY_POLICY_TOP)
    if unknown:
        raise ValueError(f"Unknown legacy policy field(s): {unknown}")
    if type(data.get("version")) is not int or data["version"] != 1:
        raise ValueError("invalid policy JSON")
    mids = data.get("mandatory_ids")
    if not isinstance(mids, list):
        raise ValueError("invalid policy JSON")
    seen_mids = set()
    for mid in mids:
        if not isinstance(mid, str) or not mid.strip() or mid in seen_mids:
            raise ValueError("policy mandatory_ids must be unique non-empty strings")
        seen_mids.add(mid)
    expected_scope = data.get("expected_scope")
    if expected_scope is not None and (not isinstance(expected_scope, str) or not expected_scope.strip()):
        raise ValueError("policy expected_scope must be a non-empty string or null")
    default_sp = data.get("default_skip_policy", "forbid")
    if default_sp not in ("forbid", "allow_partial"):
        raise ValueError("policy default_skip_policy must be 'forbid' or 'allow_partial'")
    print(
        "[verify] deprecated legacy verify-policy format detected; migrate to team-policy.schema.json (mandatory_checks).",
        file=sys.stderr,
    )
    return {
        "format": "legacy_verify_policy",
        "policy_digest": None,
        "expected_scope": expected_scope.strip() if expected_scope is not None else None,
        "default_skip_policy": default_sp,
        "review_required": False,
        "mandatory_checks": {
            mid: {"id": mid, "min_evidence": "command", "skip_policy": default_sp}
            for mid in mids
        },
        "active_exceptions": [],
    }


def _is_transient_cache(rel_posix):
    if rel_posix in _PROTECTED_PATHS:
        return False
    parts = rel_posix.split("/")
    if any(part in _TRANSIENT_CACHE_DIRS for part in parts[:-1]):
        return True
    name = parts[-1]
    return name in _TRANSIENT_CACHE_DIRS or name in _TRANSIENT_CACHE_FILES or name.endswith(_TRANSIENT_CACHE_SUFFIXES)


def _is_reparse_or_symlink(path, st=None):
    try:
        info = st if st is not None else path.lstat()
        return stat.S_ISLNK(info.st_mode) or bool(
            getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
        )
    except OSError:
        return False


def _normalize_confined_relpath(root, raw_path):
    if not isinstance(raw_path, str) or not raw_path.strip() or "\0" in raw_path:
        return None
    try:
        root_res = Path(root).resolve(strict=True)
    except OSError:
        return None
    candidate = Path(raw_path)
    if candidate.is_absolute():
        try:
            rel = candidate.resolve().relative_to(root_res)
        except (OSError, ValueError):
            return None
        cur = root_res
        for part in rel.parts:
            cur = cur / part
            if os.path.lexists(cur) and _is_reparse_or_symlink(cur):
                return None
    else:
        if candidate.drive or candidate.root or ".." in candidate.parts:
            return None
        cur = root_res
        for part in candidate.parts:
            cur = cur / part
            if os.path.lexists(cur) and _is_reparse_or_symlink(cur):
                return None
        try:
            rel = (root_res / candidate).resolve().relative_to(root_res)
        except (OSError, ValueError):
            return None
    rel_posix = rel.as_posix()
    if not rel_posix or rel_posix == "." or rel_posix in _PROTECTED_PATHS:
        return None
    if rel_posix == ".git" or rel_posix.startswith(".git/"):
        return None
    return rel_posix


def _declared_junit_reports(root, checks):
    reports = set()
    if not isinstance(checks, list):
        return reports
    for check in checks:
        if not isinstance(check, dict) or check.get("kind", "command") != "junit":
            continue
        rel = _normalize_confined_relpath(root, check.get("report_path"))
        if rel is not None:
            reports.add(rel)
    return reports


def _stdout_stat():
    try:
        st_out = os.fstat(sys.stdout.fileno())
    except (OSError, ValueError, AttributeError, io.UnsupportedOperation):
        return None
    if not stat.S_ISREG(st_out.st_mode):
        return None
    return st_out


def _sha256_file(path):
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(65536)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


def _git_workspace_context(root_res):
    try:
        r_in = subprocess.run(
            ["git", "rev-parse", "--is-inside-work-tree"],
            cwd=str(root_res),
            capture_output=True,
            text=True,
            errors="replace",
            timeout=10,
        )
        if r_in.returncode != 0 or r_in.stdout.strip().lower() != "true":
            return False, None, ""
        r_top = subprocess.run(
            ["git", "rev-parse", "--show-toplevel"],
            cwd=str(root_res),
            capture_output=True,
            text=True,
            errors="replace",
            timeout=10,
        )
        if r_top.returncode != 0 or not r_top.stdout.strip():
            return False, None, ""
        toplevel = Path(r_top.stdout.strip()).resolve()
        if root_res == toplevel:
            repo_prefix = ""
        elif root_res.is_relative_to(toplevel):
            repo_prefix = root_res.relative_to(toplevel).as_posix()
        else:
            return False, None, ""
        r_head = subprocess.run(
            ["git", "rev-parse", "--verify", "HEAD"],
            cwd=str(root_res),
            capture_output=True,
            text=True,
            errors="replace",
            timeout=10,
        )
        head = r_head.stdout.strip() if r_head.returncode == 0 and r_head.stdout.strip() else None
        return True, head, repo_prefix
    except (OSError, subprocess.TimeoutExpired):
        return False, None, ""


def _strip_repo_prefix(path_str, repo_prefix):
    norm = path_str.replace("\\", "/")
    if not repo_prefix:
        return norm
    prefix_slash = repo_prefix + "/"
    if norm.startswith(prefix_slash):
        return norm[len(prefix_slash):]
    return None


def _collect_workspace_evidence(
    root,
    config_bytes,
    *,
    declared_reports=None,
    exclude_evidence_paths=None,
    match_stdout_stat=None,
):
    root_res = Path(root).resolve(strict=True)
    reports = set(declared_reports or ()) - _PROTECTED_PATHS
    evidence_exclusions = set(exclude_evidence_paths or ()) - _PROTECTED_PATHS
    is_git, head, repo_prefix = _git_workspace_context(root_res)
    dirty = None
    entries = {}
    used_git_listing = False

    if is_git:
        try:
            r_tracked = subprocess.run(
                ["git", "-c", "core.quotepath=false", "ls-files", "--cached", "-z"],
                cwd=str(root_res),
                capture_output=True,
                timeout=10,
            )
            r_ls = subprocess.run(
                ["git", "-c", "core.quotepath=false", "ls-files", "--cached", "--others", "--exclude-standard", "-z"],
                cwd=str(root_res),
                capture_output=True,
                timeout=10,
            )
        except (OSError, subprocess.TimeoutExpired):
            r_tracked = None
            r_ls = None

        if r_tracked is not None and r_ls is not None and r_tracked.returncode == 0 and r_ls.returncode == 0:
            used_git_listing = True
            tracked_paths = {
                raw_p.decode("utf-8", errors="surrogateescape").replace("\\", "/")
                for raw_p in r_tracked.stdout.split(b"\0")
                if raw_p
            }
            candidates = {
                raw_p.decode("utf-8", errors="surrogateescape").replace("\\", "/")
                for raw_p in r_ls.stdout.split(b"\0")
                if raw_p
            }
            for protected in _PROTECTED_PATHS:
                if os.path.lexists(root_res / protected):
                    candidates.add(protected)

            stdout_relpaths = set()
            for rel_posix in sorted(candidates):
                if not rel_posix or rel_posix == ".git" or rel_posix.startswith(".git/"):
                    continue
                if _is_transient_cache(rel_posix):
                    continue
                full = root_res / rel_posix
                if not os.path.lexists(full):
                    if rel_posix in reports:
                        continue
                    if rel_posix in tracked_paths:
                        entries[rel_posix] = ("MISSING", "MISSING")
                    continue
                try:
                    st = full.lstat()
                except OSError:
                    continue
                is_reparse = _is_reparse_or_symlink(full, st)
                is_reg = stat.S_ISREG(st.st_mode) and not is_reparse
                if is_reg and rel_posix in reports:
                    continue
                if is_reg and rel_posix not in tracked_paths and rel_posix not in _PROTECTED_PATHS:
                    if rel_posix in evidence_exclusions:
                        continue
                    if match_stdout_stat is not None and os.path.samestat(match_stdout_stat, st):
                        stdout_relpaths.add(rel_posix)
                        continue
                if stat.S_ISLNK(st.st_mode):
                    try:
                        entries[rel_posix] = ("SYMLINK", os.readlink(full))
                    except OSError:
                        entries[rel_posix] = ("SYMLINK", "UNREADABLE")
                elif is_reparse:
                    entries[rel_posix] = ("REPARSE", "REPARSE")
                elif stat.S_ISDIR(st.st_mode):
                    entries[rel_posix] = ("DIR", "DIR")
                elif is_reg:
                    try:
                        entries[rel_posix] = ("FILE", _sha256_file(full))
                    except OSError:
                        entries[rel_posix] = ("FILE", "UNREADABLE")
                else:
                    entries[rel_posix] = ("OTHER", "OTHER")

            if head is not None:
                try:
                    r_st = subprocess.run(
                        ["git", "-c", "core.quotepath=false", "status", "--porcelain", "--untracked-files=all", "-z", "--", "."],
                        cwd=str(root_res),
                        capture_output=True,
                        timeout=10,
                    )
                    if r_st.returncode == 0:
                        dirty = False
                        tokens = r_st.stdout.split(b"\0")
                        idx = 0
                        while idx < len(tokens):
                            entry = tokens[idx]
                            idx += 1
                            if not entry or len(entry) < 4:
                                continue
                            xy = entry[:2].decode("ascii", errors="replace")
                            raw_paths = [entry[3:].decode("utf-8", errors="surrogateescape")]
                            if ("R" in xy or "C" in xy) and idx < len(tokens):
                                raw_paths.append(tokens[idx].decode("utf-8", errors="surrogateescape"))
                                idx += 1
                            rels = []
                            for rp in raw_paths:
                                stripped = _strip_repo_prefix(rp, repo_prefix)
                                if stripped:
                                    rels.append(stripped)
                            if not rels:
                                continue
                            if xy == "??":
                                rel = rels[0]
                                if (
                                    _is_transient_cache(rel)
                                    or rel in reports
                                    or rel in evidence_exclusions
                                    or rel in stdout_relpaths
                                ):
                                    continue
                                dirty = True
                                break
                            if all(_is_transient_cache(r) or r in reports for r in rels):
                                continue
                            dirty = True
                            break
                except (OSError, subprocess.TimeoutExpired):
                    dirty = None

    if not used_git_listing:
        for dirpath, dirnames, filenames in os.walk(root_res, topdown=True, followlinks=False):
            dirnames.sort()
            filenames.sort()
            rel_dir = Path(dirpath).relative_to(root_res)
            kept_dirs = []
            for dname in dirnames:
                if dname == ".git" or dname in _TRANSIENT_CACHE_DIRS:
                    continue
                rel_posix = (rel_dir / dname).as_posix() if rel_dir != Path(".") else dname
                dpath = Path(dirpath) / dname
                try:
                    st = dpath.lstat()
                except OSError:
                    continue
                if stat.S_ISLNK(st.st_mode):
                    try:
                        entries[rel_posix] = ("SYMLINK", os.readlink(dpath))
                    except OSError:
                        entries[rel_posix] = ("SYMLINK", "UNREADABLE")
                    continue
                if _is_reparse_or_symlink(dpath, st):
                    entries[rel_posix] = ("REPARSE", "REPARSE")
                    continue
                kept_dirs.append(dname)
            dirnames[:] = kept_dirs

            for fname in filenames:
                rel_posix = (rel_dir / fname).as_posix() if rel_dir != Path(".") else fname
                if _is_transient_cache(rel_posix):
                    continue
                fpath = Path(dirpath) / fname
                try:
                    st = fpath.lstat()
                except OSError:
                    continue
                is_reparse = _is_reparse_or_symlink(fpath, st)
                is_reg = stat.S_ISREG(st.st_mode) and not is_reparse
                if is_reg:
                    if rel_posix in reports:
                        continue
                    if rel_posix not in _PROTECTED_PATHS:
                        if rel_posix in evidence_exclusions:
                            continue
                        if match_stdout_stat is not None and os.path.samestat(match_stdout_stat, st):
                            continue
                    try:
                        entries[rel_posix] = ("FILE", _sha256_file(fpath))
                    except OSError:
                        entries[rel_posix] = ("FILE", "UNREADABLE")
                elif stat.S_ISLNK(st.st_mode):
                    try:
                        entries[rel_posix] = ("SYMLINK", os.readlink(fpath))
                    except OSError:
                        entries[rel_posix] = ("SYMLINK", "UNREADABLE")
                elif is_reparse:
                    entries[rel_posix] = ("REPARSE", "REPARSE")
                else:
                    entries[rel_posix] = ("OTHER", "OTHER")

    hasher = hashlib.sha256()
    hasher.update(b"ahk-snapshot-v2\0")
    hasher.update(hashlib.sha256(config_bytes).hexdigest().encode("ascii") + b"\0")
    for rel_posix in sorted(entries):
        kind, val = entries[rel_posix]
        hasher.update(f"{kind}\0{rel_posix}\0{val}\0".encode("utf-8", errors="surrogateescape"))
    return head, dirty, hasher.hexdigest()


def git_info(declared_reports=None):
    head, dirty, _ = _collect_workspace_evidence(
        ROOT,
        b"",
        declared_reports=declared_reports,
        match_stdout_stat=_stdout_stat(),
    )
    return head, dirty


def input_snapshot_digest(config_bytes, declared_reports=None):
    _, _, digest = _collect_workspace_evidence(
        ROOT,
        config_bytes,
        declared_reports=declared_reports,
        match_stdout_stat=_stdout_stat(),
    )
    return digest


def _file_sig(path):
    if not path.is_file():
        return None
    st = path.stat()
    return (st.st_mtime_ns, hashlib.sha256(path.read_bytes()).hexdigest())


def _inspect_junit(report_path, pre_sig, skip_policy):
    if skip_policy not in ("forbid", "allow_partial"):
        raise ValueError(f"Unsupported skip_policy: {skip_policy}")
    if not report_path.is_file():
        return {"status": "NOT_RUN", "reason": "missing_report"}
    cur_sig = _file_sig(report_path)
    if pre_sig is not None and cur_sig == pre_sig:
        return {"status": "FAIL", "reason": "stale_report"}
    try:
        tree = ET.parse(report_path)
        root_el = tree.getroot()
    except (ET.ParseError, OSError):
        return {"status": "FAIL", "reason": "malformed_xml"}

    cases = root_el.findall(".//testcase")
    discovered = len(cases)
    skipped = 0
    failed = 0
    errored = 0
    seen_cases = set()
    duplicate_cases = False
    for case in cases:
        key = (case.attrib.get("classname", ""), case.attrib.get("name", ""))
        if key in seen_cases:
            duplicate_cases = True
        seen_cases.add(key)
        if case.find("skipped") is not None:
            skipped += 1
        if case.find("failure") is not None:
            failed += 1
        if case.find("error") is not None:
            errored += 1

    executed = discovered - skipped
    counts = {
        "tests_discovered": discovered,
        "tests_executed": executed,
        "tests_skipped": skipped,
        "tests_failed": failed,
        "tests_errored": errored,
        "partial_skips": bool(executed > 0 and skipped > 0),
    }
    if duplicate_cases:
        return {**counts, "status": "FAIL", "reason": "duplicate_test_cases"}
    if discovered == 0:
        return {**counts, "status": "FAIL", "reason": "zero_tests_discovered"}
    if executed == 0:
        return {**counts, "status": "FAIL", "reason": "all_tests_skipped"}
    if failed + errored > 0:
        return {**counts, "status": "FAIL", "reason": "test_failures"}
    if skipped > 0 and skip_policy != "allow_partial":
        return {**counts, "status": "FAIL", "reason": "skipped_tests_forbidden"}
    return {**counts, "status": "PASS"}


def _resolve_argv(raw_argv):
    argv = raw_argv.copy()
    if argv[0] == "{python}":
        argv[0] = sys.executable
        return argv
    norm0 = argv[0].replace("\\", "/")
    if norm0.startswith("vendor/bin/"):
        if os.name == "nt":
            bat_candidate = ROOT / (norm0 + ".bat")
            argv[0] = str(bat_candidate if bat_candidate.is_file() else (ROOT / norm0))
        else:
            argv[0] = str(ROOT / norm0)
        return argv
    if argv[0] in ("gradlew", "gradlew.bat", "mvnw", "mvnw.cmd"):
        if os.name == "nt":
            if argv[0] == "gradlew":
                bat_candidate = ROOT / "gradlew.bat"
                argv[0] = str(bat_candidate if bat_candidate.is_file() else (ROOT / "gradlew"))
            elif argv[0] == "mvnw":
                cmd_candidate = ROOT / "mvnw.cmd"
                argv[0] = str(cmd_candidate if cmd_candidate.is_file() else (ROOT / "mvnw"))
            else:
                argv[0] = str(ROOT / argv[0])
        else:
            argv[0] = str(ROOT / argv[0])
        return argv
    if os.name == "nt" and "/" not in argv[0] and "\\" not in argv[0]:
        if argv[0] in ("npm", "pnpm", "yarn", "npx"):
            argv[0] += ".cmd"
        elif argv[0] == "composer":
            argv[0] += ".bat"
        else:
            resolved = shutil.which(argv[0])
            if not resolved:
                for ext in (".cmd", ".bat", ".exe"):
                    resolved = shutil.which(argv[0] + ext)
                    if resolved:
                        break
            if resolved:
                argv[0] = resolved
    return argv


_ANSI_CSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
# Node spec reporter info mark (U+2139); kept as an escape so this source stays ASCII-only.
_NODE_SPEC_MARK = "\u2139"
_NODE_SUMMARY_LINE_RE = re.compile(
    r"^[ \t]*(\u2139\ufe0f?|#)[ \t]+(tests|suites|pass|fail|cancelled|skipped|todo|duration_ms)[ \t]+(\d+(?:\.\d+)?)[ \t]*$"
)
_UNITTEST_SUMMARY_RE = re.compile(
    r"^-{10,}[ \t]*\nRan (\d+) tests? in [0-9.]+s[ \t]*\n(?:[ \t]*\n)*(OK|FAILED|NO TESTS RAN)(?:[ \t]*\(([^)\n]+)\))?[ \t]*$",
    re.MULTILINE,
)
_UNITTEST_DETAIL_RE = re.compile(
    r"^[ \t]*(failures|errors|skipped|expected failures|unexpected successes)[ \t]*=[ \t]*(\d+)[ \t]*$"
)
_CARGO_RESULT_RE = re.compile(
    r"^test result:[ \t]*(ok|FAILED)\.[ \t]*(\d+)[ \t]+passed;[ \t]*(\d+)[ \t]+failed;[ \t]*(\d+)[ \t]+ignored;",
    re.MULTILINE,
)
_CARGO_ZERO_RE = re.compile(r"^running 0 tests[ \t]*$", re.MULTILINE)
_PYTEST_SUMMARY_RE = re.compile(
    r"^[ \t]*=*[ \t]*(\d+[ \t]+(?:passed|failed|errors?|skipped|deselected|xfailed|xpassed|warnings?)(?:,[ \t]+\d+[ \t]+(?:passed|failed|errors?|skipped|deselected|xfailed|xpassed|warnings?))*)(?:[ \t]+in[ \t]+[0-9.]+s(?:[ \t]+\([^)]+\))?)?[ \t]*=*[ \t]*$",
    re.IGNORECASE | re.MULTILINE,
)
_PYTEST_TOKEN_RE = re.compile(
    r"(\d+)[ \t]+(passed|failed|errors?|skipped|deselected|xfailed|xpassed|warnings?)",
    re.IGNORECASE,
)
_PYTEST_EMPTY_RE = re.compile(
    r"(?:^collected 0 items\b|\bno tests ran in [0-9.]+s\b)",
    re.IGNORECASE | re.MULTILINE,
)
_JEST_TESTS_RE = re.compile(
    r"^[ \t]*Tests:[ \t]*(\d+[ \t]+(?:passed|failed|skipped|pending|todo|total)(?:,[ \t]+\d+[ \t]+(?:passed|failed|skipped|pending|todo|total))*)[ \t]*$",
    re.IGNORECASE | re.MULTILINE,
)
_JEST_TOKEN_RE = re.compile(
    r"(\d+)[ \t]+(passed|failed|skipped|pending|todo|total)",
    re.IGNORECASE,
)
_MOCHA_LINE_RE = re.compile(
    r"^[ \t]*(\d+)[ \t]+(passing|failing|pending)(?:[ \t]*\([^)]+\))?[ \t]*$",
    re.IGNORECASE,
)
_MAVEN_DETAIL_RE = re.compile(
    r"Tests run:[ \t]*(\d+),[ \t]*Failures:[ \t]*(\d+),[ \t]*Errors:[ \t]*(\d+),[ \t]*Skipped:[ \t]*(\d+)"
)
_MAVEN_SIMPLE_RE = re.compile(r"Tests run:[ \t]*(\d+)")
_DOTNET_MODERN_RE = re.compile(
    r"(Passed|Failed)![ \t]*-[ \t]*Failed:[ \t]*(\d+),[ \t]*Passed:[ \t]*(\d+),[ \t]*Skipped:[ \t]*(\d+),[ \t]*Total:[ \t]*(\d+)",
    re.IGNORECASE,
)
_DOTNET_LEGACY_TOTAL_RE = re.compile(r"Total tests:[ \t]*(\d+)", re.IGNORECASE)
_DOTNET_LEGACY_PASSED_RE = re.compile(r"\bPassed:[ \t]*(\d+)", re.IGNORECASE)
_DOTNET_LEGACY_FAILED_RE = re.compile(r"\bFailed:[ \t]*(\d+)", re.IGNORECASE)
_DOTNET_LEGACY_SKIPPED_RE = re.compile(r"\bSkipped:[ \t]*(\d+)", re.IGNORECASE)
_GO_NO_FILES_RE = re.compile(r"^\?[ \t]+\S+[ \t]+\[no test files\][ \t]*$")
_GO_NO_TESTS_RE = re.compile(r"^ok[ \t]+\S+[ \t]+(?:[0-9.]+s|\(cached\))[ \t]+\[no tests to run\][ \t]*$")
_GO_FAIL_RE = re.compile(r"^FAIL[ \t]+\S+[ \t]+(?:[0-9.]+s|\[[^\]]+\])[ \t]*$")
_GO_OK_RE = re.compile(
    r"^ok[ \t]+\S+[ \t]+(?:[0-9.]+s|\(cached\))(?:[ \t]+coverage:[ \t]*[0-9.]+%[ \t]+of[ \t]+statements)?[ \t]*$"
)


def _combine_streams(stdout, stderr):
    out = stdout or ""
    err = stderr or ""
    if out and err:
        return out + "\n" + err
    return out or err


def _write_stderr(text):
    if not text:
        return
    try:
        sys.stderr.write(text)
    except UnicodeEncodeError:
        enc = sys.stderr.encoding or "utf-8"
        sys.stderr.write(text.encode(enc, errors="replace").decode(enc, errors="replace"))


def _normalize_test_output(output):
    if not output:
        return ""
    cleaned = _ANSI_CSI_RE.sub("", output)
    return cleaned.replace("\r\n", "\n").replace("\r", "\n")


def _lines_with_offsets(text):
    items = []
    pos = 0
    for raw_line in text.splitlines(keepends=True):
        pos += len(raw_line)
        items.append((raw_line.rstrip("\n"), pos))
    return items


def _unrecognized_result():
    return {"recognized": False, "reporter": None}


def _parse_node_summary(lines_offsets):
    candidate_blocks = []
    current = []

    def flush():
        if not current:
            return
        prefixes = {p for p, _, _, _ in current}
        keys = [k for _, k, _, _ in current]
        if len(prefixes) == 1 and len(keys) == len(set(keys)):
            fields = {k: (float(v) if k == "duration_ms" else int(v)) for _, k, v, _ in current}
            if "tests" in fields and "pass" in fields:
                candidate_blocks.append((current[-1][3], next(iter(prefixes)), fields))
        current.clear()

    for line, end_pos in lines_offsets:
        m = _NODE_SUMMARY_LINE_RE.match(line)
        if m:
            raw_prefix, key, val_str = m.group(1), m.group(2), m.group(3)
            if key != "duration_ms" and "." in val_str:
                flush()
                continue
            norm_prefix = _NODE_SPEC_MARK if raw_prefix.startswith(_NODE_SPEC_MARK) else "#"
            current.append((norm_prefix, key, val_str, end_pos))
        else:
            flush()
    flush()

    if not candidate_blocks:
        return None

    block_end, prefix, fields = candidate_blocks[-1]
    tests = fields["tests"]
    passed = fields["pass"]
    failed = fields.get("fail", 0)
    cancelled = fields.get("cancelled", 0)
    skipped = fields.get("skipped", 0) + fields.get("todo", 0)
    accounted = passed + failed + cancelled + skipped
    if accounted > tests:
        return (block_end, _unrecognized_result())
    if accounted < tests and (failed + cancelled) == 0:
        return (block_end, _unrecognized_result())
    reporter = "node_spec" if prefix == _NODE_SPEC_MARK else "node_tap"
    return (
        block_end,
        {
            "recognized": True,
            "reporter": reporter,
            "tests_discovered": tests,
            "tests_executed": passed + failed + cancelled,
            "tests_skipped": skipped,
            "tests_failed": failed,
            "tests_errored": cancelled,
        },
    )


def _parse_unittest_summary(text):
    matches = list(_UNITTEST_SUMMARY_RE.finditer(text))
    if not matches:
        return None
    m = matches[-1]
    ran = int(m.group(1))
    outcome = m.group(2)
    detail_str = m.group(3) or ""
    details = {
        "failures": 0,
        "errors": 0,
        "skipped": 0,
        "expected failures": 0,
        "unexpected successes": 0,
    }
    if detail_str.strip():
        for part in detail_str.split(","):
            dm = _UNITTEST_DETAIL_RE.match(part)
            if not dm:
                return (m.end(), _unrecognized_result())
            details[dm.group(1)] = int(dm.group(2))
    tests_failed = details["failures"] + details["unexpected successes"]
    tests_errored = details["errors"]
    if outcome == "FAILED" and (tests_failed + tests_errored) == 0:
        tests_failed = 1
    tests_skipped = details["skipped"]
    tests_discovered = max(ran, tests_skipped, tests_failed + tests_errored)
    tests_executed = max(ran - tests_skipped, tests_failed + tests_errored)
    return (
        m.end(),
        {
            "recognized": True,
            "reporter": "python_unittest",
            "tests_discovered": tests_discovered,
            "tests_executed": tests_executed,
            "tests_skipped": tests_skipped,
            "tests_failed": tests_failed,
            "tests_errored": tests_errored,
        },
    )


def _parse_cargo_summary(text):
    matches = list(_CARGO_RESULT_RE.finditer(text))
    if matches:
        passed = sum(int(m.group(2)) for m in matches)
        failed = sum(int(m.group(3)) for m in matches)
        ignored = sum(int(m.group(4)) for m in matches)
        if any(m.group(1) == "FAILED" for m in matches) and failed == 0:
            failed = 1
        executed = passed + failed
        return (
            matches[-1].end(),
            {
                "recognized": True,
                "reporter": "cargo_test",
                "tests_discovered": executed + ignored,
                "tests_executed": executed,
                "tests_skipped": ignored,
                "tests_failed": failed,
                "tests_errored": 0,
            },
        )
    zero_matches = list(_CARGO_ZERO_RE.finditer(text))
    if zero_matches:
        return (
            zero_matches[-1].end(),
            {
                "recognized": True,
                "reporter": "cargo_test",
                "tests_discovered": 0,
                "tests_executed": 0,
                "tests_skipped": 0,
                "tests_failed": 0,
                "tests_errored": 0,
            },
        )
    return None


def _parse_pytest_summary(text):
    valid = []
    for m in _PYTEST_SUMMARY_RE.finditer(text):
        tokens = _PYTEST_TOKEN_RE.findall(m.group(1))
        counts = {}
        has_test_token = False
        for num_s, raw_key in tokens:
            key = raw_key.lower()
            if key in ("warning", "warnings"):
                continue
            has_test_token = True
            if key in ("error", "errors"):
                key = "errors"
            counts[key] = counts.get(key, 0) + int(num_s)
        if has_test_token:
            valid.append((m.end(), counts))
    if valid:
        end_pos, counts = valid[-1]
        passed = counts.get("passed", 0)
        failed = counts.get("failed", 0)
        errored = counts.get("errors", 0)
        skipped = counts.get("skipped", 0)
        xfailed = counts.get("xfailed", 0)
        xpassed = counts.get("xpassed", 0)
        executed = passed + failed + errored + xfailed + xpassed
        return (
            end_pos,
            {
                "recognized": True,
                "reporter": "pytest",
                "tests_discovered": executed + skipped,
                "tests_executed": executed,
                "tests_skipped": skipped,
                "tests_failed": failed,
                "tests_errored": errored,
            },
        )
    empty_matches = list(_PYTEST_EMPTY_RE.finditer(text))
    if empty_matches:
        return (
            empty_matches[-1].end(),
            {
                "recognized": True,
                "reporter": "pytest",
                "tests_discovered": 0,
                "tests_executed": 0,
                "tests_skipped": 0,
                "tests_failed": 0,
                "tests_errored": 0,
            },
        )
    return None


def _parse_jest_summary(text):
    matches = list(_JEST_TESTS_RE.finditer(text))
    if not matches:
        return None
    m = matches[-1]
    tokens = _JEST_TOKEN_RE.findall(m.group(1))
    tok = {}
    for num_s, raw_key in tokens:
        key = raw_key.lower()
        if key in tok:
            return (m.end(), _unrecognized_result())
        tok[key] = int(num_s)
    passed = tok.get("passed", 0)
    failed = tok.get("failed", 0)
    skipped = tok.get("skipped", 0) + tok.get("pending", 0) + tok.get("todo", 0)
    executed = passed + failed
    accounted = executed + skipped
    if "total" in tok:
        total = tok["total"]
        if accounted > total or (accounted < total and failed == 0):
            return (m.end(), _unrecognized_result())
        discovered = total
    else:
        discovered = accounted
    return (
        m.end(),
        {
            "recognized": True,
            "reporter": "jest_vitest",
            "tests_discovered": discovered,
            "tests_executed": executed,
            "tests_skipped": skipped,
            "tests_failed": failed,
            "tests_errored": 0,
        },
    )


def _parse_mocha_summary(lines_offsets):
    blocks = []
    current = []

    def flush():
        if not current:
            return
        keys = [k for k, _, _ in current]
        if len(keys) == len(set(keys)):
            fields = {k: v for k, v, _ in current}
            blocks.append((current[-1][2], fields))
        current.clear()

    for line, end_pos in lines_offsets:
        m = _MOCHA_LINE_RE.match(line)
        if m:
            current.append((m.group(2).lower(), int(m.group(1)), end_pos))
        else:
            flush()
    flush()

    if not blocks:
        return None
    block_end, fields = blocks[-1]
    passed = fields.get("passing", 0)
    failed = fields.get("failing", 0)
    skipped = fields.get("pending", 0)
    executed = passed + failed
    return (
        block_end,
        {
            "recognized": True,
            "reporter": "mocha",
            "tests_discovered": executed + skipped,
            "tests_executed": executed,
            "tests_skipped": skipped,
            "tests_failed": failed,
            "tests_errored": 0,
        },
    )


def _parse_maven_summary(text):
    detail = list(_MAVEN_DETAIL_RE.finditer(text))
    if detail:
        m = detail[-1]
        run, failures, errors, skipped = map(int, m.groups())
        if failures + errors + skipped > run:
            return (m.end(), _unrecognized_result())
        executed = max(run - skipped, failures + errors)
        return (
            m.end(),
            {
                "recognized": True,
                "reporter": "maven_surefire",
                "tests_discovered": run,
                "tests_executed": executed,
                "tests_skipped": skipped,
                "tests_failed": failures,
                "tests_errored": errors,
            },
        )
    simple = list(_MAVEN_SIMPLE_RE.finditer(text))
    if simple:
        m = simple[-1]
        run = int(m.group(1))
        return (
            m.end(),
            {
                "recognized": True,
                "reporter": "maven_surefire",
                "tests_discovered": run,
                "tests_executed": run,
                "tests_skipped": 0,
                "tests_failed": 0,
                "tests_errored": 0,
            },
        )
    return None


def _parse_dotnet_summary(text):
    modern = list(_DOTNET_MODERN_RE.finditer(text))
    if modern:
        m = modern[-1]
        prefix = m.group(1).lower()
        failed, passed, skipped, total = map(int, m.groups()[1:])
        executed = passed + failed
        accounted = executed + skipped
        if accounted > total or (accounted < total and failed == 0):
            return (m.end(), _unrecognized_result())
        if prefix == "failed" and failed == 0:
            failed = 1
            executed = max(executed, 1)
        return (
            m.end(),
            {
                "recognized": True,
                "reporter": "dotnet_test",
                "tests_discovered": total,
                "tests_executed": executed,
                "tests_skipped": skipped,
                "tests_failed": failed,
                "tests_errored": 0,
            },
        )
    legacy = list(_DOTNET_LEGACY_TOTAL_RE.finditer(text))
    if legacy:
        m = legacy[-1]
        total = int(m.group(1))
        tail = text[m.start():]
        mp = _DOTNET_LEGACY_PASSED_RE.search(tail)
        mf = _DOTNET_LEGACY_FAILED_RE.search(tail)
        ms = _DOTNET_LEGACY_SKIPPED_RE.search(tail)
        end_pos = max([m.end()] + [m.start() + x.end() for x in (mp, mf, ms) if x])
        if total == 0:
            return (
                end_pos,
                {
                    "recognized": True,
                    "reporter": "dotnet_test",
                    "tests_discovered": 0,
                    "tests_executed": 0,
                    "tests_skipped": 0,
                    "tests_failed": 0,
                    "tests_errored": 0,
                },
            )
        if mp or mf or ms:
            passed = int(mp.group(1)) if mp else 0
            failed = int(mf.group(1)) if mf else 0
            skipped = int(ms.group(1)) if ms else 0
            executed = passed + failed
            accounted = executed + skipped
            if accounted > total or (accounted < total and failed == 0):
                return (end_pos, _unrecognized_result())
            return (
                end_pos,
                {
                    "recognized": True,
                    "reporter": "dotnet_test",
                    "tests_discovered": total,
                    "tests_executed": executed,
                    "tests_skipped": skipped,
                    "tests_failed": failed,
                    "tests_errored": 0,
                },
            )
    return None


def _parse_go_summary(lines_offsets):
    no_tests = 0
    failed = 0
    passed = 0
    last_end = -1
    for line, end_pos in lines_offsets:
        if _GO_NO_FILES_RE.match(line) or _GO_NO_TESTS_RE.match(line):
            no_tests += 1
            last_end = end_pos
        elif _GO_FAIL_RE.match(line):
            failed += 1
            last_end = end_pos
        elif _GO_OK_RE.match(line):
            passed += 1
            last_end = end_pos
    if no_tests + failed + passed > 0:
        executed = passed + failed
        return (
            last_end,
            {
                "recognized": True,
                "reporter": "go_test",
                "tests_discovered": executed,
                "tests_executed": executed,
                "tests_skipped": 0,
                "tests_failed": failed,
                "tests_errored": 0,
            },
        )
    return None


def _parse_command_test_output(output):
    text = _normalize_test_output(output)
    if not text.strip():
        return _unrecognized_result()
    lines_offsets = _lines_with_offsets(text)
    candidates = []
    for res in (
        _parse_node_summary(lines_offsets),
        _parse_unittest_summary(text),
        _parse_cargo_summary(text),
        _parse_pytest_summary(text),
        _parse_jest_summary(text),
        _parse_mocha_summary(lines_offsets),
        _parse_maven_summary(text),
        _parse_dotnet_summary(text),
        _parse_go_summary(lines_offsets),
    ):
        if res is not None:
            candidates.append(res)
    if not candidates:
        return _unrecognized_result()
    # Latest summary end position wins so outer runner summaries take precedence over child output.
    best_end = max(end_pos for end_pos, _ in candidates)
    for end_pos, parsed in candidates:
        if end_pos == best_end:
            return parsed
    return _unrecognized_result()


def _evaluate_command_test_result(returncode, output, *, skip_policy="forbid", require_executed_tests=True):
    if skip_policy not in ("forbid", "allow_partial"):
        raise ValueError(f"Unsupported skip_policy: {skip_policy}")
    if type(require_executed_tests) is not bool:
        raise ValueError("require_executed_tests must be a boolean.")
    if not require_executed_tests:
        if returncode == 0:
            return {"status": "PASS"}
        return {"status": "FAIL", "reason": "nonzero_exit"}

    parsed = _parse_command_test_output(output)
    if not parsed["recognized"]:
        return {
            "status": "FAIL",
            "reason": "nonzero_exit" if returncode != 0 else "unknown_test_output",
        }

    discovered = parsed["tests_discovered"]
    executed = parsed["tests_executed"]
    skipped = parsed["tests_skipped"]
    failed = parsed["tests_failed"]
    errored = parsed["tests_errored"]
    meta = {
        "reporter": parsed["reporter"],
        "tests_discovered": discovered,
        "tests_executed": executed,
        "tests_skipped": skipped,
        "tests_failed": failed,
        "tests_errored": errored,
        "partial_skips": bool(executed > 0 and skipped > 0),
    }

    if returncode != 0:
        if failed + errored > 0:
            return {**meta, "status": "FAIL", "reason": "test_failures"}
        if discovered == 0:
            return {**meta, "status": "FAIL", "reason": "zero_tests_discovered"}
        if executed == 0 and skipped > 0:
            return {**meta, "status": "FAIL", "reason": "all_tests_skipped"}
        if executed == 0:
            return {**meta, "status": "FAIL", "reason": "zero_tests_executed"}
        return {**meta, "status": "FAIL", "reason": "nonzero_exit"}

    if failed + errored > 0:
        return {**meta, "status": "FAIL", "reason": "test_failures"}
    if discovered == 0:
        return {**meta, "status": "FAIL", "reason": "zero_tests_discovered"}
    if executed == 0 and skipped > 0:
        return {**meta, "status": "FAIL", "reason": "all_tests_skipped"}
    if executed == 0:
        return {**meta, "status": "FAIL", "reason": "zero_tests_executed"}
    if skipped > 0 and skip_policy != "allow_partial":
        return {**meta, "status": "FAIL", "reason": "skipped_tests_forbidden"}
    return {**meta, "status": "PASS"}


def main(cli_args=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--policy", type=Path, help="Optional independent project policy JSON path")
    parser.add_argument("--org-policy", type=Path, help="Optional organization baseline team policy JSON path")
    parser.add_argument("--require-org-policy", action="store_true", help="Require --org-policy organization baseline")
    args = parser.parse_args(cli_args)

    stdout_st = _stdout_stat()
    report = {
        "run": str(uuid.uuid4()),
        "head": None,
        "dirty": None,
        "input_snapshot_sha256": hashlib.sha256(b"").hexdigest(),
        "config_sha256": None,
        "policy_digest": None,
        "policy_sha256": None,
        "status": "NOT_RUN",
        "results": [],
        "missing_mandatory_ids": [],
        "policy_violations": [],
        "scope_mismatch": False,
    }
    raw = b""
    policy_raw = None
    org_policy_raw = None
    policy = None
    cfg_policy_digest = None
    declared_reports = set()
    try:
        raw = (HERE / "checks.json").read_bytes()
        report["config_sha256"] = hashlib.sha256(raw).hexdigest()
        scope, cfg_policy_digest, checks = load_checks(raw)
        if not checks:
            raise ValueError("no checks configured")
        declared_reports = _declared_junit_reports(ROOT, checks)
        pre_head, pre_dirty, pre_snapshot = _collect_workspace_evidence(
            ROOT,
            raw,
            declared_reports=declared_reports,
            match_stdout_stat=stdout_st,
        )
        report["head"] = pre_head
        report["dirty"] = pre_dirty
        report["input_snapshot_sha256"] = pre_snapshot
        if args.policy or args.org_policy or args.require_org_policy:
            if args.policy:
                policy_raw = args.policy.read_bytes()
            if args.org_policy:
                org_policy_raw = args.org_policy.read_bytes()
            if org_policy_raw is not None and policy_raw is not None:
                report["policy_sha256"] = _canonical_sha256({
                    "org_policy_sha256": hashlib.sha256(org_policy_raw).hexdigest(),
                    "project_policy_sha256": hashlib.sha256(policy_raw).hexdigest(),
                })
            elif org_policy_raw is not None:
                report["policy_sha256"] = hashlib.sha256(org_policy_raw).hexdigest()
            elif policy_raw is not None:
                report["policy_sha256"] = hashlib.sha256(policy_raw).hexdigest()
            policy = load_effective_policy(
                project_raw=policy_raw,
                org_raw=org_policy_raw,
                require_org_baseline=bool(args.require_org_policy),
            )
            report["policy_digest"] = policy["policy_digest"]
        if cfg_policy_digest is not None:
            if policy is None:
                raise ValueError("checks.json requires --policy matching policy_digest")
            if policy["policy_digest"] != cfg_policy_digest:
                raise ValueError("policy_digest mismatch between checks.json and --policy")
    except (OSError, ValueError) as error:
        err_head, err_dirty, err_snapshot = _collect_workspace_evidence(
            ROOT,
            raw,
            declared_reports=declared_reports,
            match_stdout_stat=stdout_st,
        )
        report["head"] = err_head
        report["dirty"] = err_dirty
        report["input_snapshot_sha256"] = err_snapshot
        print(error, file=sys.stderr)
        report["reason"] = f"missing, empty or invalid checks.json or policy: {error}"
        print(json.dumps(report))
        return 2

    default_skip_policy = policy.get("default_skip_policy", "forbid") if policy else "forbid"
    policy_checks = policy.get("mandatory_checks", {}) if policy else {}
    policy_violations = []
    violated_ids = set()
    for check in checks:
        key = check["id"]
        kind = check.get("kind", "command")
        req = policy_checks.get(key)
        raw_sp = check.get("skip_policy")
        if req is not None:
            if _EVIDENCE_RANK.get(kind, 0) < _EVIDENCE_RANK[req["min_evidence"]]:
                policy_violations.append(f"weak_evidence:{key} requires {req['min_evidence']}, got {kind}")
                violated_ids.add(key)
            if raw_sp is not None and _SKIP_RANK.get(raw_sp, 0) < _SKIP_RANK[req["skip_policy"]]:
                policy_violations.append(f"weak_skip_policy:{key} requires {req['skip_policy']}, got {raw_sp}")
                violated_ids.add(key)
                effective_sp = req["skip_policy"]
            else:
                effective_sp = raw_sp if raw_sp is not None else req["skip_policy"]
        else:
            effective_sp = default_skip_policy if raw_sp is None else raw_sp

        print(f"[verify] {key}", file=sys.stderr, flush=True)
        argv = _resolve_argv(check["argv"])
        pre_sig = None
        report_path = None
        if kind == "junit":
            report_path = (ROOT / check["report_path"]).resolve()
            pre_sig = _file_sig(report_path)
        try:
            require_tests = bool(check.get("require_executed_tests")) and kind == "command"
            combined_output = ""
            if require_tests:
                proc = subprocess.run(
                    argv,
                    cwd=ROOT,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    stdin=subprocess.DEVNULL,
                )
                if proc.stdout:
                    _write_stderr(proc.stdout)
                if proc.stderr:
                    _write_stderr(proc.stderr)
                if proc.stdout or proc.stderr:
                    sys.stderr.flush()
                combined_output = _combine_streams(proc.stdout, proc.stderr)
            else:
                proc = subprocess.run(argv, cwd=ROOT, stdout=sys.stderr, stdin=subprocess.DEVNULL)
            if require_tests:
                ev = _evaluate_command_test_result(
                    proc.returncode,
                    combined_output,
                    skip_policy=effective_sp,
                    require_executed_tests=True,
                )
                row = {"id": key, "kind": kind, "exit": proc.returncode, **ev}
            elif proc.returncode != 0:
                row = {"id": key, "kind": kind, "status": "FAIL", "exit": proc.returncode}
            elif kind == "junit":
                j_res = _inspect_junit(report_path, pre_sig, effective_sp)
                row = {"id": key, "kind": kind, "exit": proc.returncode, **j_res}
            else:
                row = {"id": key, "kind": kind, "status": "PASS", "exit": proc.returncode}
        except OSError as error:
            reason = type(error).__name__
            tool = Path(argv[0]).name
            print(f"[verify] {key}: cannot start {tool} ({reason})", file=sys.stderr)
            row = {"id": key, "kind": kind, "status": "NOT_RUN", "reason": reason, "tool": tool}
        report["results"].append(row)

    if policy:
        satisfied_ids = {
            r["id"]
            for r in report["results"]
            if r["status"] == "PASS" and r["id"] not in violated_ids
        }
        report["missing_mandatory_ids"] = sorted(set(policy_checks.keys()) - satisfied_ids)
        report["policy_violations"] = sorted(policy_violations)
        exp_scope = policy.get("expected_scope")
        if exp_scope is not None and scope != exp_scope:
            report["scope_mismatch"] = True

    outcomes = {r["status"] for r in report["results"]}
    try:
        post_raw = (HERE / "checks.json").read_bytes()
        stable = post_raw == raw
        if args.policy and policy_raw is not None:
            stable = stable and (args.policy.read_bytes() == policy_raw)
        if args.org_policy and org_policy_raw is not None:
            stable = stable and (args.org_policy.read_bytes() == org_policy_raw)
        if stable:
            post_head, post_dirty, post_snapshot = _collect_workspace_evidence(
                ROOT,
                post_raw,
                declared_reports=declared_reports,
                match_stdout_stat=stdout_st,
            )
            stable = (post_head, post_dirty, post_snapshot) == (pre_head, pre_dirty, pre_snapshot)
    except OSError:
        stable = False
    if not stable:
        report["reason"] = "workspace inputs, checks.json, or policy changed or became unavailable during the run"

    if "FAIL" in outcomes or report["scope_mismatch"] or report["policy_violations"]:
        report["status"] = "FAIL"
    elif "NOT_RUN" in outcomes or not stable or report["missing_mandatory_ids"]:
        report["status"] = "PARTIAL"
    else:
        report["status"] = "PASS"
    print(json.dumps(report, indent=2))
    return {"PASS": 0, "FAIL": 1, "PARTIAL": 2}[report["status"]]


if __name__ == "__main__":
    sys.exit(main())
