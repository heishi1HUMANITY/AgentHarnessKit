"""Evidence-derived adoption lifecycle evaluation, transitions, and bounded invariant explorer."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
from tempfile import TemporaryDirectory

from tools.installer import (
    BUNDLE_DIR,
    BUNDLE_SUBDIR,
    inspect_harness_layout,
    inspect_skill_bundle,
    install_staged,
    validate_output_path,
)
from tools.kit import (
    FOLDER,
    MARKERS,
    _is_sha256_hex,
    build_plan_artifact,
    compute_target_root_sha256,
    inspect_root,
    regular,
    validate_plan_artifact,
)
from tools.policy import (
    EVIDENCE_RANK,
    effective_check_requirements,
    resolve_effective_policy,
    validate_checks_against_policy,
)

STATES = ("UNINITIALIZED", "ASSESSED", "PLANNED", "APPLIED", "VERIFIED", "READY")
STATE_INDEX = {name: idx for idx, name in enumerate(STATES)}

_PROTECTED_PATHS = frozenset({f"{FOLDER}/checks.json", f"{FOLDER}/verify.py"})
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


def _canonical_sha256(obj):
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _is_nonempty_str(value):
    return isinstance(value, str) and bool(value.strip())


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


def compute_workspace_evidence(root, config_bytes, *, checks=None, exclude_evidence_paths=None):
    """Compute (head, dirty, input_snapshot_sha256) matching templates/verify.py byte-for-byte."""
    root_res = Path(root).resolve(strict=True)
    reports = _declared_junit_reports(root_res, checks) - _PROTECTED_PATHS
    evidence_exclusions = set()
    for raw_excl in exclude_evidence_paths or ():
        if raw_excl is None:
            continue
        rel = _normalize_confined_relpath(root_res, str(raw_excl))
        if rel is not None and regular(root_res / rel):
            evidence_exclusions.add(rel)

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
                    if rel_posix not in _PROTECTED_PATHS and rel_posix in evidence_exclusions:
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
    *,
    policy_digest=None,
    effective_policy=None,
    active_exceptions=None,
    receipt_path=None,
    approval_path=None,
):
    """Derive adoption readiness strictly from observed read-only evidence."""
    target = Path(root).resolve(strict=True)
    target_fp = compute_target_fingerprint(target)
    target_root_sha = compute_target_root_sha256(target)
    reasons = []

    policy_param_valid = True
    active_excs = active_exceptions
    if effective_policy is not None:
        if not isinstance(effective_policy, dict):
            policy_param_valid = False
            reasons.append("invalid_effective_policy")
            effective_policy = None
        else:
            computed_pol_digest = _canonical_sha256(effective_policy)
            if policy_digest is not None and policy_digest != computed_pol_digest:
                policy_param_valid = False
                reasons.append("policy_digest_mismatch")
            else:
                policy_digest = computed_pol_digest
            if active_excs is None:
                active_excs = [
                    e for e in effective_policy.get("active_exceptions", [])
                    if isinstance(e, dict) and "check_id" in e
                ]
    effective_requires_approval = bool(
        policy_requires_approval
        or (isinstance(effective_policy, dict) and effective_policy.get("review_required") is True)
    )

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

    # 2. Plan (validated strictly against the shared canonical plan artifact contract)
    planned = False
    plan_digest = None
    planned_checks = None
    planned_outputs = None
    if assessed and plan is not None and policy_param_valid:
        plan_res = validate_plan_artifact(
            target,
            plan,
            policy_digest=policy_digest,
            effective_policy=effective_policy,
            active_exceptions=active_excs,
            check_policy_digest=True,
            allow_applied=True,
        )
        if plan_res["valid"]:
            planned = True
            plan_digest = plan_res["plan_digest"]
            planned_checks = plan_res["checks"]
            planned_outputs = plan_res["outputs"]
        else:
            reasons.extend(plan_res["reasons"])

    # 3. Applied (.agent-harness checks.json, verify.py, and all planned outputs; skill bundle coexistence)
    layout = inspect_harness_layout(target)
    harness_dir = target / FOLDER
    checks_file = harness_dir / "checks.json"
    incomplete_install = False
    explicit_scaffold = False
    applied = False
    raw_checks = None
    parsed_checks = None
    live_config_sha = None
    live_check_ids = []
    skill_bundle_installed = layout["bundle_valid"]
    bundle_status = layout["bundle_status"]
    bundle_only = False
    adoption_mode = "none"

    if layout["bundle_only"]:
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
                if (
                    not isinstance(parsed, dict)
                    or type(parsed.get("version")) is not int
                    or parsed["version"] not in (1, 2)
                    or not isinstance(parsed.get("checks"), list)
                ):
                    raise ValueError("invalid checks.json")
                cfg_version = parsed["version"]
                if cfg_version == 1 and set(parsed.keys()) != {"version", "checks"}:
                    raise ValueError("v1 checks.json allows only version and checks")
                if cfg_version == 2 and not set(parsed.keys()).issubset({"version", "scope", "policy_digest", "checks"}):
                    raise ValueError("unexpected top-level field in v2 checks.json")
                cfg_scope = parsed.get("scope")
                if cfg_scope is not None and not isinstance(cfg_scope, str):
                    raise ValueError("invalid scope in checks.json")
                cfg_policy_digest = parsed.get("policy_digest")
                if cfg_policy_digest is not None and not _is_sha256_hex(cfg_policy_digest):
                    raise ValueError("invalid policy_digest in checks.json")

                seen_live_ids = set()
                live_check_defs = []
                allowed_v2_fields = {"id", "argv", "kind", "report_path", "skip_policy", "require_executed_tests"}
                for item in parsed["checks"]:
                    if (
                        not isinstance(item, dict)
                        or not _is_nonempty_str(item.get("id"))
                        or item["id"] in seen_live_ids
                        or not isinstance(item.get("argv"), list)
                        or not item["argv"]
                        or not all(isinstance(arg, str) and bool(arg) and "\0" not in arg for arg in item["argv"])
                    ):
                        raise ValueError("invalid check entry in checks.json")
                    if cfg_version == 1 and set(item.keys()) != {"id", "argv"}:
                        raise ValueError("invalid v1 check fields in checks.json")
                    if cfg_version == 2 and not set(item.keys()).issubset(allowed_v2_fields):
                        raise ValueError("invalid v2 check fields in checks.json")
                    ckind = item.get("kind", "command")
                    if ckind not in ("command", "junit"):
                        raise ValueError("invalid check kind in checks.json")
                    if ckind == "junit" and not _is_nonempty_str(item.get("report_path")):
                        raise ValueError("junit check missing report_path in checks.json")
                    if "skip_policy" in item and item["skip_policy"] not in ("forbid", "allow_partial"):
                        raise ValueError("invalid skip_policy in checks.json")
                    if "require_executed_tests" in item and type(item["require_executed_tests"]) is not bool:
                        raise ValueError("invalid require_executed_tests in checks.json")
                    seen_live_ids.add(item["id"])
                    canon_item = {"id": item["id"], "argv": item["argv"]}
                    if cfg_version == 2:
                        for v2_key in ("kind", "report_path", "skip_policy", "require_executed_tests"):
                            if v2_key in item:
                                canon_item[v2_key] = item[v2_key]
                    live_check_defs.append(canon_item)
                parsed_checks = parsed["checks"]
                live_check_ids = [c["id"] for c in live_check_defs]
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

                applied_policy_ok = policy_param_valid
                if cfg_policy_digest is not None and effective_policy is None:
                    applied_policy_ok = False
                    if "missing_required_policy" not in reasons:
                        reasons.append("missing_required_policy")
                elif effective_policy is not None and policy_param_valid:
                    pol_res = validate_checks_against_policy(
                        parsed,
                        effective_policy,
                        active_excs,
                        require_scope=True,
                        expected_policy_digest=policy_digest,
                    )
                    if not pol_res["valid"]:
                        applied_policy_ok = False
                        for perr in pol_res["errors"]:
                            if perr not in reasons:
                                reasons.append(perr)

                if planned:
                    checks_match = live_check_defs == planned_checks
                    if not checks_match:
                        reasons.append("applied_checks_differ_from_plan")
                    outputs_match = True
                    for rel_path, expected_sha in sorted((planned_outputs or {}).items()):
                        try:
                            dest = validate_output_path(target, rel_path)
                            if not regular(dest) or hashlib.sha256(dest.read_bytes()).hexdigest() != expected_sha:
                                outputs_match = False
                                break
                        except (OSError, ValueError):
                            outputs_match = False
                            break
                    if not outputs_match:
                        reasons.append("applied_outputs_differ_from_plan")
                    if assessed and checks_match and outputs_match and applied_policy_ok:
                        applied = True
                elif assessed and plan is None and applied_policy_ok:
                    applied = True
            except (OSError, ValueError):
                incomplete_install = True
                adoption_mode = "incomplete"
                raw_checks = None
                parsed_checks = None
                live_config_sha = None
                live_check_ids = []
                reasons.append("invalid_checks_json")
                if bundle_status == "invalid":
                    reasons.append("invalid_skill_bundle")

    # Compute live workspace revision & content snapshot (read-only)
    evidence_paths = []
    for raw_ev_path in (receipt_path, approval_path):
        if raw_ev_path is None:
            continue
        p_obj = Path(raw_ev_path)
        if _is_reparse_or_symlink(p_obj):
            continue
        try:
            evidence_paths.append(p_obj.resolve())
        except OSError:
            continue
    if raw_checks is not None:
        live_head, live_dirty, live_snapshot = compute_workspace_evidence(
            target,
            raw_checks,
            checks=parsed_checks,
            exclude_evidence_paths=evidence_paths,
        )
    else:
        _, live_head, _ = _git_workspace_context(target)
        live_dirty = None
        live_snapshot = None

    # 4. Verified (fresh PASS receipt bound to live config, revision, dirty state, snapshot, policy, and mandatory checks)
    verified = False
    if applied and not explicit_scaffold and bundle_status != "invalid":
        if not isinstance(receipt, dict):
            reasons.append("missing_verification_receipt")
        elif receipt.get("status") != "PASS":
            reasons.append(f"verification_not_pass:{receipt.get('status')}")
        else:
            receipt_errors = []
            if receipt.get("missing_mandatory_ids"):
                missing_m = [str(item) for item in receipt["missing_mandatory_ids"]] if isinstance(receipt["missing_mandatory_ids"], list) else [str(receipt["missing_mandatory_ids"])]
                receipt_errors.append("missing_mandatory_ids:" + ",".join(missing_m))
            if receipt.get("scope_mismatch"):
                receipt_errors.append("scope_mismatch")
            if "policy_violations" in receipt:
                pvs = receipt["policy_violations"]
                if not isinstance(pvs, list) or pvs:
                    receipt_errors.append("receipt_policy_violations")
            if receipt.get("policy_digest") is not None and effective_policy is None:
                receipt_errors.append("missing_required_policy")
            elif effective_policy is not None and receipt.get("policy_digest") != policy_digest:
                receipt_errors.append("stale_receipt_policy_mismatch")
            if not _is_nonempty_str(receipt.get("run")):
                receipt_errors.append("missing_receipt_run_id")
            if live_config_sha and receipt.get("config_sha256") != live_config_sha:
                receipt_errors.append("stale_receipt_config_mismatch")

            rec_snapshot = receipt.get("input_snapshot_sha256")
            if not _is_nonempty_str(rec_snapshot):
                receipt_errors.append("missing_receipt_input_snapshot")
            elif live_snapshot is None or rec_snapshot != live_snapshot:
                receipt_errors.append("stale_receipt_snapshot_mismatch")

            if live_head is not None:
                rec_head = receipt.get("head")
                if not _is_nonempty_str(rec_head):
                    receipt_errors.append("missing_receipt_head")
                elif rec_head != live_head:
                    receipt_errors.append("stale_receipt_head_mismatch")
                rec_dirty = receipt.get("dirty")
                if type(rec_dirty) is not bool:
                    receipt_errors.append("missing_receipt_dirty_state")
                elif rec_dirty is not live_dirty:
                    receipt_errors.append("stale_receipt_dirty_mismatch")
            else:
                if receipt.get("head") is not None:
                    receipt_errors.append("stale_receipt_head_mismatch")
                if receipt.get("dirty") is not None:
                    receipt_errors.append("stale_receipt_dirty_mismatch")

            results = receipt.get("results")
            if not isinstance(results, list) or not results:
                receipt_errors.append("empty_verification_results")
            else:
                if any(not isinstance(r, dict) or r.get("status") != "PASS" for r in results):
                    receipt_errors.append("non_pass_result_entry")
                if any(
                    isinstance(r, dict)
                    and r.get("kind") == "junit"
                    and (type(r.get("tests_executed")) is not int or r["tests_executed"] <= 0)
                    for r in results
                ):
                    receipt_errors.append("junit_zero_executed_tests")
                passed_rows = {
                    r["id"]: r
                    for r in results
                    if isinstance(r, dict) and r.get("status") == "PASS" and _is_nonempty_str(r.get("id"))
                }
                passed_ids = set(passed_rows.keys())
                policy_req_ids = (
                    {c["id"] for c in effective_policy.get("mandatory_checks", [])}
                    if effective_policy is not None
                    else set()
                )
                req_ids = set(live_check_ids) | set(mandatory_checks or []) | policy_req_ids
                missing_req = sorted(req_ids - passed_ids)
                if missing_req:
                    receipt_errors.append("missing_mandatory_checks:" + ",".join(missing_req))

                if effective_policy is not None:
                    eff_reqs = effective_check_requirements(effective_policy, active_excs)
                    for cid, eff in sorted(eff_reqs.items()):
                        if cid not in passed_rows:
                            continue
                        row = passed_rows[cid]
                        raw_kind = row.get("kind")
                        actual_kind = raw_kind if isinstance(raw_kind, str) and raw_kind else "command"
                        if EVIDENCE_RANK.get(actual_kind, 0) < EVIDENCE_RANK[eff["min_evidence"]]:
                            receipt_errors.append(
                                f"weak_evidence:{cid} requires {eff['min_evidence']}, got {actual_kind}"
                            )
                        if eff["skip_policy"] == "forbid":
                            if row.get("partial_skips") is True or (
                                type(row.get("tests_skipped")) is int and row["tests_skipped"] > 0
                            ):
                                receipt_errors.append(f"skipped_tests_forbidden:{cid}")

            if receipt_errors:
                reasons.extend(receipt_errors)
            else:
                verified = True

    # 5. Ready (strict mandatory policy approval bindings, collected without short-circuiting)
    approved = True
    if effective_requires_approval:
        approved = False
        approval_errors = []
        has_approval_dict = isinstance(approval, dict)
        rec_run_id = receipt.get("run") if isinstance(receipt, dict) and _is_nonempty_str(receipt.get("run")) else None

        if not has_approval_dict or approval.get("approved") is not True:
            approval_errors.append("missing_policy_approval")

        if plan is None:
            approval_errors.append("missing_plan_for_approval")

        if has_approval_dict:
            app_plan_digest = approval.get("plan_digest")
            if not _is_nonempty_str(app_plan_digest):
                approval_errors.append("missing_approval_plan_binding")
            elif plan_digest is not None and app_plan_digest != plan_digest:
                approval_errors.append("stale_approval_plan_mismatch")

            app_run_id = approval.get("receipt_run_id")
            if not _is_nonempty_str(app_run_id):
                approval_errors.append("missing_approval_receipt_binding")
            elif rec_run_id is not None and app_run_id != rec_run_id:
                approval_errors.append("stale_approval_receipt_mismatch")

            if "target_root_sha256" in approval:
                val = approval["target_root_sha256"]
                if not _is_nonempty_str(val) or val != target_root_sha:
                    approval_errors.append("unrelated_approval_target_mismatch")

            if "config_sha256" in approval:
                val = approval["config_sha256"]
                if not _is_nonempty_str(val) or live_config_sha is None or val != live_config_sha:
                    approval_errors.append("unrelated_approval_config_mismatch")

            if "input_snapshot_sha256" in approval:
                val = approval["input_snapshot_sha256"]
                if not _is_nonempty_str(val) or live_snapshot is None or val != live_snapshot:
                    approval_errors.append("unrelated_approval_snapshot_mismatch")

            if "head" in approval:
                val = approval["head"]
                if live_head is None:
                    if val is not None:
                        approval_errors.append("unrelated_approval_head_mismatch")
                elif not _is_nonempty_str(val) or val != live_head:
                    approval_errors.append("unrelated_approval_head_mismatch")

            if "policy_digest" in approval:
                expected_team_pol = (
                    policy_digest
                    if policy_digest is not None
                    else (plan.get("policy_digest") if planned and isinstance(plan, dict) else None)
                )
                val = approval["policy_digest"]
                if not _is_nonempty_str(val) or not _is_nonempty_str(expected_team_pol) or val != expected_team_pol:
                    approval_errors.append("unrelated_approval_policy_mismatch")

            if "policy_sha256" in approval:
                expected_gate_pol = receipt.get("policy_sha256") if isinstance(receipt, dict) else None
                val = approval["policy_sha256"]
                if not _is_nonempty_str(val) or not _is_nonempty_str(expected_gate_pol) or val != expected_gate_pol:
                    approval_errors.append("unrelated_approval_policy_mismatch")

        reasons.extend(approval_errors)
        if (
            not approval_errors
            and has_approval_dict
            and approval.get("approved") is True
            and plan_digest is not None
            and rec_run_id is not None
        ):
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
    """Bounded exhaustive explorer verifying lifecycle invariants across real emitted plans and evidence."""
    fn = derive_fn or derive_adoption_state
    violations = []
    checked = 0

    with TemporaryDirectory(prefix="kit-inv-") as tmp, TemporaryDirectory(prefix="kit-inv-foreign-") as other_tmp:
        root = Path(tmp).resolve()
        foreign_root = Path(other_tmp).resolve()
        for target_dir in (root, foreign_root):
            (target_dir / "package.json").write_text('{"scripts":{"test":"ok"}}', encoding="utf-8")
            (target_dir / "package-lock.json").write_text("{}", encoding="utf-8")
            (target_dir / "test").mkdir()
            (target_dir / "test/app.test.js").write_text("test('ok', () => {});\n", encoding="utf-8")

        assess = inspect_root(root)
        real_plan, real_files = build_plan_artifact(root, assess, ["node-test"])
        foreign_plan, _ = build_plan_artifact(foreign_root, inspect_root(foreign_root), ["node-test"])

        # Case 1: Assessment only -> ASSESSED (cannot reach READY)
        checked += 1
        r1 = fn(root, assessment=assess)
        if r1["state"] != "ASSESSED":
            violations.append(f"Case 1 expected ASSESSED, got {r1['state']}")

        # Case 2: Foreign plan with identical manifests and check IDs -> rejected, stays ASSESSED
        checked += 1
        r2 = fn(root, assessment=assess, plan=foreign_plan)
        if STATE_INDEX.get(r2["state"], 99) >= STATE_INDEX["PLANNED"]:
            violations.append(f"Case 2 foreign plan reached {r2['state']}")

        # Case 3: Incomplete install (.agent-harness without verify.py) -> cannot reach APPLIED
        checked += 1
        (root / FOLDER).mkdir()
        (root / FOLDER / "checks.json").write_text('{"version":1,"checks":[]}', encoding="utf-8")
        r3 = fn(root, assessment=assess, plan=real_plan)
        if STATE_INDEX.get(r3["state"], 99) >= STATE_INDEX["APPLIED"]:
            violations.append(f"Case 3 incomplete install reached {r3['state']}")

        # Clean up partial install before testing real scaffold and full applied flows
        (root / FOLDER / "checks.json").unlink()
        (root / FOLDER).rmdir()

        # Case 4: Explicit scaffold (empty checks) -> APPLIED only, never VERIFIED/READY
        checked += 1
        with TemporaryDirectory(prefix="kit-inv-scaff-") as scaff_tmp:
            scaff_root = Path(scaff_tmp).resolve()
            (scaff_root / "package.json").write_text('{"scripts":{"test":"ok"}}', encoding="utf-8")
            (scaff_root / "package-lock.json").write_text("{}", encoding="utf-8")
            scaff_plan, scaff_files = build_plan_artifact(scaff_root, inspect_root(scaff_root), [], scaffold_only=True)
            install_staged(scaff_root, scaff_files)
            r4 = fn(scaff_root, plan=scaff_plan, receipt={"status": "NOT_RUN", "results": []})
            if STATE_INDEX.get(r4["state"], 99) >= STATE_INDEX["VERIFIED"]:
                violations.append(f"Case 4 explicit scaffold reached {r4['state']}")

        # Install real_plan cleanly into root
        install_staged(root, real_files)
        raw_cfg = (root / FOLDER / "checks.json").read_bytes()
        cfg_sha = hashlib.sha256(raw_cfg).hexdigest()
        live_head, live_dirty, live_snap = compute_workspace_evidence(root, raw_cfg)

        # Case 5: Valid applied checks without receipt -> APPLIED only
        checked += 1
        r5 = fn(root, assessment=assess, plan=real_plan, receipt=None)
        if r5["state"] != "APPLIED":
            violations.append(f"Case 5 missing receipt reached {r5['state']}")

        # Case 6: Failed receipt -> cannot reach VERIFIED
        checked += 1
        r6 = fn(
            root,
            assessment=assess,
            plan=real_plan,
            receipt={
                "run": "r-fail",
                "head": live_head,
                "dirty": live_dirty,
                "input_snapshot_sha256": live_snap,
                "config_sha256": cfg_sha,
                "status": "FAIL",
                "results": [{"id": "node-test", "status": "FAIL"}],
            },
        )
        if STATE_INDEX.get(r6["state"], 99) >= STATE_INDEX["VERIFIED"]:
            violations.append(f"Case 6 failed receipt reached {r6['state']}")

        good_receipt = {
            "run": "r1",
            "head": live_head,
            "dirty": live_dirty,
            "input_snapshot_sha256": live_snap,
            "config_sha256": cfg_sha,
            "policy_sha256": None,
            "status": "PASS",
            "results": [{"id": "node-test", "status": "PASS"}],
            "missing_mandatory_ids": [],
            "scope_mismatch": False,
        }

        # Case 7: Missing mandatory check -> cannot reach VERIFIED
        checked += 1
        r7 = fn(root, assessment=assess, plan=real_plan, receipt=good_receipt, mandatory_checks=["node-test", "lint"])
        if STATE_INDEX.get(r7["state"], 99) >= STATE_INDEX["VERIFIED"]:
            violations.append(f"Case 7 missing mandatory check reached {r7['state']}")

        # Case 8: Stale receipt after nested working-tree drift -> cannot reach VERIFIED
        checked += 1
        (root / "test/app.test.js").write_text("test('broken', () => { throw new Error('boom'); });\n", encoding="utf-8")
        r8 = fn(root, assessment=assess, plan=real_plan, receipt=good_receipt)
        if STATE_INDEX.get(r8["state"], 99) >= STATE_INDEX["VERIFIED"]:
            violations.append(f"Case 8 drifted receipt reached {r8['state']}")
        (root / "test/app.test.js").write_text("test('ok', () => {});\n", encoding="utf-8")

        # Case 9: Stale receipt with mismatched Git head on non-Git target -> cannot reach VERIFIED
        checked += 1
        r9 = fn(root, assessment=assess, plan=real_plan, receipt=dict(good_receipt, head="a" * 40))
        if STATE_INDEX.get(r9["state"], 99) >= STATE_INDEX["VERIFIED"]:
            violations.append(f"Case 9 mismatched head receipt reached {r9['state']}")

        # Case 10: Policy requires approval, approval missing -> VERIFIED only, not READY
        checked += 1
        r10 = fn(root, assessment=assess, plan=real_plan, receipt=good_receipt, policy_requires_approval=True, approval=None)
        if r10["state"] != "VERIFIED":
            violations.append(f"Case 10 missing approval reached {r10['state']}")

        # Case 11: Policy requires approval, unbound {"approved": True} -> VERIFIED only, not READY
        checked += 1
        r11 = fn(
            root,
            assessment=assess,
            plan=real_plan,
            receipt=good_receipt,
            policy_requires_approval=True,
            approval={"approved": True},
        )
        if r11["state"] != "VERIFIED":
            violations.append(f"Case 11 unbound approval reached {r11['state']}")

        # Case 12: Normal full path with emitted plan_digest + receipt run binding -> READY
        checked += 1
        r12 = fn(
            root,
            assessment=assess,
            plan=real_plan,
            receipt=good_receipt,
            policy_requires_approval=True,
            approval={"approved": True, "plan_digest": real_plan["plan_digest"], "receipt_run_id": "r1"},
        )
        if r12["state"] != "READY":
            violations.append(f"Case 12 normal path expected READY, got {r12['state']} ({r12['invalidation_reasons']})")

    # Case 13: Valid bundle-only .agent-harness/kit/ -> partial adoption (not incomplete_install), never APPLIED/READY
    from tools.skill_bundle import apply_skill_bundle

    with TemporaryDirectory(prefix="kit-inv-bundle-") as btmp:
        broot = Path(btmp)
        (broot / "package.json").write_text('{"scripts":{"test":"ok"}}', encoding="utf-8")
        (broot / "package-lock.json").write_text("{}", encoding="utf-8")
        apply_skill_bundle(broot, skills=["verification-gate"], apply=True)
        checked += 1
        r13 = fn(
            broot,
            receipt={"run": "r-fake", "status": "PASS", "results": [{"id": "node-test", "status": "PASS"}]},
        )
        if (
            r13.get("incomplete_install") is not False
            or r13.get("bundle_only") is not True
            or r13.get("skill_bundle_installed") is not True
            or r13.get("adoption_mode") != "bundle_only"
            or "incomplete_install" in r13.get("invalidation_reasons", [])
            or STATE_INDEX.get(r13["state"], 99) >= STATE_INDEX["APPLIED"]
        ):
            violations.append(f"Case 13 bundle-only violation: {r13}")

    # Cases 14-16: Policy-bound gate enforcement (omitted policy, command-only JUnit substitution, review_required auto-approval)
    with TemporaryDirectory(prefix="kit-inv-pol-") as ptmp:
        proot = Path(ptmp)
        (proot / "package.json").write_text('{"scripts":{"test":"ok"}}', encoding="utf-8")
        (proot / "package-lock.json").write_text("{}", encoding="utf-8")
        eff_pol, eff_dig, eff_excs = resolve_effective_policy(json.dumps({
            "version": 1,
            "scope": "inv-policy",
            "owner": "platform-sec",
            "review_required": True,
            "mandatory_checks": [{"id": "node-test", "min_evidence": "junit", "skip_policy": "forbid"}],
        }).encode("utf-8"))
        passess = inspect_root(proot)
        pplan, pfiles = build_plan_artifact(
            proot,
            passess,
            ["node-test"],
            policy_digest=eff_dig,
            effective_policy=eff_pol,
            active_exceptions=eff_excs,
        )
        install_staged(proot, pfiles)
        praw = (proot / ".agent-harness/checks.json").read_bytes()
        pcfg_sha = hashlib.sha256(praw).hexdigest()
        phead, pdirty, psnap = compute_workspace_evidence(proot, praw, checks=json.loads(praw.decode("utf-8"))["checks"])
        pol_good_receipt = {
            "run": "rp1",
            "head": phead,
            "dirty": pdirty,
            "input_snapshot_sha256": psnap,
            "config_sha256": pcfg_sha,
            "policy_digest": eff_dig,
            "policy_sha256": hashlib.sha256(b"pol").hexdigest(),
            "status": "PASS",
            "results": [{"id": "node-test", "kind": "junit", "status": "PASS", "tests_executed": 2}],
            "missing_mandatory_ids": [],
            "policy_violations": [],
            "scope_mismatch": False,
        }

        # Case 14: Omitting required policy on a policy-bound installation fails closed
        checked += 1
        r14 = fn(proot, assessment=passess, plan=pplan, receipt=pol_good_receipt)
        if STATE_INDEX.get(r14["state"], 99) >= STATE_INDEX["APPLIED"] or "missing_required_policy" not in r14.get("invalidation_reasons", []):
            violations.append(f"Case 14 omitted policy violation: {r14}")

        # Case 15: Command-only / omitted-kind receipt cannot satisfy junit mandatory check
        checked += 1
        cmd_receipt = dict(pol_good_receipt, results=[{"id": "node-test", "status": "PASS"}])
        r15 = fn(
            proot,
            assessment=passess,
            plan=pplan,
            receipt=cmd_receipt,
            effective_policy=eff_pol,
            policy_digest=eff_dig,
            active_exceptions=eff_excs,
            approval={"approved": True, "plan_digest": pplan["plan_digest"], "receipt_run_id": "rp1"},
        )
        if STATE_INDEX.get(r15["state"], 99) >= STATE_INDEX["VERIFIED"]:
            violations.append(f"Case 15 command-only JUnit substitution reached {r15['state']}: {r15}")

        # Case 16: policy.review_required=True blocks READY even when policy_requires_approval=False, until bound approval is given
        checked += 1
        r16_no_app = fn(
            proot,
            assessment=passess,
            plan=pplan,
            receipt=pol_good_receipt,
            policy_requires_approval=False,
            effective_policy=eff_pol,
            policy_digest=eff_dig,
            active_exceptions=eff_excs,
        )
        r16_ok = fn(
            proot,
            assessment=passess,
            plan=pplan,
            receipt=pol_good_receipt,
            policy_requires_approval=False,
            effective_policy=eff_pol,
            policy_digest=eff_dig,
            active_exceptions=eff_excs,
            approval={"approved": True, "plan_digest": pplan["plan_digest"], "receipt_run_id": "rp1", "policy_digest": eff_dig},
        )
        if r16_no_app["state"] != "VERIFIED" or r16_ok["state"] != "READY":
            violations.append(f"Case 16 policy review_required violation: no_app={r16_no_app['state']}, ok={r16_ok['state']}")

    return {"passed": len(violations) == 0, "checked_cases": checked, "violations": violations}
