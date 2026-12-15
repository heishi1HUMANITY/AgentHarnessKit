"""Local, read-only review packet generator, secret redactor, and freshness verifier."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess

FORBIDDEN_VERDICT_KEYS = frozenset({
    "implementer_verdict",
    "author_verdict",
    "self_approval",
    "recommended_disposition",
    "verdict",
})
ALLOWED_ENV_TEMPLATES = frozenset({".env.example", ".env.sample", ".env.template"})
MAX_UNTRACKED_BYTES = 64 * 1024

SECRET_PATTERNS = (
    ("private_key_block", re.compile(
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
    )),
    ("github_token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("generic_secret_assignment", re.compile(
        r"(?i)(\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|password|passwd|private[_-]?key)\b\s*[:=]\s*)(['\"]?)([^\s'\";#]{8,})\2"
    )),
)


def _sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def _sha256_text(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _canonical_digest(obj):
    encoded = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return _sha256_bytes(encoded)


def is_sensitive_path(rel_path):
    """Return True if a path is likely to contain raw credentials or private keys."""
    norm = rel_path.replace("\\", "/")
    name = Path(norm).name.lower()
    if name in ALLOWED_ENV_TEMPLATES:
        return False
    if name == ".env" or name.startswith(".env."):
        return True
    if name.endswith((".pem", ".key", ".p12", ".pfx")):
        return True
    if name in ("id_rsa", "id_ed25519", "id_dsa", "id_ecdsa"):
        return True
    if "credentials" in name and name.endswith(".json"):
        return True
    return False


def redact_secrets(text, location="text"):
    """Redact known secret patterns from text and return (redacted_text, redactions)."""
    redactions = []
    out = text
    for kind, pattern in SECRET_PATTERNS:
        if kind == "generic_secret_assignment":
            def _replace_assign(match):
                redactions.append({"kind": kind, "location": location})
                return f"{match.group(1)}{match.group(2)}[REDACTED_SECRET]{match.group(2)}"
            out = pattern.sub(_replace_assign, out)
        else:
            def _replace_token(_match, _kind=kind):
                redactions.append({"kind": _kind, "location": location})
                return "[REDACTED_SECRET]"
            out = pattern.sub(_replace_token, out)
    return out, redactions


def assert_no_implementer_verdict(payload, kind):
    """Ensure initial review packets do not carry implementer verdicts or self-approval."""
    if kind not in ("design", "implementation"):
        return
    if not isinstance(payload, dict):
        return
    found = sorted(FORBIDDEN_VERDICT_KEYS & set(payload.keys()))
    if found:
        raise ValueError(
            "Initial review packet must exclude implementer verdict fields: " + ", ".join(found)
        )


def _run_git(repo_root, args):
    proc = subprocess.run(
        ["git", *args],
        cwd=str(repo_root),
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=15,
    )
    if proc.returncode != 0:
        raise ValueError(f"git {' '.join(args)} failed: {proc.stderr.strip()}")
    return proc.stdout


def _run_git_bytes(repo_root, args, input_bytes=None):
    proc = subprocess.run(
        ["git", *args],
        cwd=str(repo_root),
        input=input_bytes,
        capture_output=True,
        timeout=15,
    )
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        raise ValueError(f"git {' '.join(args)} failed: {err}")
    return proc.stdout


def _mode_kind(mode):
    if mode == "120000":
        return "symlink"
    if mode == "160000":
        return "commit"
    return "file"


def _ls_tree_entries(repo_root, commit_sha):
    raw = _run_git_bytes(repo_root, ["ls-tree", "-r", "-z", commit_sha])
    entries = {}
    for rec in raw.split(b"\x00"):
        if not rec:
            continue
        meta, path_bytes = rec.split(b"\t", 1)
        mode, _obj_type, oid = meta.decode("ascii").split(" ", 2)
        rel_path = path_bytes.decode("utf-8", errors="replace").replace("\\", "/")
        entries[rel_path] = {"path": rel_path, "oid": oid, "kind": _mode_kind(mode)}
    return entries


def _hash_working_tree_paths(repo_root, rel_paths):
    """Compute read-only Git object OIDs for working-tree paths without writing to .git."""
    root = Path(repo_root).resolve(strict=True)
    hashed = {}
    regular_files = []
    for rel_path in rel_paths:
        full_path = root / rel_path
        # Check is_symlink() first so broken or target symlinks are never dereferenced.
        if full_path.is_symlink():
            target = os.readlink(full_path).encode("utf-8")
            oid = _run_git_bytes(
                root,
                ["hash-object", "--no-filters", "--stdin"],
                input_bytes=target,
            ).decode("ascii").strip()
            hashed[rel_path] = {"path": rel_path, "oid": oid, "kind": "symlink"}
        elif full_path.is_dir():
            if (full_path / ".git").exists():
                oid = _run_git(full_path, ["rev-parse", "--verify", "HEAD"]).strip()
                hashed[rel_path] = {"path": rel_path, "oid": oid, "kind": "commit"}
        elif full_path.is_file():
            regular_files.append(rel_path)

    chunk_size = 100
    for idx in range(0, len(regular_files), chunk_size):
        chunk = regular_files[idx : idx + chunk_size]
        out = _run_git(root, ["hash-object", "--", *chunk])
        oids = [line.strip() for line in out.splitlines() if line.strip()]
        if len(oids) != len(chunk):
            raise ValueError(
                f"git hash-object returned {len(oids)} OID(s) for {len(chunk)} path(s)."
            )
        for rel_path, oid in zip(chunk, oids):
            hashed[rel_path] = {"path": rel_path, "oid": oid, "kind": "file"}
    return hashed


def compute_commit_tree_digest(repo_root, commit_ref):
    """Return canonical commit SHA, Git tree SHA, and deterministic tree digest for commit_ref."""
    if not isinstance(commit_ref, str) or not commit_ref.strip():
        raise ValueError("commit_ref must be a non-empty string.")
    root = Path(repo_root).resolve(strict=True)
    ref = commit_ref.strip()
    commit_sha = _run_git(root, ["rev-parse", "--verify", f"{ref}^{{commit}}"]).strip()
    tree_sha = _run_git(root, ["rev-parse", "--verify", f"{commit_sha}^{{tree}}"]).strip()
    entries = _ls_tree_entries(root, commit_sha)
    tree_digest = _canonical_digest(sorted(entries.values(), key=lambda x: x["path"]))
    return {
        "commit_sha": commit_sha,
        "tree_sha": tree_sha,
        "tree_digest": tree_digest,
    }


def _compute_working_tree_digest(repo_root, head_sha, working_tree_dirty, untracked_paths):
    """Compute deterministic read-only tree digest of the current working tree."""
    entries = _ls_tree_entries(repo_root, head_sha)
    if working_tree_dirty:
        diff_ns = _run_git_bytes(
            repo_root,
            ["diff", "--no-ext-diff", "--no-renames", "--name-status", "-z", "HEAD"],
        )
        tokens = [tok for tok in diff_ns.split(b"\x00") if tok]
        to_hash = set(untracked_paths)
        idx = 0
        while idx + 1 < len(tokens):
            status = tokens[idx].decode("ascii", errors="replace").strip()
            rel_path = tokens[idx + 1].decode("utf-8", errors="replace").replace("\\", "/")
            idx += 2
            if status.startswith("D"):
                entries.pop(rel_path, None)
            else:
                to_hash.add(rel_path)
        hashed = _hash_working_tree_paths(repo_root, sorted(to_hash))
        for rel_path in to_hash:
            if rel_path in hashed:
                entries[rel_path] = hashed[rel_path]
            else:
                entries.pop(rel_path, None)
    return _canonical_digest(sorted(entries.values(), key=lambda x: x["path"]))


def compute_snapshot_candidate_digest(snap):
    """Compute the canonical non-design candidate_digest from a collect_git_snapshot result."""
    return _canonical_digest({
        "base_sha": snap["base_sha"],
        "head_sha": snap["head_sha"],
        "diff_sha256": snap["diff_sha256"],
        "untracked": [
            {"path": item["path"], "sha256": item["sha256"]}
            for item in snap["untracked_additions"]
        ],
        "working_tree_dirty": bool(snap["working_tree_dirty"]),
        "candidate_tree_digest": snap["candidate_tree_digest"],
    })


def compute_committed_candidate_digest(repo_root, base_sha, head_sha):
    """Compute the clean committed candidate_digest for (base_sha, head_sha) using resolved full commit SHAs."""
    if not isinstance(base_sha, str) or not base_sha.strip():
        raise ValueError("base_sha must be a non-empty string.")
    if not isinstance(head_sha, str) or not head_sha.strip():
        raise ValueError("head_sha must be a non-empty string.")
    root = Path(repo_root).resolve(strict=True)
    base_commit = _run_git(root, ["rev-parse", "--verify", f"{base_sha.strip()}^{{commit}}"]).strip()
    head_commit = _run_git(root, ["rev-parse", "--verify", f"{head_sha.strip()}^{{commit}}"]).strip()
    diff_raw = _run_git(root, ["diff", "--no-ext-diff", base_commit, head_commit])
    tree_info = compute_commit_tree_digest(root, head_commit)
    return _canonical_digest({
        "base_sha": base_commit,
        "head_sha": head_commit,
        "diff_sha256": _sha256_text(diff_raw),
        "untracked": [],
        "working_tree_dirty": False,
        "candidate_tree_digest": tree_info["tree_digest"],
    })


def is_ancestor_commit(repo_root, ancestor_sha, descendant_sha):
    """Return True if ancestor_sha is an ancestor of (or equal to) descendant_sha."""
    if not isinstance(ancestor_sha, str) or not ancestor_sha.strip():
        return False
    if not isinstance(descendant_sha, str) or not descendant_sha.strip():
        return False
    root = Path(repo_root).resolve(strict=True)
    proc = subprocess.run(
        [
            "git",
            "merge-base",
            "--is-ancestor",
            f"{ancestor_sha.strip()}^{{commit}}",
            f"{descendant_sha.strip()}^{{commit}}",
        ],
        cwd=str(root),
        capture_output=True,
        timeout=15,
    )
    return proc.returncode == 0


def collect_git_snapshot(repo_root, base_ref="main"):
    """Collect read-only git base/head SHAs, tracked diff, tree digest, and relevant untracked files."""
    root = Path(repo_root).resolve(strict=True)
    base_sha = _run_git(root, ["rev-parse", "--verify", f"{base_ref}^{{commit}}"]).strip()
    head_sha = _run_git(root, ["rev-parse", "--verify", "HEAD^{commit}"]).strip()
    diff_raw = _run_git(root, ["diff", "--no-ext-diff", base_ref])
    name_status_raw = _run_git(root, ["diff", "--no-ext-diff", "--name-status", base_ref])
    untracked_bytes = _run_git_bytes(root, ["ls-files", "--others", "--exclude-standard", "-z"])

    changed_files = []
    for line in name_status_raw.splitlines():
        if not line.strip():
            continue
        parts = line.split("\t", 1)
        if len(parts) == 2:
            changed_files.append({"status": parts[0], "path": parts[1].replace("\\", "/")})
        else:
            changed_files.append({"status": "M", "path": line.strip().replace("\\", "/")})

    untracked_paths = sorted(
        tok.decode("utf-8", errors="replace").replace("\\", "/")
        for tok in untracked_bytes.split(b"\x00")
        if tok
    )

    untracked_records = []
    redactions = []
    extra_gaps = []

    for rel_path in untracked_paths:
        full_path = root / rel_path
        if full_path.is_symlink():
            raw_bytes = os.readlink(full_path).encode("utf-8")
        elif full_path.is_file():
            raw_bytes = full_path.read_bytes()
        else:
            continue
        file_sha = _sha256_bytes(raw_bytes)
        if is_sensitive_path(rel_path):
            redactions.append({"kind": "sensitive_path", "location": rel_path})
            extra_gaps.append(f"Omitted raw content of sensitive untracked file: {rel_path}")
            untracked_records.append({
                "path": rel_path,
                "sha256": file_sha,
                "size": len(raw_bytes),
                "redacted": True,
                "content": "[REDACTED_SENSITIVE_FILE]",
            })
            continue
        try:
            decoded = raw_bytes[:MAX_UNTRACKED_BYTES].decode("utf-8")
            truncated = len(raw_bytes) > MAX_UNTRACKED_BYTES
            redacted_text, text_redactions = redact_secrets(decoded, location=rel_path)
            redactions.extend(text_redactions)
            untracked_records.append({
                "path": rel_path,
                "sha256": file_sha,
                "size": len(raw_bytes),
                "truncated": truncated,
                "redacted": bool(text_redactions),
                "content": redacted_text,
            })
        except UnicodeDecodeError:
            untracked_records.append({
                "path": rel_path,
                "sha256": file_sha,
                "size": len(raw_bytes),
                "binary": True,
                "content": None,
            })

    diff_sha256 = _sha256_text(diff_raw)
    redacted_diff, diff_redactions = redact_secrets(diff_raw, location="git-diff")
    redactions.extend(diff_redactions)

    working_tree_dirty = bool(_run_git(root, ["status", "--porcelain"]).strip())
    candidate_tree_digest = _compute_working_tree_digest(root, head_sha, working_tree_dirty, untracked_paths)

    return {
        "base_ref": base_ref,
        "base_sha": base_sha,
        "head_sha": head_sha,
        "working_tree_dirty": working_tree_dirty,
        "candidate_tree_digest": candidate_tree_digest,
        "changed_files": changed_files,
        "untracked_additions": untracked_records,
        "diff": redacted_diff,
        "diff_sha256": diff_sha256,
        "redactions": redactions,
        "extra_gaps": extra_gaps,
    }


def _sanitize_checks(checks, redactions, gaps):
    if checks is None:
        gaps.append("Verification evidence missing.")
        return {"status": "MISSING", "results": []}
    if not isinstance(checks, dict):
        raise ValueError("checks must be a JSON object or None")
    raw_text = json.dumps(checks, sort_keys=True, ensure_ascii=False)
    redacted_text, found = redact_secrets(raw_text, location="checks")
    redactions.extend(found)
    return json.loads(redacted_text)


def _normalize_issue_ids(issue_ids):
    if issue_ids is None:
        return []
    if not isinstance(issue_ids, (list, tuple, set)):
        raise ValueError("issue_ids must be a sequence of positive integers.")
    normalized = set()
    for item in issue_ids:
        if type(item) is not int or item < 1:
            raise ValueError(f"issue_ids entries must be positive integers, got: {item!r}")
        normalized.add(item)
    return sorted(normalized)


def _normalize_work_refs(work_refs):
    if work_refs is None:
        return []
    if isinstance(work_refs, (str, bytes)) or not isinstance(work_refs, (list, tuple, set)):
        raise ValueError("work_refs must be a sequence of non-empty strings.")
    normalized = set()
    for item in work_refs:
        if not isinstance(item, str) or not item.strip():
            raise ValueError(f"work_refs entries must be non-empty strings, got: {item!r}")
        normalized.add(item.strip())
    return sorted(normalized)


def generate_review_packet(
    repo_root,
    issue_ids=None,
    acceptance_criteria=None,
    kind="implementation",
    base_ref="main",
    plan_text=None,
    checks=None,
    gaps=None,
    extra_inputs=None,
    work_refs=None,
):
    """Generate a deterministic, local, read-only review packet."""
    if kind not in ("design", "implementation", "re-review"):
        raise ValueError(f"Unsupported review packet kind: {kind}")
    norm_issue_ids = _normalize_issue_ids(issue_ids)
    norm_work_refs = _normalize_work_refs(work_refs)
    if not acceptance_criteria:
        raise ValueError("At least one acceptance criterion is required")
    if extra_inputs is not None:
        assert_no_implementer_verdict(extra_inputs, kind)

    snap = collect_git_snapshot(repo_root, base_ref=base_ref)
    redactions = list(snap["redactions"])
    merged_gaps = list(snap["extra_gaps"])
    if gaps:
        for gap in gaps:
            redacted_gap, gap_red = redact_secrets(str(gap), location="gaps")
            redactions.extend(gap_red)
            merged_gaps.append(redacted_gap)

    sanitized_checks = _sanitize_checks(checks, redactions, merged_gaps)
    checks_digest = _canonical_digest(sanitized_checks)

    plan_sha256 = None
    redacted_plan = None
    if plan_text is not None:
        plan_sha256 = _sha256_text(plan_text)
        redacted_plan, plan_red = redact_secrets(plan_text, location="plan")
        redactions.extend(plan_red)

    if kind == "design":
        if plan_sha256 is None:
            merged_gaps.append("Design plan text/digest missing.")
        candidate_digest = _canonical_digest({
            "base_sha": snap["base_sha"],
            "plan_sha256": plan_sha256,
            "acceptance_criteria": list(acceptance_criteria),
        })
    else:
        candidate_digest = compute_snapshot_candidate_digest(snap)

    if redactions:
        merged_gaps.append(f"Redacted {len(redactions)} sensitive value(s) from review packet.")

    packet = {
        "version": 1,
        "kind": kind,
        "issue_ids": norm_issue_ids,
        "acceptance_criteria": list(acceptance_criteria),
        "base_ref": snap["base_ref"],
        "base_sha": snap["base_sha"],
        "head_sha": snap["head_sha"],
        "working_tree_dirty": snap["working_tree_dirty"],
        "candidate_tree_digest": snap["candidate_tree_digest"],
        "plan_sha256": plan_sha256,
        "plan": redacted_plan,
        "changed_files": snap["changed_files"],
        "untracked_additions": snap["untracked_additions"],
        "diff": snap["diff"],
        "diff_sha256": snap["diff_sha256"],
        "checks": sanitized_checks,
        "gaps": merged_gaps,
        "redactions": redactions,
        "implementer_verdict_excluded": kind in ("design", "implementation"),
        "candidate_digest": candidate_digest,
        "checks_digest": checks_digest,
    }
    digest_payload = {
        "kind": packet["kind"],
        "issue_ids": packet["issue_ids"],
        "acceptance_criteria": packet["acceptance_criteria"],
        "base_sha": packet["base_sha"],
        "candidate_digest": packet["candidate_digest"],
        "checks_digest": packet["checks_digest"],
    }
    if norm_work_refs:
        packet["work_refs"] = norm_work_refs
        digest_payload["work_refs"] = norm_work_refs
    packet["packet_digest"] = _canonical_digest(digest_payload)
    return packet


def verify_packet_freshness(packet, repo_root, base_ref=None, plan_text=None, checks=None):
    """Verify whether a previously generated review packet still matches live inputs."""
    if not isinstance(packet, dict):
        raise ValueError("Packet must be a JSON object")
    kind = packet.get("kind")
    assert_no_implementer_verdict(packet, kind)

    effective_base = base_ref or packet.get("base_ref") or "main"
    snap = collect_git_snapshot(repo_root, base_ref=effective_base)
    reasons = []

    if snap["base_sha"] != packet.get("base_sha"):
        reasons.append("base_sha changed")

    if kind == "design":
        current_plan_sha = _sha256_text(plan_text) if plan_text is not None else packet.get("plan_sha256")
        if plan_text is not None and current_plan_sha != packet.get("plan_sha256"):
            reasons.append("plan changed")
        live_candidate = _canonical_digest({
            "base_sha": snap["base_sha"],
            "plan_sha256": current_plan_sha,
            "acceptance_criteria": packet.get("acceptance_criteria", []),
        })
    else:
        if snap["head_sha"] != packet.get("head_sha"):
            reasons.append("head_sha changed")
        if snap["diff_sha256"] != packet.get("diff_sha256"):
            reasons.append("tracked diff changed")
        live_untracked = [{"path": u["path"], "sha256": u["sha256"]} for u in snap["untracked_additions"]]
        stored_untracked = [
            {"path": u["path"], "sha256": u["sha256"]}
            for u in packet.get("untracked_additions", [])
        ]
        if live_untracked != stored_untracked:
            reasons.append("untracked additions changed")
        if "working_tree_dirty" in packet and snap["working_tree_dirty"] != packet.get("working_tree_dirty"):
            reasons.append("working_tree_dirty changed")
        if "candidate_tree_digest" in packet and snap["candidate_tree_digest"] != packet.get("candidate_tree_digest"):
            reasons.append("candidate_tree_digest changed")
        if "candidate_tree_digest" in packet:
            live_candidate = compute_snapshot_candidate_digest(snap)
        else:
            live_candidate = _canonical_digest({
                "base_sha": snap["base_sha"],
                "head_sha": snap["head_sha"],
                "diff_sha256": snap["diff_sha256"],
                "untracked": live_untracked,
            })

    if live_candidate != packet.get("candidate_digest"):
        if "candidate_digest mismatch" not in reasons:
            reasons.append("candidate_digest mismatch")

    if checks is not None:
        dummy_redactions = []
        dummy_gaps = []
        sanitized = _sanitize_checks(checks, dummy_redactions, dummy_gaps)
        live_checks_digest = _canonical_digest(sanitized)
    else:
        live_checks_digest = packet.get("checks_digest")

    if live_checks_digest != packet.get("checks_digest"):
        reasons.append("checks changed")

    digest_payload = {
        "kind": kind,
        "issue_ids": packet.get("issue_ids", []),
        "acceptance_criteria": packet.get("acceptance_criteria", []),
        "base_sha": snap["base_sha"],
        "candidate_digest": live_candidate,
        "checks_digest": live_checks_digest,
    }
    if "work_refs" in packet:
        digest_payload["work_refs"] = packet["work_refs"]
    actual_packet_digest = _canonical_digest(digest_payload)
    if actual_packet_digest != packet.get("packet_digest") and "packet_digest mismatch" not in reasons:
        reasons.append("packet_digest mismatch")

    return {
        "fresh": len(reasons) == 0,
        "reasons": reasons,
        "expected_packet_digest": packet.get("packet_digest"),
        "actual_packet_digest": actual_packet_digest,
    }
