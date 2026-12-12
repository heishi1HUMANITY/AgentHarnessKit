"""Local, read-only review packet generator, secret redactor, and freshness verifier."""
from __future__ import annotations

import hashlib
import json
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


def collect_git_snapshot(repo_root, base_ref="main"):
    """Collect read-only git base/head SHAs, tracked diff, and relevant untracked files."""
    root = Path(repo_root).resolve(strict=True)
    base_sha = _run_git(root, ["rev-parse", "--verify", base_ref]).strip()
    head_sha = _run_git(root, ["rev-parse", "--verify", "HEAD"]).strip()
    diff_raw = _run_git(root, ["diff", "--no-ext-diff", base_ref])
    name_status_raw = _run_git(root, ["diff", "--no-ext-diff", "--name-status", base_ref])
    untracked_raw = _run_git(root, ["ls-files", "--others", "--exclude-standard"])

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
        p.strip().replace("\\", "/") for p in untracked_raw.splitlines() if p.strip()
    )

    untracked_records = []
    redactions = []
    extra_gaps = []

    for rel_path in untracked_paths:
        full_path = root / rel_path
        if not full_path.is_file():
            continue
        raw_bytes = full_path.read_bytes()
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

    return {
        "base_ref": base_ref,
        "base_sha": base_sha,
        "head_sha": head_sha,
        "working_tree_dirty": working_tree_dirty,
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


def generate_review_packet(
    repo_root,
    issue_ids,
    acceptance_criteria,
    kind="implementation",
    base_ref="main",
    plan_text=None,
    checks=None,
    gaps=None,
    extra_inputs=None,
):
    """Generate a deterministic, local, read-only review packet."""
    if kind not in ("design", "implementation", "re-review"):
        raise ValueError(f"Unsupported review packet kind: {kind}")
    if not issue_ids:
        raise ValueError("At least one issue ID is required")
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
        candidate_digest = _canonical_digest({
            "base_sha": snap["base_sha"],
            "head_sha": snap["head_sha"],
            "diff_sha256": snap["diff_sha256"],
            "untracked": [
                {"path": item["path"], "sha256": item["sha256"]}
                for item in snap["untracked_additions"]
            ],
        })

    if redactions:
        merged_gaps.append(f"Redacted {len(redactions)} sensitive value(s) from review packet.")

    packet = {
        "version": 1,
        "kind": kind,
        "issue_ids": sorted({int(i) for i in issue_ids}),
        "acceptance_criteria": list(acceptance_criteria),
        "base_ref": snap["base_ref"],
        "base_sha": snap["base_sha"],
        "head_sha": snap["head_sha"],
        "working_tree_dirty": snap["working_tree_dirty"],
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
    packet["packet_digest"] = _canonical_digest({
        "kind": packet["kind"],
        "issue_ids": packet["issue_ids"],
        "acceptance_criteria": packet["acceptance_criteria"],
        "base_sha": packet["base_sha"],
        "candidate_digest": packet["candidate_digest"],
        "checks_digest": packet["checks_digest"],
    })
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

    actual_packet_digest = _canonical_digest({
        "kind": kind,
        "issue_ids": packet.get("issue_ids", []),
        "acceptance_criteria": packet.get("acceptance_criteria", []),
        "base_sha": snap["base_sha"],
        "candidate_digest": live_candidate,
        "checks_digest": live_checks_digest,
    })
    if actual_packet_digest != packet.get("packet_digest") and "packet_digest mismatch" not in reasons:
        reasons.append("packet_digest mismatch")

    return {
        "fresh": len(reasons) == 0,
        "reasons": reasons,
        "expected_packet_digest": packet.get("packet_digest"),
        "actual_packet_digest": actual_packet_digest,
    }
