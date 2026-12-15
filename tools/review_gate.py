"""Enforceable independent design review, implementation review, re-review, and verification loops."""
from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

from tools.review_packet import (
    FORBIDDEN_VERDICT_KEYS,
    collect_git_snapshot,
    compute_commit_tree_digest,
    compute_committed_candidate_digest,
    compute_snapshot_candidate_digest,
    is_ancestor_commit,
    verify_packet_freshness,
)
from tools.workflow_config import resolve_verification_argv, validate_workflow_config

_UNSET = object()
_HARNESS_VERIFY_RELPATH = Path(".agent-harness") / "verify.py"

REVIEW_KINDS = ("design", "implementation", "re-review")
DELIVERY_REVIEW_KINDS = ("implementation", "re-review")
HEAD_BINDING_MODES = ("committed_head", "working_tree_to_commit")
DISPOSITIONS = ("approved", "changes_requested", "insufficient_evidence")
REVIEWER_KINDS = ("independent_agent", "human", "self")
SEVERITIES = ("blocker", "major", "minor", "note")
BLOCKING_SEVERITIES = frozenset({"blocker", "major"})
SKIP_POLICIES = ("forbid", "allow_partial")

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


def parse_command_test_output(output):
    """Parse structured test runner summary output without accepting individual success lines."""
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
    best_end = max(end_pos for end_pos, _ in candidates)
    for end_pos, parsed in candidates:
        if end_pos == best_end:
            return parsed
    return _unrecognized_result()


def evaluate_command_test_result(returncode, output, *, skip_policy="forbid", require_executed_tests=True):
    """Classify a command exit code and output into PASS/FAIL with structured test counts and reasons."""
    if skip_policy not in SKIP_POLICIES:
        raise ValueError(f"Unsupported skip_policy: {skip_policy}")
    if type(require_executed_tests) is not bool:
        raise ValueError("require_executed_tests must be a boolean.")
    if not require_executed_tests:
        if returncode == 0:
            return {"status": "PASS"}
        return {"status": "FAIL", "reason": "nonzero_exit"}

    parsed = parse_command_test_output(output)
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


def _is_nonempty_str(value):
    return isinstance(value, str) and bool(value.strip())


def _norm_str(value):
    return value.strip() if _is_nonempty_str(value) else None


def _norm_opt_identity(value, field_name):
    if value is None:
        return None
    if not _is_nonempty_str(value):
        raise ValueError(f"{field_name} must be a non-empty string when provided.")
    return value.strip()


def _canonical_digest(obj):
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _compute_head_binding_digest(binding_body):
    return _canonical_digest({
        "mode": binding_body["mode"],
        "base_sha": binding_body["base_sha"],
        "reviewed_head_sha": binding_body["reviewed_head_sha"],
        "head_sha": binding_body["head_sha"],
        "candidate_digest": binding_body["candidate_digest"],
        "packet_digest": binding_body["packet_digest"],
        "checks_digest": binding_body["checks_digest"],
        "reviewer_id": binding_body["reviewer_id"],
        "reviewer_context": binding_body["reviewer_context"],
        "candidate_tree_digest": binding_body["candidate_tree_digest"],
        "committed_tree_sha": binding_body["committed_tree_sha"],
        "committed_tree_digest": binding_body["committed_tree_digest"],
        "committed_candidate_digest": binding_body["committed_candidate_digest"],
        "verified": binding_body["verified"],
    })


def _build_head_binding(
    mode,
    base_sha,
    reviewed_head_sha,
    head_sha,
    candidate_digest,
    packet_digest,
    checks_digest,
    reviewer_id,
    reviewer_context,
    candidate_tree_digest,
    committed_tree_sha,
    committed_tree_digest,
    committed_candidate_digest,
):
    body = {
        "mode": mode,
        "base_sha": base_sha,
        "reviewed_head_sha": reviewed_head_sha,
        "head_sha": head_sha,
        "candidate_digest": candidate_digest,
        "packet_digest": packet_digest,
        "checks_digest": checks_digest,
        "reviewer_id": reviewer_id,
        "reviewer_context": reviewer_context,
        "candidate_tree_digest": candidate_tree_digest,
        "committed_tree_sha": committed_tree_sha,
        "committed_tree_digest": committed_tree_digest,
        "committed_candidate_digest": committed_candidate_digest,
        "verified": True,
    }
    body["binding_digest"] = _compute_head_binding_digest(body)
    return body


def validate_review_result(result):
    """Validate review result structure and reject fabricated/empty or contradictory approvals."""
    errors = []
    if not isinstance(result, dict) or not result:
        return {"valid": False, "errors": ["Review result must be a non-empty JSON object."]}
    if result.get("version") != 1:
        errors.append("version must be 1.")
    kind = result.get("review_kind")
    if kind not in REVIEW_KINDS:
        errors.append("review_kind must be 'design', 'implementation', or 're-review'.")
    if "reviewer_status" in result and result["reviewer_status"] not in ("available", "unavailable"):
        errors.append("reviewer_status must be 'available' or 'unavailable'.")
    if result.get("reviewer_status") == "unavailable":
        return {"valid": len(errors) == 0, "errors": errors}

    disp = result.get("disposition")
    if disp not in DISPOSITIONS:
        errors.append("disposition must be 'approved', 'changes_requested', or 'insufficient_evidence'.")

    reviewer = result.get("reviewer")
    if not isinstance(reviewer, dict):
        errors.append("reviewer must be an object.")
    else:
        for req in ("id", "context_id"):
            if not _is_nonempty_str(reviewer.get(req)):
                errors.append(f"reviewer.{req} must be a non-empty string.")
        if reviewer.get("kind") not in REVIEWER_KINDS:
            errors.append("reviewer.kind must be 'independent_agent', 'human', or 'self'.")
        if type(reviewer.get("read_only")) is not bool:
            errors.append("reviewer.read_only must be a boolean.")
        caps = reviewer.get("capabilities")
        if not isinstance(caps, list) or not caps or not all(_is_nonempty_str(c) for c in caps):
            errors.append("reviewer.capabilities must be a non-empty list of strings.")

    binding = result.get("binding")
    if not isinstance(binding, dict):
        errors.append("binding must be an object.")
    else:
        if not _is_nonempty_str(binding.get("base_sha")):
            errors.append("binding.base_sha must be a non-empty string.")
        if kind == "design":
            if not _is_nonempty_str(binding.get("plan_digest")):
                errors.append("binding.plan_digest must be a non-empty string for design review.")
            if binding.get("packet_digest") is not None and not _is_nonempty_str(binding.get("packet_digest")):
                errors.append("binding.packet_digest must be a non-empty string or null.")
        elif kind in ("implementation", "re-review"):
            for key in ("candidate_digest", "packet_digest", "checks_digest"):
                if not _is_nonempty_str(binding.get(key)):
                    errors.append(f"binding.{key} must be a non-empty string for {kind} review.")

    if "thread_id" in result and result["thread_id"] is not None and not _is_nonempty_str(result["thread_id"]):
        errors.append("thread_id must be a non-empty string or null.")

    if type(result.get("read_only_verified")) is not bool:
        errors.append("read_only_verified must be a boolean.")

    findings = result.get("findings")
    if not isinstance(findings, list):
        errors.append("findings must be a list.")
    else:
        for idx, item in enumerate(findings):
            if not isinstance(item, dict):
                errors.append(f"findings[{idx}] must be an object.")
                continue
            for req in ("id", "fingerprint", "path", "evidence", "trigger", "required_action"):
                if not _is_nonempty_str(item.get(req)):
                    errors.append(f"findings[{idx}].{req} must be a non-empty string.")
            if item.get("severity") not in SEVERITIES:
                errors.append(f"findings[{idx}].severity is invalid.")
            if item.get("status") not in ("open", "resolved"):
                errors.append(f"findings[{idx}].status must be 'open' or 'resolved'.")

        if disp == "approved":
            open_blocking = [
                f["id"].strip() if _is_nonempty_str(f.get("id")) else "<missing-id>"
                for f in findings
                if isinstance(f, dict) and f.get("status") == "open" and f.get("severity") in BLOCKING_SEVERITIES
            ]
            if open_blocking:
                errors.append("Cannot approve with open blocker/major findings: " + ", ".join(open_blocking))

    return {"valid": len(errors) == 0, "errors": errors}


def evaluate_review_gate(
    result,
    packet,
    author_id=None,
    author_context=None,
    designer_id=None,
    designer_context=None,
    prior_results=None,
    expected_thread_id=None,
    expected_review_kind=None,
    expected_base_sha=None,
    expected_plan_digest=None,
    expected_candidate_digest=None,
    repo_root=None,
    base_ref=None,
    plan_text=None,
    checks=None,
    packet_freshness=None,
):
    """Evaluate whether a review result satisfies independent gate and freshness bindings."""
    if expected_review_kind is not None and expected_review_kind not in REVIEW_KINDS:
        raise ValueError(f"Unsupported expected_review_kind: {expected_review_kind}")
    if repo_root is None and (base_ref is not None or plan_text is not None or checks is not None):
        raise ValueError("base_ref, plan_text, and checks require repo_root for live packet freshness verification.")
    norm_author_id = _norm_opt_identity(author_id, "author_id")
    norm_author_ctx = _norm_opt_identity(author_context, "author_context")
    norm_designer_id = _norm_opt_identity(designer_id, "designer_id")
    norm_designer_ctx = _norm_opt_identity(designer_context, "designer_context")

    val = validate_review_result(result)
    if not val["valid"]:
        return {"status": "BLOCKED", "reason": "invalid_review_result", "errors": val["errors"], "passed": False}

    kind = result["review_kind"]
    if expected_review_kind is not None and kind != expected_review_kind:
        return {
            "status": "BLOCKED",
            "reason": "review_kind_mismatch",
            "expected": expected_review_kind,
            "actual": kind,
            "passed": False,
        }

    if result.get("reviewer_status") == "unavailable":
        if isinstance(packet, dict) and _is_nonempty_str(packet.get("kind")) and packet["kind"] != kind:
            return {
                "status": "BLOCKED",
                "reason": "review_kind_mismatch",
                "expected": packet["kind"],
                "actual": kind,
                "passed": False,
            }
        return {"status": "STOPPED", "reason": "reviewer_unavailable", "passed": False}

    if not isinstance(packet, dict) or not packet:
        return {
            "status": "BLOCKED",
            "reason": "invalid_review_packet",
            "errors": ["Review packet must be a non-empty JSON object."],
            "passed": False,
        }

    pkt_kind = packet.get("kind")
    if pkt_kind not in REVIEW_KINDS:
        return {
            "status": "BLOCKED",
            "reason": "invalid_review_packet",
            "errors": ["packet.kind must be 'design', 'implementation', or 're-review'."],
            "passed": False,
        }
    if pkt_kind != kind:
        return {
            "status": "BLOCKED",
            "reason": "review_kind_mismatch",
            "expected": pkt_kind,
            "actual": kind,
            "passed": False,
        }

    if kind in ("design", "implementation"):
        if "implementer_verdict_excluded" in packet and packet["implementer_verdict_excluded"] is not True:
            return {"status": "BLOCKED", "reason": "implementer_verdict_not_excluded", "passed": False}
        forbidden = sorted(FORBIDDEN_VERDICT_KEYS & set(packet.keys()))
        if forbidden:
            return {
                "status": "BLOCKED",
                "reason": "implementer_verdict_present",
                "fields": forbidden,
                "passed": False,
            }

    pkt_errors = []
    if not _is_nonempty_str(packet.get("base_sha")):
        pkt_errors.append("packet.base_sha must be a non-empty string.")
    if kind == "design":
        if not _is_nonempty_str(packet.get("plan_sha256")):
            pkt_errors.append("packet.plan_sha256 must be a non-empty string for design review.")
        if packet.get("packet_digest") is not None and not _is_nonempty_str(packet.get("packet_digest")):
            pkt_errors.append("packet.packet_digest must be a non-empty string or null.")
    else:
        for key in ("candidate_digest", "packet_digest", "checks_digest"):
            if not _is_nonempty_str(packet.get(key)):
                pkt_errors.append(f"packet.{key} must be a non-empty string for {kind} review.")
        if "head_sha" in packet and packet["head_sha"] is not None and not _is_nonempty_str(packet["head_sha"]):
            pkt_errors.append("packet.head_sha must be a non-empty string or null.")
        if "working_tree_dirty" in packet and type(packet["working_tree_dirty"]) is not bool:
            pkt_errors.append("packet.working_tree_dirty must be a boolean.")
        if (
            "candidate_tree_digest" in packet
            and packet["candidate_tree_digest"] is not None
            and not _is_nonempty_str(packet["candidate_tree_digest"])
        ):
            pkt_errors.append("packet.candidate_tree_digest must be a non-empty string or null.")
        if packet.get("working_tree_dirty") is True and not _is_nonempty_str(packet.get("candidate_tree_digest")):
            pkt_errors.append("packet.candidate_tree_digest must be a non-empty string when working_tree_dirty is True.")
        if "checks" in packet:
            pkt_checks = packet["checks"]
            if not isinstance(pkt_checks, dict) or not _is_nonempty_str(pkt_checks.get("status")):
                pkt_errors.append("packet.checks must be an object with a non-empty string status when provided.")
    if pkt_errors:
        return {"status": "BLOCKED", "reason": "invalid_review_packet", "errors": pkt_errors, "passed": False}

    reviewer = result["reviewer"]
    if reviewer["kind"] == "self":
        return {"status": "BLOCKED", "reason": "self_review_not_independent", "passed": False}
    if not reviewer["read_only"] or not result["read_only_verified"]:
        return {"status": "BLOCKED", "reason": "read_only_not_verified", "passed": False}

    # Independence from author/designer across design, implementation, and re-review
    rev_id = _norm_str(reviewer["id"])
    rev_ctx = _norm_str(reviewer["context_id"])
    if norm_author_id and rev_id == norm_author_id:
        return {"status": "BLOCKED", "reason": "reviewer_same_as_author", "passed": False}
    if norm_author_ctx and rev_ctx == norm_author_ctx:
        return {"status": "BLOCKED", "reason": "reviewer_context_same_as_author", "passed": False}
    if norm_designer_id and rev_id == norm_designer_id:
        return {"status": "BLOCKED", "reason": "reviewer_same_as_designer", "passed": False}
    if norm_designer_ctx and rev_ctx == norm_designer_ctx:
        return {"status": "BLOCKED", "reason": "reviewer_context_same_as_designer", "passed": False}

    if kind == "re-review" and expected_thread_id is not None:
        if not _is_nonempty_str(expected_thread_id) or _norm_str(result.get("thread_id")) != _norm_str(expected_thread_id):
            return {
                "status": "BLOCKED",
                "reason": "thread_id_mismatch",
                "expected": expected_thread_id,
                "actual": result.get("thread_id"),
                "passed": False,
            }

    binding = result["binding"]
    if binding["base_sha"] != packet["base_sha"]:
        return {"status": "BLOCKED", "reason": "stale_base_sha", "passed": False}
    if expected_base_sha is not None:
        if not _is_nonempty_str(expected_base_sha) or packet["base_sha"] != expected_base_sha:
            return {"status": "BLOCKED", "reason": "stale_base_sha", "passed": False}

    if kind == "design":
        if binding["plan_digest"] != packet["plan_sha256"]:
            return {"status": "BLOCKED", "reason": "stale_plan_digest", "passed": False}
        if expected_plan_digest is not None:
            if not _is_nonempty_str(expected_plan_digest) or packet["plan_sha256"] != expected_plan_digest:
                return {"status": "BLOCKED", "reason": "stale_plan_digest", "passed": False}
        if binding.get("packet_digest") is not None:
            if binding["packet_digest"] != packet.get("packet_digest"):
                return {"status": "BLOCKED", "reason": "stale_packet_digest", "passed": False}
    else:
        for key in ("candidate_digest", "packet_digest", "checks_digest"):
            if binding[key] != packet[key]:
                return {"status": "BLOCKED", "reason": f"stale_{key}", "passed": False}
        if expected_candidate_digest is not None:
            if not _is_nonempty_str(expected_candidate_digest) or packet["candidate_digest"] != expected_candidate_digest:
                return {"status": "BLOCKED", "reason": "stale_candidate_digest", "passed": False}

    if packet_freshness is not None:
        if not isinstance(packet_freshness, dict) or packet_freshness.get("fresh") is not True:
            reasons = list(packet_freshness.get("reasons", [])) if isinstance(packet_freshness, dict) else ["invalid packet_freshness"]
            return {"status": "BLOCKED", "reason": "stale_packet", "reasons": reasons, "passed": False}

    if repo_root is not None:
        freshness = verify_packet_freshness(
            packet,
            repo_root=repo_root,
            base_ref=base_ref,
            plan_text=plan_text,
            checks=checks,
        )
        if not freshness["fresh"]:
            return {"status": "BLOCKED", "reason": "stale_packet", "reasons": freshness["reasons"], "passed": False}

    # Stall detection on repeated unresolved blocker/major findings
    open_blocking_fps = {
        f["fingerprint"]
        for f in result["findings"]
        if f["status"] == "open" and f["severity"] in BLOCKING_SEVERITIES
    }
    if prior_results and open_blocking_fps:
        prior_fps = set()
        for prev in prior_results:
            if not isinstance(prev, dict):
                continue
            prev_findings = prev.get("findings")
            if not isinstance(prev_findings, list):
                continue
            for pf in prev_findings:
                if isinstance(pf, dict) and pf.get("status") == "open" and pf.get("severity") in BLOCKING_SEVERITIES:
                    fp = pf.get("fingerprint")
                    if _is_nonempty_str(fp):
                        prior_fps.add(fp)
        stalled = sorted(open_blocking_fps & prior_fps)
        if stalled:
            return {
                "status": "ESCALATE_STALLED_FINDING",
                "reason": "repeated_unresolved_finding",
                "stalled_fingerprints": stalled,
                "passed": False,
            }

    if open_blocking_fps or result["disposition"] != "approved":
        return {
            "status": "CHANGES_REQUESTED" if result["disposition"] == "changes_requested" else "BLOCKED",
            "reason": f"disposition_{result['disposition']}",
            "open_blocking_count": len(open_blocking_fps),
            "passed": False,
        }

    if kind == "design":
        return {
            "status": "APPROVED",
            "review_kind": kind,
            "reviewer_id": reviewer["id"],
            "reviewer_context": reviewer["context_id"],
            "base_sha": packet["base_sha"],
            "plan_digest": binding["plan_digest"],
            "packet_digest": packet.get("packet_digest"),
            "candidate_digest": binding["plan_digest"],
            "thread_id": result.get("thread_id"),
            "passed": True,
        }

    reviewed_head_sha = _norm_str(packet.get("head_sha"))
    working_tree_dirty = bool(packet.get("working_tree_dirty", False))
    candidate_tree_digest = _norm_str(packet.get("candidate_tree_digest"))
    checks_status = packet["checks"]["status"].strip() if "checks" in packet else None

    if not working_tree_dirty and reviewed_head_sha is not None:
        head_sha = reviewed_head_sha
        head_binding = _build_head_binding(
            mode="committed_head",
            base_sha=packet["base_sha"],
            reviewed_head_sha=reviewed_head_sha,
            head_sha=reviewed_head_sha,
            candidate_digest=binding["candidate_digest"],
            packet_digest=binding["packet_digest"],
            checks_digest=binding["checks_digest"],
            reviewer_id=reviewer["id"],
            reviewer_context=reviewer["context_id"],
            candidate_tree_digest=candidate_tree_digest,
            committed_tree_sha=None,
            committed_tree_digest=candidate_tree_digest,
            committed_candidate_digest=binding["candidate_digest"],
        )
    else:
        head_sha = None
        head_binding = None

    return {
        "status": "APPROVED",
        "review_kind": kind,
        "reviewer_id": reviewer["id"],
        "reviewer_context": reviewer["context_id"],
        "base_sha": packet["base_sha"],
        "candidate_digest": binding["candidate_digest"],
        "packet_digest": binding["packet_digest"],
        "checks_digest": binding["checks_digest"],
        "checks_status": checks_status,
        "reviewed_head_sha": reviewed_head_sha,
        "working_tree_dirty": working_tree_dirty,
        "candidate_tree_digest": candidate_tree_digest,
        "head_sha": head_sha,
        "head_binding": head_binding,
        "thread_id": result.get("thread_id"),
        "passed": True,
    }


def bind_review_approval_to_head(repo_root, review_approval, head_sha):
    """Cryptographically bind an approved implementation/re-review decision to a committed Git head."""
    if not isinstance(review_approval, dict):
        raise ValueError("head_binding_rejected: review_approval must be an object.")
    if review_approval.get("passed") is not True or review_approval.get("status") != "APPROVED":
        raise ValueError("head_binding_rejected: review_approval_required")
    kind = review_approval.get("review_kind")
    if kind not in DELIVERY_REVIEW_KINDS:
        raise ValueError(f"head_binding_rejected: invalid_review_kind ({kind!r})")
    for req in ("reviewer_id", "reviewer_context", "base_sha", "candidate_digest", "packet_digest", "checks_digest"):
        if not _is_nonempty_str(review_approval.get(req)):
            raise ValueError(f"head_binding_rejected: missing_review_binding ({req})")
    checks_status = review_approval.get("checks_status")
    if checks_status is not None and checks_status != "PASS":
        raise ValueError(f"head_binding_rejected: review_checks_not_passing ({checks_status!r})")
    if type(review_approval.get("working_tree_dirty")) is not bool:
        raise ValueError("head_binding_rejected: working_tree_dirty must be a boolean.")
    reviewed_head_sha = _norm_str(review_approval.get("reviewed_head_sha"))
    if reviewed_head_sha is None:
        raise ValueError("head_binding_rejected: missing_reviewed_head_sha")
    if not _is_nonempty_str(head_sha):
        raise ValueError("head_binding_rejected: head_sha must be a non-empty string.")

    try:
        commit_info = compute_commit_tree_digest(repo_root, head_sha)
    except ValueError as exc:
        raise ValueError(f"head_binding_rejected: invalid_head_commit ({exc})") from exc

    resolved_head = commit_info["commit_sha"]
    base_sha = review_approval["base_sha"]
    if not is_ancestor_commit(repo_root, base_sha, resolved_head):
        raise ValueError(
            f"head_binding_rejected: base_sha_not_ancestor ({base_sha} is not an ancestor of {resolved_head})"
        )

    committed_cand = compute_committed_candidate_digest(repo_root, base_sha, resolved_head)
    candidate_tree_digest = _norm_str(review_approval.get("candidate_tree_digest"))

    if review_approval["working_tree_dirty"]:
        if candidate_tree_digest is None:
            raise ValueError("head_binding_rejected: missing_candidate_tree_digest")
        if commit_info["tree_digest"] != candidate_tree_digest:
            raise ValueError(
                "head_binding_rejected: head_tree_mismatch (committed head tree does not match reviewed working tree)"
            )
        mode = "working_tree_to_commit"
    else:
        if resolved_head != reviewed_head_sha:
            raise ValueError(
                f"head_binding_rejected: review_head_sha_mismatch (reviewed={reviewed_head_sha}, target={resolved_head})"
            )
        if committed_cand != review_approval["candidate_digest"]:
            raise ValueError(
                "head_binding_rejected: candidate_digest_mismatch (committed head does not match reviewed candidate)"
            )
        if candidate_tree_digest is not None and commit_info["tree_digest"] != candidate_tree_digest:
            raise ValueError(
                "head_binding_rejected: head_tree_mismatch (committed head tree does not match packet candidate_tree_digest)"
            )
        mode = "committed_head"

    head_binding = _build_head_binding(
        mode=mode,
        base_sha=base_sha,
        reviewed_head_sha=reviewed_head_sha,
        head_sha=resolved_head,
        candidate_digest=review_approval["candidate_digest"],
        packet_digest=review_approval["packet_digest"],
        checks_digest=review_approval["checks_digest"],
        reviewer_id=review_approval["reviewer_id"],
        reviewer_context=review_approval["reviewer_context"],
        candidate_tree_digest=candidate_tree_digest,
        committed_tree_sha=commit_info["tree_sha"],
        committed_tree_digest=commit_info["tree_digest"],
        committed_candidate_digest=committed_cand,
    )
    bound = copy.deepcopy(review_approval)
    bound["head_sha"] = resolved_head
    bound["head_binding"] = head_binding
    return bound


def validate_delivery_review_binding(review_approval, expected_head_sha, repo_root=None):
    """Validate that a delivery review approval is bound to expected_head_sha (and live Git if repo_root given)."""
    if not _is_nonempty_str(expected_head_sha):
        return {"valid": False, "reason": "expected_head_sha_required", "errors": ["expected_head_sha must be a non-empty string."]}
    if not isinstance(review_approval, dict) or review_approval.get("passed") is not True or review_approval.get("status") != "APPROVED":
        return {"valid": False, "reason": "review_approval_required", "errors": ["Valid APPROVED review gate decision is required."]}

    kind = review_approval.get("review_kind")
    if kind not in DELIVERY_REVIEW_KINDS:
        return {
            "valid": False,
            "reason": "invalid_review_kind",
            "errors": [f"Delivery requires implementation or re-review approval, got {kind!r}."],
        }

    missing = [
        key
        for key in ("reviewer_id", "reviewer_context", "base_sha", "candidate_digest", "packet_digest", "checks_digest")
        if not _is_nonempty_str(review_approval.get(key))
    ]
    if missing:
        return {
            "valid": False,
            "reason": "missing_review_binding",
            "errors": ["Review approval missing required delivery binding fields: " + ", ".join(missing)],
        }

    checks_status = review_approval.get("checks_status")
    if checks_status is not None and checks_status != "PASS":
        return {
            "valid": False,
            "reason": "review_checks_not_passing",
            "errors": [f"Reviewed packet checks status must be PASS, got {checks_status!r}."],
        }

    if type(review_approval.get("working_tree_dirty")) is not bool:
        return {
            "valid": False,
            "reason": "invalid_head_binding",
            "errors": ["review_approval.working_tree_dirty must be a boolean."],
        }
    working_tree_dirty = review_approval["working_tree_dirty"]

    hb = review_approval.get("head_binding")
    if working_tree_dirty and hb is None:
        return {
            "valid": False,
            "reason": "working_tree_review_unmapped",
            "errors": ["Review began on a dirty working tree and has no verifiable mapping to a committed head."],
        }

    head_sha = review_approval.get("head_sha")
    if not _is_nonempty_str(head_sha) or not isinstance(hb, dict):
        return {
            "valid": False,
            "reason": "missing_head_binding",
            "errors": ["Review approval must carry non-empty head_sha and verified head_binding."],
        }

    hb_errors = []
    if hb.get("verified") is not True:
        hb_errors.append("head_binding.verified must be True.")
    expected_mode = "working_tree_to_commit" if working_tree_dirty else "committed_head"
    if hb.get("mode") != expected_mode:
        hb_errors.append(f"head_binding.mode must be {expected_mode!r}, got {hb.get('mode')!r}.")
    if not _is_nonempty_str(review_approval.get("reviewed_head_sha")):
        hb_errors.append("review_approval.reviewed_head_sha must be a non-empty string.")
    if not _is_nonempty_str(hb.get("head_sha")):
        hb_errors.append("head_binding.head_sha must be a non-empty string.")
    elif hb["head_sha"] != head_sha:
        hb_errors.append("head_binding.head_sha does not match review_approval.head_sha.")

    for field in (
        "base_sha",
        "reviewed_head_sha",
        "candidate_digest",
        "packet_digest",
        "checks_digest",
        "reviewer_id",
        "reviewer_context",
        "candidate_tree_digest",
    ):
        if hb.get(field) != review_approval.get(field):
            hb_errors.append(f"head_binding.{field} does not match review_approval.{field}.")

    if expected_mode == "committed_head":
        if hb.get("head_sha") != hb.get("reviewed_head_sha"):
            hb_errors.append("committed_head binding requires head_sha == reviewed_head_sha.")
        if hb.get("committed_candidate_digest") != review_approval["candidate_digest"]:
            hb_errors.append("committed_head binding requires committed_candidate_digest == candidate_digest.")
        if hb.get("committed_tree_sha") is not None and not _is_nonempty_str(hb.get("committed_tree_sha")):
            hb_errors.append("committed_tree_sha must be a non-empty string or null.")
        if hb.get("committed_tree_digest") is not None and not _is_nonempty_str(hb.get("committed_tree_digest")):
            hb_errors.append("committed_tree_digest must be a non-empty string or null.")
        if review_approval.get("candidate_tree_digest") is not None:
            if hb.get("committed_tree_digest") != review_approval.get("candidate_tree_digest"):
                hb_errors.append("committed_tree_digest does not match candidate_tree_digest.")
    else:
        if not _is_nonempty_str(hb.get("committed_tree_sha")):
            hb_errors.append("working_tree_to_commit binding requires non-empty committed_tree_sha.")
        if not _is_nonempty_str(hb.get("committed_candidate_digest")):
            hb_errors.append("working_tree_to_commit binding requires non-empty committed_candidate_digest.")
        if not _is_nonempty_str(hb.get("candidate_tree_digest")):
            hb_errors.append("working_tree_to_commit binding requires non-empty candidate_tree_digest.")
        elif hb.get("committed_tree_digest") != hb.get("candidate_tree_digest"):
            hb_errors.append("working_tree_to_commit committed_tree_digest does not match candidate_tree_digest.")

    required_hb_keys = (
        "mode",
        "base_sha",
        "reviewed_head_sha",
        "head_sha",
        "candidate_digest",
        "packet_digest",
        "checks_digest",
        "reviewer_id",
        "reviewer_context",
        "candidate_tree_digest",
        "committed_tree_sha",
        "committed_tree_digest",
        "committed_candidate_digest",
        "verified",
    )
    if all(k in hb for k in required_hb_keys):
        expected_digest = _compute_head_binding_digest(hb)
        if hb.get("binding_digest") != expected_digest:
            hb_errors.append("head_binding.binding_digest verification failed (tampered or malformed).")
    else:
        hb_errors.append("head_binding is missing required fields.")

    if hb_errors:
        return {"valid": False, "reason": "invalid_head_binding", "errors": hb_errors}

    if head_sha != expected_head_sha or hb["head_sha"] != expected_head_sha:
        return {
            "valid": False,
            "reason": "review_head_sha_mismatch",
            "errors": [f"Review approval head_sha ({head_sha}) does not match expected_head_sha ({expected_head_sha})."],
        }

    if repo_root is not None:
        try:
            commit_info = compute_commit_tree_digest(repo_root, expected_head_sha)
        except ValueError as exc:
            return {"valid": False, "reason": "invalid_head_commit", "errors": [str(exc)]}
        if commit_info["commit_sha"] != expected_head_sha:
            return {
                "valid": False,
                "reason": "review_head_sha_mismatch",
                "errors": [f"Resolved commit SHA ({commit_info['commit_sha']}) does not match expected_head_sha ({expected_head_sha})."],
            }
        if not is_ancestor_commit(repo_root, review_approval["base_sha"], expected_head_sha):
            return {
                "valid": False,
                "reason": "base_sha_not_ancestor",
                "errors": [f"base_sha ({review_approval['base_sha']}) is not an ancestor of {expected_head_sha}."],
            }
        if hb.get("committed_tree_sha") is not None and hb["committed_tree_sha"] != commit_info["tree_sha"]:
            return {
                "valid": False,
                "reason": "head_tree_mismatch",
                "errors": [
                    f"head_binding.committed_tree_sha ({hb['committed_tree_sha']}) does not match commit tree ({commit_info['tree_sha']})."
                ],
            }
        if hb.get("candidate_tree_digest") is not None and hb["candidate_tree_digest"] != commit_info["tree_digest"]:
            return {
                "valid": False,
                "reason": "head_tree_mismatch",
                "errors": ["Committed head tree digest does not match reviewed candidate_tree_digest."],
            }
        if hb.get("committed_tree_digest") is not None and hb["committed_tree_digest"] != commit_info["tree_digest"]:
            return {
                "valid": False,
                "reason": "head_tree_mismatch",
                "errors": ["Committed head tree digest does not match head_binding.committed_tree_digest."],
            }
        try:
            live_committed_cand = compute_committed_candidate_digest(
                repo_root, review_approval["base_sha"], expected_head_sha
            )
        except ValueError as exc:
            return {"valid": False, "reason": "candidate_digest_mismatch", "errors": [str(exc)]}
        if live_committed_cand != hb["committed_candidate_digest"] or (
            expected_mode == "committed_head" and live_committed_cand != review_approval["candidate_digest"]
        ):
            return {
                "valid": False,
                "reason": "candidate_digest_mismatch",
                "errors": ["Committed head candidate_digest does not match reviewed candidate."],
            }

    return {"valid": True, "reason": None, "errors": []}


def validate_delivery_verification(verification, review_approval, expected_head_sha):
    """Validate that a local verification receipt passed and matches the delivery-bound review and head."""
    if not _is_nonempty_str(expected_head_sha):
        return {
            "valid": False,
            "reason": "expected_head_sha_required",
            "errors": ["expected_head_sha must be a non-empty string."],
        }
    if not isinstance(review_approval, dict):
        return {
            "valid": False,
            "reason": "review_approval_required",
            "errors": ["review_approval must be a JSON object."],
        }
    if not isinstance(verification, dict) or not verification:
        return {"valid": False, "reason": "verification_required", "errors": ["Passing verification receipt is required."]}
    if verification.get("status") != "PASS":
        return {
            "valid": False,
            "reason": "verification_not_passing",
            "errors": [f"Verification status must be PASS, got {verification.get('status')!r}."],
        }
    if "exit_code" in verification and verification["exit_code"] is not None:
        if type(verification["exit_code"]) is not int or verification["exit_code"] != 0:
            return {
                "valid": False,
                "reason": "verification_not_passing",
                "errors": [f"Verification exit_code must be 0 when provided, got {verification['exit_code']!r}."],
            }
    if not _is_nonempty_str(verification.get("candidate_digest")):
        return {
            "valid": False,
            "reason": "verification_candidate_mismatch",
            "errors": ["Verification receipt requires non-empty candidate_digest."],
        }
    if "working_tree_dirty" in verification and verification["working_tree_dirty"] is not None:
        if type(verification["working_tree_dirty"]) is not bool:
            return {
                "valid": False,
                "reason": "invalid_verification_field",
                "errors": ["verification.working_tree_dirty must be a boolean when provided."],
            }
    for opt_field in ("head_sha", "base_sha", "checks_digest", "candidate_tree_digest"):
        if opt_field in verification and verification[opt_field] is not None:
            if not _is_nonempty_str(verification[opt_field]):
                return {
                    "valid": False,
                    "reason": "invalid_verification_field",
                    "errors": [f"verification.{opt_field} must be a non-empty string when provided."],
                }
    req_tests = verification.get("require_executed_tests")
    if "require_executed_tests" in verification and req_tests is not None:
        if type(req_tests) is not bool:
            return {
                "valid": False,
                "reason": "invalid_verification_field",
                "errors": ["verification.require_executed_tests must be a boolean when provided."],
            }
    if "partial_skips" in verification and verification["partial_skips"] is not None:
        if type(verification["partial_skips"]) is not bool:
            return {
                "valid": False,
                "reason": "invalid_verification_field",
                "errors": ["verification.partial_skips must be a boolean when provided."],
            }
    skip_policy = verification.get("skip_policy")
    if "skip_policy" in verification and skip_policy is not None:
        if skip_policy not in SKIP_POLICIES:
            return {
                "valid": False,
                "reason": "invalid_verification_field",
                "errors": ["verification.skip_policy must be 'forbid' or 'allow_partial' when provided."],
            }
    for count_field in ("tests_discovered", "tests_executed", "tests_skipped", "tests_failed", "tests_errored"):
        if count_field in verification and verification[count_field] is not None:
            cval = verification[count_field]
            if type(cval) is not int or cval < 0:
                return {
                    "valid": False,
                    "reason": "invalid_verification_field",
                    "errors": [f"verification.{count_field} must be a non-negative integer when provided."],
                }
    if (verification.get("tests_failed") or 0) > 0 or (verification.get("tests_errored") or 0) > 0:
        return {
            "valid": False,
            "reason": "verification_not_passing",
            "errors": ["Verification receipt cannot pass with non-zero tests_failed or tests_errored."],
        }
    if req_tests is not False:
        if "tests_discovered" in verification and verification["tests_discovered"] == 0:
            return {
                "valid": False,
                "reason": "verification_zero_tests_discovered",
                "errors": ["Verification receipt must discover at least one test."],
            }
        if "tests_executed" in verification and (verification["tests_executed"] is None or verification["tests_executed"] == 0):
            return {
                "valid": False,
                "reason": "verification_zero_tests_executed",
                "errors": ["Verification receipt must execute at least one test."],
            }
        if req_tests is True and verification.get("tests_executed") is None:
            return {
                "valid": False,
                "reason": "verification_zero_tests_executed",
                "errors": ["Test-bearing verification receipt requires a positive tests_executed count."],
            }
        if (verification.get("tests_skipped") or 0) > 0 and skip_policy != "allow_partial":
            return {
                "valid": False,
                "reason": "verification_skipped_tests_forbidden",
                "errors": ["Verification receipt contains skipped tests without skip_policy='allow_partial'."],
            }

    hb = review_approval.get("head_binding")
    mode = hb.get("mode") if isinstance(hb, dict) else "committed_head"
    verif_cand = verification["candidate_digest"]
    verif_dirty = verification.get("working_tree_dirty")
    verif_head = verification.get("head_sha")

    if mode == "working_tree_to_commit":
        committed_cand = hb.get("committed_candidate_digest")
        wt_cand = review_approval.get("candidate_digest")
        if verif_cand == committed_cand:
            if verif_dirty is True:
                return {
                    "valid": False,
                    "reason": "verification_working_tree_dirty",
                    "errors": ["Verification bound to committed head cannot have working_tree_dirty=True."],
                }
            if verif_head is not None and verif_head != expected_head_sha:
                return {
                    "valid": False,
                    "reason": "verification_head_sha_mismatch",
                    "errors": [f"Verification head_sha ({verif_head}) does not match expected_head_sha ({expected_head_sha})."],
                }
        elif verif_cand == wt_cand:
            if verif_dirty is False:
                return {
                    "valid": False,
                    "reason": "verification_working_tree_mismatch",
                    "errors": ["Working-tree verification receipt cannot have working_tree_dirty=False."],
                }
            if verif_head is not None and verif_head != review_approval.get("reviewed_head_sha"):
                return {
                    "valid": False,
                    "reason": "verification_head_sha_mismatch",
                    "errors": [
                        f"Verification head_sha ({verif_head}) does not match reviewed_head_sha ({review_approval.get('reviewed_head_sha')})."
                    ],
                }
        else:
            return {
                "valid": False,
                "reason": "verification_candidate_mismatch",
                "errors": ["Verification candidate_digest matches neither the reviewed working tree nor the mapped committed head."],
            }
    else:
        if verif_cand != review_approval.get("candidate_digest"):
            return {
                "valid": False,
                "reason": "verification_candidate_mismatch",
                "errors": ["Verification candidate_digest does not match approved review candidate_digest."],
            }
        if verif_dirty is True:
            return {
                "valid": False,
                "reason": "verification_working_tree_dirty",
                "errors": ["Verification for committed_head review cannot have working_tree_dirty=True."],
            }
        if verif_head is not None and verif_head != expected_head_sha:
            return {
                "valid": False,
                "reason": "verification_head_sha_mismatch",
                "errors": [f"Verification head_sha ({verif_head}) does not match expected_head_sha ({expected_head_sha})."],
            }

    if verification.get("base_sha") is not None and verification["base_sha"] != review_approval.get("base_sha"):
        return {
            "valid": False,
            "reason": "verification_base_sha_mismatch",
            "errors": ["Verification base_sha does not match approved review base_sha."],
        }
    if verification.get("checks_digest") is not None and verification["checks_digest"] != review_approval.get("checks_digest"):
        return {
            "valid": False,
            "reason": "verification_checks_digest_mismatch",
            "errors": ["Verification checks_digest does not match approved review checks_digest."],
        }
    if verification.get("candidate_tree_digest") is not None:
        expected_tree = review_approval.get("candidate_tree_digest") or (hb.get("committed_tree_digest") if isinstance(hb, dict) else None)
        if expected_tree is not None and verification["candidate_tree_digest"] != expected_tree:
            return {
                "valid": False,
                "reason": "verification_tree_mismatch",
                "errors": ["Verification candidate_tree_digest does not match approved review tree digest."],
            }

    return {"valid": True, "reason": None, "errors": []}


def capture_checkout_fingerprint(repo_root):
    """Capture a read-only fingerprint of HEAD, git status, and diff to verify reviewer non-mutation."""
    root = Path(repo_root).resolve(strict=True)
    head = subprocess.run(
        ["git", "rev-parse", "--verify", "HEAD"],
        cwd=str(root), capture_output=True, encoding="utf-8", errors="replace", timeout=10,
    ).stdout.strip()
    status = subprocess.run(
        ["git", "status", "--porcelain"],
        cwd=str(root), capture_output=True, encoding="utf-8", errors="replace", timeout=10,
    ).stdout
    diff = subprocess.run(
        ["git", "diff", "--no-ext-diff", "HEAD"],
        cwd=str(root), capture_output=True, encoding="utf-8", errors="replace", timeout=10,
    ).stdout
    return {
        "head": head,
        "status_sha256": hashlib.sha256(status.encode("utf-8")).hexdigest(),
        "diff_sha256": hashlib.sha256(diff.encode("utf-8")).hexdigest(),
    }


def verify_read_only_checkout(before, after):
    """Return True if a checkout fingerprint did not change during review."""
    return before == after


def _resolve_harness_verify_path(root):
    cand = root / _HARNESS_VERIFY_RELPATH
    if not os.path.lexists(cand):
        return None
    resolved = cand.resolve(strict=True)
    if not resolved.is_relative_to(root):
        raise ValueError(f"Auto-detected verification gate symlink escapes repo_root: {cand}")
    if not resolved.is_file():
        raise ValueError(f"Verification gate path is not a regular file: {cand}")
    return resolved


def _try_parse_harness_receipt(stdout):
    if not stdout or not stdout.strip():
        return None
    try:
        data = json.loads(stdout)
    except (ValueError, TypeError):
        return None
    if (
        isinstance(data, dict)
        and "version" in data
        and isinstance(data.get("status"), str)
        and "results" in data
    ):
        return data
    return None


def _evaluate_harness_verify_receipt(exit_code, stdout, require_executed_tests=True, skip_policy="forbid"):
    """Evaluate a .agent-harness/verify.py JSON receipt fail-closed."""
    receipt = _try_parse_harness_receipt(stdout)
    base_empty = {
        "reporter": "harness_verify",
        "partial_skips": False,
        "tests_discovered": None,
        "tests_executed": None,
        "tests_skipped": None,
        "tests_failed": None,
        "tests_errored": None,
    }
    if receipt is None:
        return {
            **base_empty,
            "status": "FAIL",
            "reason": "unknown_test_output" if exit_code == 0 else "nonzero_exit",
        }

    rec_status = receipt.get("status")
    results = receipt.get("results")
    if rec_status == "NOT_RUN":
        reason = "gate_not_run"
        if isinstance(results, list):
            for entry in results:
                if isinstance(entry, dict) and entry.get("reason") == "missing_tool":
                    reason = "missing_tool"
                    break
        return {**base_empty, "status": "NOT_RUN", "reason": reason}

    if not isinstance(results, list) or not results:
        return {
            **base_empty,
            "status": "FAIL",
            "reason": "empty_gate_results" if exit_code == 0 else "nonzero_exit",
        }

    missing_mandatory = receipt.get("missing_mandatory_ids")
    has_missing_mandatory = bool(missing_mandatory) if isinstance(missing_mandatory, list) else (missing_mandatory is not None)
    scope_mismatch = receipt.get("scope_mismatch") is True

    total_disc = 0
    total_exec = 0
    total_skip = 0
    total_fail = 0
    total_err = 0
    any_counted = False
    first_fail_reason = None
    all_entries_pass = True
    any_not_run = False

    for entry in results:
        if not isinstance(entry, dict):
            return {**base_empty, "status": "FAIL", "reason": "invalid_gate_receipt"}
        st = entry.get("status")
        if st != "PASS":
            all_entries_pass = False
            if st == "NOT_RUN":
                any_not_run = True
            if first_fail_reason is None and isinstance(entry.get("reason"), str) and entry["reason"].strip():
                first_fail_reason = entry["reason"].strip()

        present_counts = {}
        for key in ("tests_discovered", "tests_executed", "tests_skipped", "tests_failed", "tests_errored"):
            if key in entry and entry[key] is not None:
                val = entry[key]
                if type(val) is not int or val < 0:
                    return {**base_empty, "status": "FAIL", "reason": "invalid_gate_receipt"}
                present_counts[key] = val
        if "tests_discovered" in present_counts and "tests_executed" in present_counts:
            any_counted = True
            total_disc += present_counts["tests_discovered"]
            total_exec += present_counts["tests_executed"]
            total_skip += present_counts.get("tests_skipped", 0)
            total_fail += present_counts.get("tests_failed", 0)
            total_err += present_counts.get("tests_errored", 0)

    counts_block = (
        {
            "reporter": "harness_verify",
            "partial_skips": total_exec > 0 and total_skip > 0,
            "tests_discovered": total_disc,
            "tests_executed": total_exec,
            "tests_skipped": total_skip,
            "tests_failed": total_fail,
            "tests_errored": total_err,
        }
        if any_counted
        else dict(base_empty)
    )

    if exit_code != 0 or rec_status != "PASS" or not all_entries_pass or has_missing_mandatory or scope_mismatch:
        if first_fail_reason:
            reason = first_fail_reason
        elif has_missing_mandatory:
            reason = "missing_mandatory_checks"
        elif scope_mismatch:
            reason = "scope_mismatch"
        elif any_not_run:
            reason = "partial_verification"
        elif exit_code != 0:
            reason = "nonzero_exit"
        else:
            reason = "gate_failed"
        return {**counts_block, "status": "FAIL", "reason": reason}

    if not require_executed_tests:
        return {**counts_block, "status": "PASS", "reason": None}

    if not any_counted:
        return {**base_empty, "status": "FAIL", "reason": "unknown_test_output"}
    if total_disc == 0:
        return {**counts_block, "status": "FAIL", "reason": "zero_tests_discovered"}
    if total_fail > 0 or total_err > 0:
        return {**counts_block, "status": "FAIL", "reason": "test_failures"}
    if total_exec == 0 and total_skip > 0:
        return {**counts_block, "status": "FAIL", "reason": "all_tests_skipped"}
    if total_exec == 0:
        return {**counts_block, "status": "FAIL", "reason": "zero_tests_executed"}
    if total_skip > 0 and skip_policy == "forbid":
        return {**counts_block, "status": "FAIL", "reason": "skipped_tests_forbidden"}
    return {**counts_block, "status": "PASS", "reason": None}


def run_verification_loop(
    repo_root,
    mode="full",
    modules=None,
    base_ref="main",
    command=None,
    require_executed_tests=_UNSET,
    skip_policy=_UNSET,
    workflow_config=None,
):
    """Run affected-only, full, configured, or .agent-harness/verify.py verification bound to candidate_digest."""
    root = Path(repo_root).resolve(strict=True)
    if mode not in ("affected", "full"):
        raise ValueError(f"Unsupported verification mode: {mode}")

    cfg = validate_workflow_config(workflow_config) if workflow_config is not None else None
    cfg_verif = cfg["verification"] if cfg is not None else {}

    eff_req = cfg_verif.get("require_executed_tests", True) if require_executed_tests is _UNSET else require_executed_tests
    eff_sp = cfg_verif.get("skip_policy", "forbid") if skip_policy is _UNSET else skip_policy

    if eff_sp not in SKIP_POLICIES:
        raise ValueError(f"Unsupported skip_policy: {eff_sp}")
    if type(eff_req) is not bool:
        raise ValueError("require_executed_tests must be a boolean.")

    mod_list = list(modules) if modules else []
    is_harness_verify = False

    if command is not None:
        if mod_list:
            raise ValueError("command cannot be combined with modules.")
        if (
            not isinstance(command, (list, tuple))
            or not command
            or not all(isinstance(arg, str) and arg and "\0" not in arg for arg in command)
        ):
            raise ValueError("command must be a non-empty sequence of non-empty strings.")
        cmd = [sys.executable if arg == "{python}" else arg for arg in command]
    elif mod_list:
        if not eff_req:
            raise ValueError("require_executed_tests=False (--build-only) requires an explicit, configured, or harness gate command.")
        if mode == "affected":
            cmd = [sys.executable, "-m", "unittest", *mod_list, "-v"]
        else:
            cmd = [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v"]
    elif mode == "affected":
        aff_cmd = cfg_verif.get("affected_command")
        if aff_cmd is not None:
            cmd = resolve_verification_argv(aff_cmd)
        else:
            raise ValueError(
                "affected mode requires at least one test module, --command, or verification.affected_command in config."
            )
    else:
        full_cmd = cfg_verif.get("command")
        if full_cmd is not None:
            cmd = resolve_verification_argv(full_cmd)
        else:
            harness_verify = _resolve_harness_verify_path(root)
            if harness_verify is not None:
                cmd = [sys.executable, "-X", "utf8", str(harness_verify)]
                is_harness_verify = True
            else:
                if not eff_req:
                    raise ValueError(
                        "require_executed_tests=False (--build-only) requires an explicit, configured, or harness gate command."
                    )
                cmd = [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v"]

    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(root),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            encoding="utf-8",
            errors="replace",
            stdin=subprocess.DEVNULL,
        )
    except OSError as exc:
        snap = collect_git_snapshot(root, base_ref=base_ref)
        candidate_digest = compute_snapshot_candidate_digest(snap)
        return {
            "mode": mode,
            "status": "NOT_RUN",
            "reason": "missing_tool",
            "error": type(exc).__name__,
            "tool": Path(cmd[0]).name,
            "exit_code": None,
            "command": cmd,
            "require_executed_tests": eff_req,
            "skip_policy": eff_sp,
            "reporter": None,
            "partial_skips": False,
            "tests_discovered": None,
            "tests_executed": None,
            "tests_skipped": None,
            "tests_failed": None,
            "tests_errored": None,
            "base_sha": snap["base_sha"],
            "head_sha": snap["head_sha"],
            "working_tree_dirty": snap["working_tree_dirty"],
            "candidate_tree_digest": snap["candidate_tree_digest"],
            "candidate_digest": candidate_digest,
        }

    if is_harness_verify or _try_parse_harness_receipt(proc.stdout) is not None:
        ev = _evaluate_harness_verify_receipt(
            proc.returncode,
            proc.stdout,
            require_executed_tests=eff_req,
            skip_policy=eff_sp,
        )
    else:
        combined = _combine_streams(proc.stdout, proc.stderr)
        ev = evaluate_command_test_result(
            proc.returncode,
            combined,
            skip_policy=eff_sp,
            require_executed_tests=eff_req,
        )
    snap = collect_git_snapshot(root, base_ref=base_ref)
    candidate_digest = compute_snapshot_candidate_digest(snap)
    return {
        "mode": mode,
        "status": ev["status"],
        "reason": ev.get("reason"),
        "exit_code": proc.returncode,
        "command": cmd,
        "require_executed_tests": eff_req,
        "skip_policy": eff_sp,
        "reporter": ev.get("reporter"),
        "partial_skips": ev.get("partial_skips", False),
        "tests_discovered": ev.get("tests_discovered"),
        "tests_executed": ev.get("tests_executed"),
        "tests_skipped": ev.get("tests_skipped"),
        "tests_failed": ev.get("tests_failed"),
        "tests_errored": ev.get("tests_errored"),
        "base_sha": snap["base_sha"],
        "head_sha": snap["head_sha"],
        "working_tree_dirty": snap["working_tree_dirty"],
        "candidate_tree_digest": snap["candidate_tree_digest"],
        "candidate_digest": candidate_digest,
    }
