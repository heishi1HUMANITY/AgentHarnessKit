"""Run the reviewed local checks. Print one receipt to stdout, progress to stderr."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import uuid
import xml.etree.ElementTree as ET

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent


def unique_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate JSON field in JSON config")
    return fields


def load_checks(raw):
    data = json.loads(raw, object_pairs_hook=unique_fields)
    if not isinstance(data, dict) or not {"version", "checks"}.issubset(data.keys()):
        raise ValueError("expected version and checks")
    version = data["version"]
    if type(version) is not int or version not in (1, 2):
        raise ValueError("expected version 1 or 2")
    if version == 1 and set(data.keys()) != {"version", "checks"}:
        raise ValueError("v1 checks.json allows only version and checks")
    if version == 2 and not set(data.keys()).issubset({"version", "scope", "checks"}):
        raise ValueError("unexpected top-level field in v2 checks.json")
    scope = data.get("scope")
    if scope is not None and not isinstance(scope, str):
        raise ValueError("scope must be a string or null")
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
    return scope, checks


def load_policy(raw):
    data = json.loads(raw, object_pairs_hook=unique_fields)
    if not isinstance(data, dict) or data.get("version") != 1 or not isinstance(data.get("mandatory_ids"), list):
        raise ValueError("invalid policy JSON")
    if not all(isinstance(i, str) and i.strip() for i in data["mandatory_ids"]):
        raise ValueError("policy mandatory_ids must be non-empty strings")
    default_sp = data.get("default_skip_policy", "forbid")
    if default_sp not in ("forbid", "allow_partial"):
        raise ValueError("policy default_skip_policy must be 'forbid' or 'allow_partial'")
    return data


def git_info():
    head = None
    dirty = None
    try:
        r_head = subprocess.run(["git", "rev-parse", "--verify", "HEAD"], cwd=ROOT,
                                capture_output=True, text=True, errors="replace", timeout=5)
        if r_head.returncode == 0:
            head = r_head.stdout.strip()
            r_st = subprocess.run(["git", "status", "--porcelain"], cwd=ROOT,
                                  capture_output=True, text=True, errors="replace", timeout=5)
            if r_st.returncode == 0:
                dirty = bool(r_st.stdout.strip())
    except (OSError, subprocess.TimeoutExpired):
        pass
    return head, dirty


def input_snapshot_digest(config_bytes):
    hasher = hashlib.sha256()
    hasher.update(hashlib.sha256(config_bytes).digest())
    for item in sorted(ROOT.iterdir(), key=lambda p: p.name):
        if item.is_file() and not item.is_symlink():
            hasher.update(item.name.encode("utf-8"))
            try:
                hasher.update(hashlib.sha256(item.read_bytes()).digest())
            except OSError:
                pass
    return hasher.hexdigest()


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
    if os.name == "nt":
        if argv[0] in ("npm", "pnpm", "yarn", "mvnw", "gradlew", "composer"):
            argv[0] += ".cmd" if argv[0] not in ("gradlew", "composer") else ".bat"
        if argv[0].replace("\\", "/").startswith("vendor/bin/"):
            bat_candidate = ROOT / (argv[0] + ".bat")
            argv[0] = str(bat_candidate if bat_candidate.is_file() else (ROOT / argv[0]))
    else:
        if argv[0].replace("\\", "/").startswith("vendor/bin/"):
            argv[0] = str(ROOT / argv[0])
    if argv[0] in ("gradlew", "gradlew.bat", "mvnw", "mvnw.cmd"):
        argv[0] = str(ROOT / argv[0])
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
    parser.add_argument("--policy", type=Path, help="Optional independent policy JSON path")
    args = parser.parse_args(cli_args)

    head, dirty = git_info()
    report = {
        "run": str(uuid.uuid4()),
        "head": head,
        "dirty": dirty,
        "input_snapshot_sha256": hashlib.sha256(b"").hexdigest(),
        "config_sha256": None,
        "policy_sha256": None,
        "status": "NOT_RUN",
        "results": [],
        "missing_mandatory_ids": [],
        "scope_mismatch": False,
    }
    raw = b""
    policy_raw = None
    policy = None
    try:
        raw = (HERE / "checks.json").read_bytes()
        report["config_sha256"] = hashlib.sha256(raw).hexdigest()
        report["input_snapshot_sha256"] = input_snapshot_digest(raw)
        scope, checks = load_checks(raw)
        if not checks:
            raise ValueError("no checks configured")
        if args.policy:
            policy_raw = args.policy.read_bytes()
            report["policy_sha256"] = hashlib.sha256(policy_raw).hexdigest()
            policy = load_policy(policy_raw)
    except (OSError, ValueError) as error:
        print(error, file=sys.stderr)
        report["reason"] = "missing, empty or invalid checks.json or policy"
        print(json.dumps(report))
        return 2

    default_skip_policy = policy.get("default_skip_policy", "forbid") if policy else "forbid"
    for check in checks:
        key = check["id"]
        kind = check.get("kind", "command")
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
                raw_sp = check.get("skip_policy")
                sp = default_skip_policy if raw_sp is None else raw_sp
                ev = _evaluate_command_test_result(
                    proc.returncode,
                    combined_output,
                    skip_policy=sp,
                    require_executed_tests=True,
                )
                row = {"id": key, "kind": kind, "exit": proc.returncode, **ev}
            elif proc.returncode != 0:
                row = {"id": key, "kind": kind, "status": "FAIL", "exit": proc.returncode}
            elif kind == "junit":
                raw_sp = check.get("skip_policy")
                sp = default_skip_policy if raw_sp is None else raw_sp
                j_res = _inspect_junit(report_path, pre_sig, sp)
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
        passed_ids = {r["id"] for r in report["results"] if r["status"] == "PASS"}
        report["missing_mandatory_ids"] = sorted(set(policy["mandatory_ids"]) - passed_ids)
        exp_scope = policy.get("expected_scope")
        if exp_scope is not None and scope != exp_scope:
            report["scope_mismatch"] = True

    outcomes = {r["status"] for r in report["results"]}
    try:
        stable = (HERE / "checks.json").read_bytes() == raw
        if args.policy and policy_raw is not None:
            stable = stable and (args.policy.read_bytes() == policy_raw)
    except OSError:
        stable = False
    if not stable:
        report["reason"] = "checks.json or policy changed or became unavailable during the run"

    if "FAIL" in outcomes or report["scope_mismatch"]:
        report["status"] = "FAIL"
    elif "NOT_RUN" in outcomes or not stable or report["missing_mandatory_ids"]:
        report["status"] = "PARTIAL"
    else:
        report["status"] = "PASS"
    print(json.dumps(report, indent=2))
    return {"PASS": 0, "FAIL": 1, "PARTIAL": 2}[report["status"]]


if __name__ == "__main__":
    sys.exit(main())
