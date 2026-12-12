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
        sp = check.get("skip_policy")
        if sp is not None and sp not in ("forbid", "allow_partial"):
            raise ValueError("skip_policy must be 'forbid' or 'allow_partial'")
        ret_flag = check.get("require_executed_tests")
        if ret_flag is not None and type(ret_flag) is not bool:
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
    }
    if duplicate_cases:
        return {**counts, "status": "FAIL", "reason": "duplicate_test_cases"}
    if discovered == 0:
        return {**counts, "status": "FAIL", "reason": "zero_tests_discovered"}
    if executed == 0:
        return {**counts, "status": "FAIL", "reason": "all_tests_skipped"}
    if failed + errored > 0:
        return {**counts, "status": "FAIL", "reason": "test_failures"}
    if skipped > 0 and skip_policy == "forbid":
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


_EMPTY_TEST_RE = re.compile(
    r"(Ran 0 tests?|NO TESTS RAN|collected 0 items|\b0 passing\b|# tests 0\b|"
    r"running 0 tests|Total tests:\s*0|\[no test files\]|\b0 passed\b|"
    r"Tests run:\s*0\b)",
    re.IGNORECASE,
)
_POSITIVE_TEST_RE = re.compile(
    r"(Ran [1-9]\d* tests?|\b[1-9]\d* passing\b|# pass [1-9]\d*|"
    r"\b[1-9]\d* passed\b|test result: ok\.\s*[1-9]\d* passed|"
    r"Tests run:\s*[1-9]\d*|Passed:\s*[1-9]\d*|^ok\s+\S+)",
    re.IGNORECASE | re.MULTILINE,
)


def _has_executed_tests(output):
    if not output or _EMPTY_TEST_RE.search(output):
        return False
    return bool(_POSITIVE_TEST_RE.search(output))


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
            if require_tests:
                proc = subprocess.run(
                    argv,
                    cwd=ROOT,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    stdin=subprocess.DEVNULL,
                )
                if proc.stdout:
                    sys.stderr.write(proc.stdout)
                    sys.stderr.flush()
            else:
                proc = subprocess.run(argv, cwd=ROOT, stdout=sys.stderr, stdin=subprocess.DEVNULL)
            if proc.returncode != 0:
                row = {"id": key, "kind": kind, "status": "FAIL", "exit": proc.returncode}
                if require_tests and _EMPTY_TEST_RE.search(proc.stdout or ""):
                    row["reason"] = "zero_tests_executed"
            elif kind == "junit":
                sp = check.get("skip_policy", default_skip_policy)
                j_res = _inspect_junit(report_path, pre_sig, sp)
                row = {"id": key, "kind": kind, "exit": proc.returncode, **j_res}
            elif require_tests and not _has_executed_tests(proc.stdout):
                row = {
                    "id": key,
                    "kind": kind,
                    "status": "FAIL",
                    "exit": proc.returncode,
                    "reason": "zero_tests_executed",
                }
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
