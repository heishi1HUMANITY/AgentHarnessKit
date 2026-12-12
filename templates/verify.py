"""Run the reviewed local checks. Print one receipt to stdout, progress to stderr."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import uuid

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent


def unique_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate JSON field in checks.json")
    return fields


def load_checks(raw):
    data = json.loads(raw, object_pairs_hook=unique_fields)
    if (not isinstance(data, dict) or set(data) != {"version", "checks"}
            or type(data["version"]) is not int or data["version"] != 1):
        raise ValueError("expected version 1 and checks")
    checks = data["checks"]
    if not isinstance(checks, list):
        raise ValueError("expected an array of checks")
    seen = set()
    for check in checks:
        if not isinstance(check, dict) or set(check) != {"id", "argv"}:
            raise ValueError("use only id and argv for each required check")
        key, argv = check["id"], check["argv"]
        if not isinstance(key, str) or not key.strip() or key in seen:
            raise ValueError("check IDs must be unique nonempty strings")
        seen.add(key)
        if not isinstance(argv, list) or not argv or not all(
            isinstance(s, str) and s and "\0" not in s for s in argv
        ):
            raise ValueError("expected a nonempty argument list")
    return checks


def revision():
    try:
        result = subprocess.run(["git", "rev-parse", "--verify", "HEAD"], cwd=ROOT,
                                capture_output=True, text=True, errors="replace", timeout=5)
        if result.returncode == 0:
            return result.stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        pass
    return None


def main():
    report = {"run": str(uuid.uuid4()), "head": revision(), "status": "NOT_RUN", "results": []}
    try:
        raw = (HERE / "checks.json").read_bytes()
        report["config_sha256"] = hashlib.sha256(raw).hexdigest()
        checks = load_checks(raw)
        if not checks:
            raise ValueError("no checks configured")
    except (OSError, ValueError) as error:
        print(error, file=sys.stderr)
        report["reason"] = "missing, empty or invalid checks.json"
        print(json.dumps(report))
        return 2

    for check in checks:
        key = check["id"]
        print(f"[verify] {key}", file=sys.stderr, flush=True)
        argv = check["argv"].copy()
        if argv[0] == "{python}":
            argv[0] = sys.executable
        if os.name == "nt" and argv[0] in ("npm", "pnpm", "yarn", "mvnw", "gradlew"):
            argv[0] += ".cmd" if argv[0] != "gradlew" else ".bat"
        if argv[0] in ("gradlew", "gradlew.bat", "mvnw", "mvnw.cmd"):
            argv[0] = str(ROOT / argv[0])
        try:
            proc = subprocess.run(argv, cwd=ROOT, stdout=sys.stderr, stdin=subprocess.DEVNULL)
            row = {"id": key, "status": "PASS" if proc.returncode == 0 else "FAIL",
                   "exit": proc.returncode}
        except OSError as error:
            reason = type(error).__name__
            tool = Path(argv[0]).name
            print(f"[verify] {key}: cannot start {tool} ({reason})", file=sys.stderr)
            row = {"id": key, "status": "NOT_RUN", "reason": reason, "tool": tool}
        report["results"].append(row)

    outcomes = {r["status"] for r in report["results"]}
    try:
        stable = (HERE / "checks.json").read_bytes() == raw
    except OSError:
        stable = False
    if not stable:
        report["reason"] = "checks.json changed or became unavailable during the run"
    if "FAIL" in outcomes:
        report["status"] = "FAIL"
    elif "NOT_RUN" in outcomes or not stable:
        report["status"] = "PARTIAL"
    else:
        report["status"] = "PASS"
    print(json.dumps(report, indent=2))
    return {"PASS": 0, "FAIL": 1, "PARTIAL": 2}[report["status"]]


if __name__ == "__main__":
    sys.exit(main())
