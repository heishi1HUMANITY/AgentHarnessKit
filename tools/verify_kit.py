"""Single local and CI verification entry point for AgentHarnessKit (stdlib only)."""
from __future__ import annotations

import argparse
import ast
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
import zipfile

KIT = Path(__file__).resolve().parents[1]
if str(KIT) not in sys.path:
    sys.path.insert(0, str(KIT))

from tools.installer import (  # noqa: E402
    extract_markdown_code_snippets,
    parse_python_invocation,
    split_shell_commands,
)

EXPECTED_ARCHIVE_FILES = (
    "AGENTS.md",
    "README.md",
    "tools/kit.py",
    "tools/verify_kit.py",
    "templates/verify.py",
)
FULL_CHECKS = (
    "unit-tests",
    "skills-and-links",
    "cli-examples",
    "schemas",
    "stdlib-only",
    "demo",
    "clean-archive",
)
FAST_CHECKS = (
    "unit-tests",
    "skills-and-links",
    "cli-examples",
    "schemas",
    "stdlib-only",
)
EXCLUDED_ARCHIVE_PARTS = frozenset({".git", "__pycache__", ".venv", "dist", ".pytest_cache"})


def _git_revision(root):
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "--verify", "HEAD"],
            cwd=str(root),
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
        )
        if proc.returncode == 0:
            return proc.stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        pass
    return None


def _run_unit_tests(root, modules=None):
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if modules:
        cmd = [sys.executable, "-m", "unittest", *modules, "-v"]
    else:
        cmd = [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v"]
    proc = subprocess.run(
        cmd,
        cwd=str(root),
        env=env,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
    )
    combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
    ran_matches = list(re.finditer(r"^Ran (\d+) tests? in ", combined, re.MULTILINE))
    if ran_matches:
        last_ran = ran_matches[-1]
        tests_run = int(last_ran.group(1))
        tail = combined[last_ran.end():]
    else:
        tests_run = 0
        tail = combined
    skip_match = re.search(r"skipped=(\d+)", tail)
    tests_skipped = int(skip_match.group(1)) if skip_match else 0
    fail_match = re.search(r"failures=(\d+)", tail)
    err_match = re.search(r"errors=(\d+)", tail)
    tests_failed = (int(fail_match.group(1)) if fail_match else 0) + (int(err_match.group(1)) if err_match else 0)

    reasons = []
    if proc.returncode != 0:
        print(combined, file=sys.stderr, flush=True)
        reasons.append(f"unittest_exit_{proc.returncode}")
    if tests_run == 0:
        reasons.append("empty_test_discovery")
    if tests_skipped > 0:
        reasons.append(f"unreviewed_skipped_tests:{tests_skipped}")

    return {
        "id": "unit-tests",
        "status": "PASS" if not reasons else "FAIL",
        "command": cmd,
        "discovery_mode": "filtered" if modules else "full",
        "modules": list(modules) if modules else [],
        "tests_run": tests_run,
        "tests_failed": tests_failed,
        "tests_skipped": tests_skipped,
        "reasons": reasons,
    }


def _check_skills_and_links(root):
    errors = []
    agents_path = root / "AGENTS.md"
    if not agents_path.is_file():
        return {"id": "skills-and-links", "status": "FAIL", "errors": ["Missing AGENTS.md"]}
    index_text = agents_path.read_text(encoding="utf-8")

    # Disk -> AGENTS.md
    disk_skills = sorted((root / "skills").glob("*/SKILL.md"))
    if not disk_skills:
        errors.append("No skills found under skills/*/SKILL.md")
    for skill in disk_skills:
        rel = skill.relative_to(root).as_posix()
        if rel not in index_text:
            errors.append(f"Skill missing from AGENTS.md: {rel}")
        text = skill.read_text(encoding="utf-8")
        if f"name: {skill.parent.name}" not in text:
            errors.append(f"Skill frontmatter name mismatch in {rel}")

    # AGENTS.md -> Disk
    for linked in re.findall(r"\]\((skills/[^)]+/SKILL\.md)\)", index_text):
        if not (root / linked).is_file():
            errors.append(f"AGENTS.md references missing skill: {linked}")

    # Relative markdown links across all *.md
    for doc in sorted(root.rglob("*.md")):
        if any(part in EXCLUDED_ARCHIVE_PARTS for part in doc.parts):
            continue
        for link in re.findall(r"\]\(([^)]+)\)", doc.read_text(encoding="utf-8")):
            if "://" in link or link.startswith("#"):
                continue
            target = (doc.parent / link.partition("#")[0]).resolve()
            if not target.is_relative_to(root) or not target.exists():
                errors.append(f"Broken link in {doc.relative_to(root).as_posix()}: {link}")

    return {"id": "skills-and-links", "status": "PASS" if not errors else "FAIL", "errors": errors}


def _cli_example_doc_paths(root):
    docs = []
    for name in ("README.md", "AGENTS.md"):
        cand = root / name
        if cand.is_file():
            docs.append(cand)
    for folder, pattern in (("docs", "*.md"), ("patterns", "*.md"), ("skills", "*/SKILL.md")):
        base = root / folder
        if base.is_dir():
            for path in sorted(base.glob(pattern)):
                if path.is_file() and not any(part in EXCLUDED_ARCHIVE_PARTS for part in path.relative_to(root).parts):
                    docs.append(path)
    return docs


def _check_cli_examples(root):
    from tools.kit import validate_cli_invocation as validate_kit_cli
    from tools.ticket_flow import validate_cli_invocation as validate_ticket_flow_cli

    errors = []
    checked_commands = 0
    for doc in _cli_example_doc_paths(root):
        rel = doc.relative_to(root).as_posix()
        try:
            text = doc.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            errors.append(f"{rel}: unreadable Markdown ({exc})")
            continue
        for lineno, snippet, _kind in extract_markdown_code_snippets(text):
            try:
                commands = split_shell_commands(snippet)
            except ValueError as exc:
                if re.search(r"(?:^|[/\\\"\s])(?:kit|ticket_flow)\.py\b", snippet):
                    errors.append(f"{rel}:{lineno}: malformed CLI quoting ({exc}): {snippet}")
                continue
            for cmd in commands:
                inv = parse_python_invocation(cmd)
                if inv is None:
                    continue
                mode, target_ref, argv = inv
                cli_name = None
                if mode == "script":
                    base = PurePosixPath(target_ref.replace("\\", "/")).name
                    if base == "kit.py":
                        cli_name = "kit.py"
                    elif base == "ticket_flow.py":
                        cli_name = "ticket_flow.py"
                elif mode == "module":
                    if target_ref == "tools.kit":
                        cli_name = "kit.py"
                    elif target_ref == "tools.ticket_flow":
                        cli_name = "ticket_flow.py"
                if cli_name is None:
                    continue
                checked_commands += 1
                res = validate_kit_cli(argv) if cli_name == "kit.py" else validate_ticket_flow_cli(argv)
                if not res["valid"]:
                    detail = "; ".join(res["errors"])
                    errors.append(f"{rel}:{lineno}: invalid {cli_name} invocation ({detail}): {snippet}")

    if checked_commands == 0:
        errors.append("No kit.py or ticket_flow.py CLI examples found in scoped documentation")
    return {
        "id": "cli-examples",
        "status": "PASS" if not errors else "FAIL",
        "checked_commands": checked_commands,
        "errors": errors,
    }


def _check_schemas(root):
    errors = []
    schemas = sorted((root / "schemas").glob("*.json"))
    if not schemas:
        return {"id": "schemas", "status": "FAIL", "errors": ["No schema files found"]}
    for path in schemas:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            for req in ("$schema", "title", "type"):
                if req not in data:
                    errors.append(f"{path.name} missing '{req}'")
        except (OSError, ValueError) as exc:
            errors.append(f"{path.name} invalid JSON: {exc}")
    return {"id": "schemas", "status": "PASS" if not errors else "FAIL", "errors": errors}


def _check_stdlib_only(root):
    errors = []
    stdlib = set(sys.stdlib_module_names) | {"__future__", "tools"}
    targets = sorted((root / "tools").glob("*.py"))
    tpl_dir = root / "templates"
    if tpl_dir.is_dir():
        targets.extend(sorted(tpl_dir.glob("*.py")))
    if not targets:
        return {"id": "stdlib-only", "status": "FAIL", "errors": ["No Python tool files found"]}

    for py_file in targets:
        try:
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        except SyntaxError as exc:
            errors.append(f"{py_file.name} syntax error: {exc}")
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".", 1)[0]
                    if top not in stdlib:
                        errors.append(f"{py_file.name}: non-stdlib import '{alias.name}'")
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                top = node.module.split(".", 1)[0]
                if top not in stdlib:
                    errors.append(f"{py_file.name}: non-stdlib import '{node.module}'")

    return {"id": "stdlib-only", "status": "PASS" if not errors else "FAIL", "errors": errors}


def _check_demo(root):
    demo = root / "examples/demo.py"
    if not demo.is_file():
        return {"id": "demo", "status": "FAIL", "errors": ["Missing examples/demo.py"]}
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    proc = subprocess.run(
        [sys.executable, "-X", "utf8", str(demo)],
        cwd=str(root),
        env=env,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    if proc.returncode != 0 or "ui -> shared -> accounting" not in (proc.stderr or ""):
        return {"id": "demo", "status": "FAIL", "errors": [f"demo failed (exit {proc.returncode})"]}
    return {"id": "demo", "status": "PASS", "errors": []}


def _check_clean_archive(root):
    errors = []
    with TemporaryDirectory(prefix="kit-arch-") as tmp:
        archive_path = Path(tmp) / "kit.zip"
        included = []
        with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for item in sorted(root.rglob("*")):
                if not item.is_file():
                    continue
                rel = item.relative_to(root)
                if any(part in EXCLUDED_ARCHIVE_PARTS for part in rel.parts):
                    continue
                if rel.suffix == ".pyc":
                    continue
                posix = rel.as_posix()
                zf.write(item, posix)
                included.append(posix)
        for req in EXPECTED_ARCHIVE_FILES:
            if req not in included:
                errors.append(f"Archive missing required file: {req}")
        for entry in included:
            if "__pycache__" in entry or entry.endswith(".pyc"):
                errors.append(f"Archive contains machine artifact: {entry}")
    return {"id": "clean-archive", "status": "PASS" if not errors else "FAIL", "errors": errors}


def _normalize_modules(modules):
    if modules is None:
        return []
    if isinstance(modules, (bytes, bytearray)):
        raise ValueError("modules must be an iterable of non-empty module name strings")
    if isinstance(modules, str):
        raw = [modules]
    else:
        try:
            raw = list(modules)
        except TypeError as exc:
            raise ValueError("modules must be an iterable of non-empty module name strings") from exc
    normalized = []
    for item in raw:
        if not isinstance(item, str) or not item.strip():
            raise ValueError("modules entries must be non-empty module name strings")
        normalized.append(item.strip())
    return normalized


def _normalize_required_checks(required_checks):
    if isinstance(required_checks, (str, bytes, bytearray)):
        raise ValueError("required_checks must be an iterable of non-empty check ID strings")
    try:
        raw = list(required_checks)
    except TypeError as exc:
        raise ValueError("required_checks must be an iterable of non-empty check ID strings") from exc
    normalized = []
    for item in raw:
        if not isinstance(item, str) or not item.strip():
            raise ValueError("required_checks entries must be non-empty check ID strings")
        normalized.append(item.strip())
    return list(dict.fromkeys(normalized))


def verify_kit(repo_root=None, mode="full", modules=None, required_checks=None):
    """Run kit verification checks and return a structured PASS/FAIL/PARTIAL receipt."""
    root = Path(repo_root or KIT).resolve(strict=True)
    if mode not in ("full", "fast"):
        raise ValueError(f"Unsupported mode: {mode}")

    normalized_modules = _normalize_modules(modules)
    if mode == "full" and normalized_modules:
        raise ValueError("modules filter cannot be used with mode='full'; use mode='fast' for focused runs")

    if required_checks is not None:
        expected = _normalize_required_checks(required_checks)
    else:
        expected = list(FULL_CHECKS if mode == "full" else FAST_CHECKS)

    missing_evidence = []
    if mode == "full":
        for cid in FULL_CHECKS:
            if cid not in expected:
                missing_evidence.append(f"omitted_full_check:{cid}")
    elif not expected:
        missing_evidence.append("no_checks_requested")

    results = []
    runners = {
        "unit-tests": lambda: _run_unit_tests(root, modules=normalized_modules or None),
        "skills-and-links": lambda: _check_skills_and_links(root),
        "cli-examples": lambda: _check_cli_examples(root),
        "schemas": lambda: _check_schemas(root),
        "stdlib-only": lambda: _check_stdlib_only(root),
        "demo": lambda: _check_demo(root),
        "clean-archive": lambda: _check_clean_archive(root),
    }

    tests_run = 0
    tests_failed = 0
    tests_skipped = 0

    for check_id in expected:
        if check_id not in runners:
            missing_evidence.append(f"unknown_required_check:{check_id}")
            results.append({"id": check_id, "status": "NOT_RUN", "errors": ["Unknown check ID"]})
            continue
        print(f"[verify_kit] {check_id}", file=sys.stderr, flush=True)
        res = runners[check_id]()
        results.append(res)
        if check_id == "unit-tests":
            tests_run = res["tests_run"]
            tests_failed = res["tests_failed"]
            tests_skipped = res["tests_skipped"]
            if tests_run == 0:
                missing_evidence.append("empty_test_discovery")

    if mode == "full":
        by_id = {r["id"]: r for r in results}
        unit_res = by_id.get("unit-tests")
        if unit_res is not None and unit_res.get("discovery_mode") != "full":
            missing_evidence.append("filtered_unit_tests_in_full_mode")
        for cid in FULL_CHECKS:
            if cid not in by_id and f"omitted_full_check:{cid}" not in missing_evidence:
                missing_evidence.append(f"omitted_full_check:{cid}")

    statuses = {r["status"] for r in results}
    if "FAIL" in statuses:
        overall = "FAIL"
    elif "NOT_RUN" in statuses or missing_evidence:
        overall = "PARTIAL"
    else:
        overall = "PASS"

    return {
        "version": 1,
        "mode": mode,
        "discovery_mode": "filtered" if normalized_modules else "full",
        "revision": _git_revision(root),
        "status": overall,
        "tests_run": tests_run,
        "tests_failed": tests_failed,
        "tests_skipped": tests_skipped,
        "checks": results,
        "missing_evidence": missing_evidence,
    }


def build_parser():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("full", "fast"), default="full")
    parser.add_argument("--module", action="append", default=[], help="Focused unittest module(s) for fast mode")
    parser.add_argument("--repo-root", type=Path, default=KIT)
    parser.add_argument("--out", type=Path)
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if any(not isinstance(m, str) or not m.strip() for m in args.module):
        parser.error("--module must be a non-empty module name")
    if args.mode == "full" and args.module:
        parser.error("--module is only supported with --mode fast; --mode full requires full test discovery")

    receipt = verify_kit(
        repo_root=args.repo_root,
        mode=args.mode,
        modules=args.module or None,
    )
    rendered = json.dumps(receipt, indent=2, ensure_ascii=False)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    return {"PASS": 0, "FAIL": 1, "PARTIAL": 2}[receipt["status"]]


if __name__ == "__main__":
    sys.exit(main())
