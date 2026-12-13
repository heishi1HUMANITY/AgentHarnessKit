"""Evidence-aware cross-stack discovery for Node, Python, Rust, JVM, .NET, and Go."""
from __future__ import annotations

import json
from pathlib import Path
import shutil

from tools.ci_integration import inspect_existing_ci

NATIVE_EVIDENCE_CONTRACT = {
    "required_when": "Target runtime cannot install Python",
    "schema": "schemas/verify-receipt.schema.json",
    "required_fields": [
        "run",
        "status",
        "config_sha256",
        "input_snapshot_sha256",
        "results",
    ],
    "exit_codes": {"PASS": 0, "FAIL": 1, "NOT_RUN_OR_PARTIAL": 2},
    "note": "Native runner must emit JSON matching verify-receipt.schema.json on stdout and fail closed on 0 executed tests.",
}


def _node_package_manager(dir_names):
    locks = [lf for lf in ("pnpm-lock.yaml", "yarn.lock", "package-lock.json", "bun.lock", "bun.lockb") if lf in dir_names]
    if "pnpm-lock.yaml" in locks:
        return "pnpm", "pnpm-lock.yaml", locks
    if "yarn.lock" in locks:
        return "yarn", "yarn.lock", locks
    if "bun.lock" in locks or "bun.lockb" in locks:
        return "bun", ("bun.lock" if "bun.lock" in locks else "bun.lockb"), locks
    if "package-lock.json" in locks:
        return "npm", "package-lock.json", locks
    return "npm", None, locks


def _discover_dir(base_dir, workspace_rel="."):
    names = {p.name for p in base_dir.iterdir()} if base_dir.is_dir() else set()
    candidates = []
    ambiguities = []
    missing = []
    detected = []

    def add_cand(cid, stack, kind, argv, *, wrapper=None, lockfile=None, detector="", tools=(), tier="detected_only"):
        candidates.append({
            "id": cid,
            "stack": stack,
            "kind": kind,
            "argv": argv,
            "workspace_root": workspace_rel,
            "wrapper_used": wrapper,
            "lockfile": lockfile,
            "empty_test_detector": detector,
            "requires_tools": list(tools),
            "support_tier": tier,
        })
        for t in tools:
            if t != "{python}" and shutil.which(t) is None:
                entry = f"{t} (required for {cid} in {workspace_rel})"
                if entry not in missing:
                    missing.append(entry)

    prefix = "" if workspace_rel == "." else f"{workspace_rel}-"

    # Node
    if "package.json" in names:
        detected.append("Node")
        mgr, lockfile, locks = _node_package_manager(names)
        if len(locks) > 1:
            ambiguities.append(f"Multiple Node lockfiles in {workspace_rel}: {', '.join(locks)}")
        try:
            pkg = json.loads((base_dir / "package.json").read_text(encoding="utf-8", errors="replace"))
        except ValueError:
            pkg = {}
            ambiguities.append(f"Invalid package.json in {workspace_rel}")
        scripts = pkg.get("scripts") if isinstance(pkg, dict) else {}
        if isinstance(scripts, dict):
            if "build" in scripts:
                add_cand(
                    f"{prefix}node-build",
                    "Node",
                    "build",
                    [mgr, "run", "build"],
                    lockfile=lockfile,
                    detector="build_exit_code_only",
                    tools=(mgr,),
                    tier="locally_exercised",
                )
            if "test" in scripts:
                add_cand(
                    f"{prefix}node-test",
                    "Node",
                    "unit",
                    [mgr, "run", "test"],
                    lockfile=lockfile,
                    detector="require_executed_tests: parse Node spec/TAP summary blocks (or JUnit XML); reject zero/all-skipped/unknown output",
                    tools=(mgr,),
                    tier="ci_verified",
                )
        if isinstance(pkg, dict) and pkg.get("workspaces"):
            ambiguities.append(f"Node workspaces declared in {workspace_rel}; verify per-workspace scope.")

    # Python
    if names.intersection({"pyproject.toml", "requirements.txt", "setup.cfg", "pytest.ini"}):
        detected.append("Python")
        py_lock = next((lf for lf in ("uv.lock", "poetry.lock") if lf in names), None)
        if "tests" in names or "pytest.ini" in names:
            add_cand(
                f"{prefix}python-unittest",
                "Python",
                "unit",
                ["{python}", "-m", "unittest", "discover", "-s", "tests"],
                lockfile=py_lock,
                detector="require_executed_tests: reject Ran 0 tests / NO TESTS RAN",
                tools=("{python}",),
                tier="ci_verified",
            )
            add_cand(
                f"{prefix}pytest",
                "Python",
                "unit",
                ["{python}", "-m", "pytest"],
                lockfile=py_lock,
                detector="require_executed_tests: reject collected 0 items / 0 passed",
                tools=("{python}",),
                tier="locally_exercised",
            )
            ambiguities.append(f"Confirm Python test runner (unittest vs pytest) in {workspace_rel}.")

    # Rust
    if "Cargo.toml" in names:
        detected.append("Rust")
        lockfile = "Cargo.lock" if "Cargo.lock" in names else None
        cargo_txt = (base_dir / "Cargo.toml").read_text(encoding="utf-8", errors="replace")
        is_ws = "[workspace]" in cargo_txt
        test_argv = ["cargo", "test", "--workspace"] if is_ws else ["cargo", "test"]
        build_argv = ["cargo", "build", "--workspace"] if is_ws else ["cargo", "build"]
        if lockfile:
            test_argv.append("--locked")
            build_argv.append("--locked")
        add_cand(
            f"{prefix}rust-build",
            "Rust",
            "build",
            build_argv,
            lockfile=lockfile,
            detector="build_exit_code_only",
            tools=("cargo",),
            tier="locally_exercised",
        )
        add_cand(
            f"{prefix}rust-test",
            "Rust",
            "unit",
            test_argv,
            lockfile=lockfile,
            detector="require_executed_tests: reject running 0 tests",
            tools=("cargo",),
            tier="locally_exercised",
        )

    # Go
    if "go.mod" in names:
        detected.append("Go")
        lockfile = "go.sum" if "go.sum" in names else None
        add_cand(
            f"{prefix}go-build",
            "Go",
            "build",
            ["go", "build", "./..."],
            lockfile=lockfile,
            detector="build_exit_code_only",
            tools=("go",),
            tier="locally_exercised",
        )
        add_cand(
            f"{prefix}go-test",
            "Go",
            "unit",
            ["go", "test", "./..."],
            lockfile=lockfile,
            detector="require_executed_tests: reject [no test files]",
            tools=("go",),
            tier="locally_exercised",
        )

    # JVM / Maven
    if "pom.xml" in names:
        detected.append("JVM / Maven")
        wrapper = "mvnw" if names.intersection({"mvnw", "mvnw.cmd"}) else None
        tool = wrapper or "mvn"
        add_cand(
            f"{prefix}maven-test",
            "JVM / Maven",
            "unit",
            [tool, "test"],
            wrapper=wrapper,
            detector="junit_xml_or_tests_run_gt_0",
            tools=() if wrapper else ("mvn",),
            tier="locally_exercised",
        )

    # JVM / Gradle
    if names.intersection({"settings.gradle", "settings.gradle.kts", "build.gradle", "build.gradle.kts"}):
        detected.append("JVM / Gradle")
        wrapper = "gradlew" if names.intersection({"gradlew", "gradlew.bat"}) else None
        tool = wrapper or "gradle"
        add_cand(
            f"{prefix}gradle-test",
            "JVM / Gradle",
            "unit",
            [tool, "test"],
            wrapper=wrapper,
            detector="junit_xml_or_tests_run_gt_0",
            tools=() if wrapper else ("gradle",),
            tier="locally_exercised",
        )
        if not wrapper:
            ambiguities.append(f"No Gradle wrapper (gradlew) found in {workspace_rel}; verify system gradle.")

    # .NET
    dotnet_files = sorted(
        p.name for p in base_dir.iterdir()
        if p.is_file() and p.suffix in (".sln", ".slnx", ".csproj", ".fsproj")
    ) if base_dir.is_dir() else []
    if dotnet_files:
        detected.append(".NET")
        solutions = [f for f in dotnet_files if f.endswith((".sln", ".slnx"))]
        targets = solutions or dotnet_files
        if len(targets) == 1:
            add_cand(
                f"{prefix}dotnet-build",
                ".NET",
                "build",
                ["dotnet", "build", targets[0], "--no-restore"],
                detector="build_exit_code_only",
                tools=("dotnet",),
                tier="locally_exercised",
            )
            add_cand(
                f"{prefix}dotnet-test",
                ".NET",
                "unit",
                ["dotnet", "test", targets[0], "--no-build"],
                detector="require_executed_tests: reject Total tests: 0",
                tools=("dotnet",),
                tier="locally_exercised",
            )
        else:
            ambiguities.append(f"Multiple .NET projects/solutions in {workspace_rel}: {', '.join(targets)}")

    return {
        "detected_stacks": detected,
        "candidates": candidates,
        "ambiguities": ambiguities,
        "missing_prerequisites": missing,
    }


def discover_stacks(root, names, stacks, nested):
    """Build evidence-aware cross-stack discovery report without executing target code."""
    target = Path(root).resolve(strict=True)
    root_res = _discover_dir(target, ".")

    all_detected = list(root_res["detected_stacks"])
    all_candidates = list(root_res["candidates"])
    all_ambiguities = list(root_res["ambiguities"])
    all_missing = list(root_res["missing_prerequisites"])
    monorepo_workspaces = []

    for sub_name in sorted(nested or {}):
        sub_dir = target / sub_name
        if not sub_dir.is_dir():
            continue
        sub_res = _discover_dir(sub_dir, sub_name)
        if sub_res["detected_stacks"]:
            monorepo_workspaces.append({"path": sub_name, "stacks": sub_res["detected_stacks"]})
            for s in sub_res["detected_stacks"]:
                if s not in all_detected:
                    all_detected.append(s)
            all_candidates.extend(sub_res["candidates"])
            all_ambiguities.extend(sub_res["ambiguities"])
            for m in sub_res["missing_prerequisites"]:
                if m not in all_missing:
                    all_missing.append(m)

    existing_ci = inspect_existing_ci(target)
    return {
        "detected_stacks": all_detected,
        "candidates": all_candidates,
        "ambiguities": all_ambiguities,
        "missing_prerequisites": all_missing,
        "existing_ci_jobs": existing_ci["preserved_jobs"],
        "monorepo_workspaces": monorepo_workspaces,
        "native_evidence_contract": NATIVE_EVIDENCE_CONTRACT,
    }
