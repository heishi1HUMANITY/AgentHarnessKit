"""Inspect a root, preview an exact reviewed plan, apply it, or derive status."""
import argparse
import contextlib
import difflib
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import sys

KIT = Path(__file__).resolve().parents[1]
if str(KIT) not in sys.path:
    sys.path.insert(0, str(KIT))
KIT_VERSION = "0.2.0"
FOLDER = ".agent-harness"
LOCKFILES = (
    "pnpm-lock.yaml",
    "yarn.lock",
    "package-lock.json",
    "bun.lock",
    "bun.lockb",
    "Cargo.lock",
    "composer.lock",
    "uv.lock",
    "poetry.lock",
    "go.sum",
)
DISCOVERY_INPUTS = (
    "artisan",
    "bootstrap/app.php",
    "tests/Pest.php",
    "tests/Arch",
    "tests/Architecture",
    "vendor",
    "vendor/bin/sail",
    "tests",
    "gradlew",
    "gradlew.bat",
    "mvnw",
    "mvnw.cmd",
    "pint.json",
    "phpstan.neon",
    "phpstan.neon.dist",
    "psalm.xml",
    "psalm.xml.dist",
    ".php-cs-fixer.dist.php",
    ".php-cs-fixer.php",
    "deptrac.yaml",
    "deptrac.yml",
    "infection.json",
    "infection.json5",
    "docker-compose.yml",
    "compose.yaml",
    "Dockerfile",
)
_IGNORED_NESTED_DIRS = frozenset({"node_modules", "target", "dist", "build", "vendor"})
MARKERS = {
    "Node": ("package.json",),
    "PHP": ("composer.json", "phpunit.xml", "phpunit.xml.dist", "pest.php"),
    "Python": ("pyproject.toml", "requirements.txt", "setup.cfg", "pytest.ini"),
    "Rust": ("Cargo.toml",),
    "JVM / Maven": ("pom.xml",),
    "JVM / Gradle": ("settings.gradle", "settings.gradle.kts", "build.gradle", "build.gradle.kts"),
    ".NET": ("*.sln", "*.slnx", "*.csproj", "*.fsproj"),
    "Go": ("go.mod",),
}
GUIDES = ("AGENTS.md", "CLAUDE.md", "CONTRIBUTING.md", ".github", ".gitlab-ci.yml",
          "azure-pipelines.yml", "Jenkinsfile", "Makefile", "justfile", "scripts", FOLDER)
_NESTED_DISCOVERY_NAMES = frozenset({
    *(pat for pats in MARKERS.values() for pat in pats if "*" not in pat),
    *LOCKFILES,
    "gradlew",
    "gradlew.bat",
    "mvnw",
    "mvnw.cmd",
    "tests",
})


from tools.installer import (
    BUNDLE_DIR,
    _has_symlink_component,
    _is_reparse_or_symlink,
    inspect_harness_layout,
    install_staged,
    recover_partial_install,
    validate_target_root,
)
from tools.php_discovery import discover_php
from tools.policy import merge_policies, parse_policy
from tools.skill_bundle import apply_skill_bundle


def regular(path):
    try:
        info = path.lstat()
        return stat.S_ISREG(info.st_mode) and not (
            getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
        )
    except OSError:
        return False


def node_scripts(root, notes):
    try:
        with (root / "package.json").open("rb") as handle:
            raw = handle.read(1024 * 1024 + 1)
        if len(raw) > 1024 * 1024:
            raise ValueError
        package = json.loads(raw)
        scripts = package.get("scripts", {})
        if not isinstance(scripts, dict):
            raise ValueError
        return {k for k, v in scripts.items() if isinstance(v, str) and v.strip()}
    except (AttributeError, OSError, ValueError, RecursionError):
        notes.append("Review package.json manually (invalid, unreadable or larger than 1 MiB).")
        return set()


def stacks_at(root):
    stacks = {}
    for stack, patterns in MARKERS.items():
        found = sorted({p.name for pattern in patterns for p in root.glob(pattern) if regular(p)})
        if found:
            stacks[stack] = found
    return stacks


def inspect_root(root):
    names = {p.name for p in root.iterdir()}
    stacks = stacks_at(root)
    nested = {}
    notes = ["Candidates cover the root only. Review deeper modules, CI and each command."]
    for name in sorted(names):
        if name.startswith(".") or name in {"node_modules", "target", "dist", "build", "vendor"}:
            continue
        child = root / name
        try:
            info = child.lstat()
            if not stat.S_ISDIR(info.st_mode) or (
                getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
            ):
                continue
            found = stacks_at(child)
            if found:
                nested[name] = list(found)
        except OSError:
            notes.append(f"Could not inspect {name}.")
    checks = {}
    if "Node" in stacks:
        managers = [tool for lock, tool in (("pnpm-lock.yaml", "pnpm"), ("yarn.lock", "yarn"),
                    ("package-lock.json", "npm"), ("bun.lock", "bun"), ("bun.lockb", "bun"))
                    if lock in names]
        if len(set(managers)) > 1:
            notes.append("Multiple Node lockfile families. Resolve the package manager with the owner.")
        else:
            manager = managers[0] if managers else "npm"
            if not managers:
                notes.append("No Node lockfile detected. Confirm npm before selecting a check.")
            scripts = node_scripts(root, notes)
            for name in ("lint", "typecheck", "test", "build"):
                if name in scripts:
                    checks["node-" + name] = [manager, "run", name]
    if "Python" in stacks and ("tests" in names or "pytest.ini" in names):
        checks["pytest"] = ["{python}", "-m", "pytest"]
        notes.append("Confirm the Python test framework and interpreter.")
    if "Rust" in stacks:
        checks["rust-test"] = ["cargo", "test", "--workspace"]
        if "Cargo.lock" in names:
            checks["rust-test"].append("--locked")
    if "Go" in stacks:
        checks["go-test"] = ["go", "test", "./..."]
    if ".NET" in stacks:
        solutions = [p for p in stacks[".NET"] if p.endswith((".sln", ".slnx"))]
        if len(solutions or stacks[".NET"]) == 1:
            checks["dotnet-test"] = ["dotnet", "test", (solutions or stacks[".NET"])[0]]
        else:
            notes.append("Choose the .NET solution or test project explicitly.")
    if "JVM / Gradle" in stacks and names.intersection({"gradlew", "gradlew.bat"}):
        checks["gradle-test"] = ["gradlew", "test"]
    if "JVM / Maven" in stacks:
        wrapper = names.intersection({"mvnw", "mvnw.cmd"})
        checks["maven-test"] = ["mvnw" if wrapper else "mvn", "test"]
    php_info = discover_php(root, names, stacks, checks, notes)
    from tools.stack_discovery import discover_stacks

    stack_discovery = discover_stacks(root, names, stacks, nested)
    result = {"root": str(root), "mode": "existing" if names - {".git"} else "empty",
              "stacks": stacks, "nested": nested, "review": [p for p in GUIDES if p in names],
              "candidates": checks, "notes": notes, "stack_discovery": stack_discovery}
    if php_info is not None:
        result["php"] = php_info
    return result


def render(root, inventory, requested):
    layout = inspect_harness_layout(root, kit_root=KIT)
    if not layout["can_install_gate"]:
        raise ValueError(layout["install_conflict_reason"])
    candidates = inventory["candidates"]
    if len(set(requested)) != len(requested) or set(requested) - candidates.keys():
        raise ValueError("Unknown or duplicate --check. Choose IDs from assess.")
    config = {"version": 1, "checks": [{"id": key, "argv": candidates[key]} for key in requested]}
    files = {
        FOLDER + "/checks.json": json.dumps(config, indent=2) + "\n",
        FOLDER + "/verify.py": (KIT / "templates/verify.py").read_text(encoding="utf-8"),
    }
    if not os.path.lexists(root / "AGENTS.md"):
        files["AGENTS.md"] = (KIT / "templates/AGENTS.md").read_text(encoding="utf-8")
    return files


def install(root, files):
    outcome = install_staged(root, files)
    for name in outcome["added"]:
        print("Added " + name)
    if outcome["incomplete"]:
        raise ValueError(
            f"Incomplete install at {outcome['failed_path']}: {outcome['error']} "
            f"(added={outcome['added']}, preserved={outcome['preserved']}). Run recover before retrying."
        )
    return outcome


def _sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def _canonical_sha256(obj):
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return _sha256_bytes(raw)


def compute_template_digests():
    return {
        "templates/verify.py": _sha256_bytes((KIT / "templates/verify.py").read_bytes()),
        "templates/AGENTS.md": _sha256_bytes((KIT / "templates/AGENTS.md").read_bytes()),
    }


def _sha256_file(path):
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(65536)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


def _nested_workspace_snapshot_paths(root):
    nested_paths = []
    for child in sorted(root.iterdir(), key=lambda p: p.name):
        name = child.name
        if name.startswith(".") or name in _IGNORED_NESTED_DIRS:
            continue
        try:
            info = child.lstat()
            if not stat.S_ISDIR(info.st_mode) or (
                getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
            ):
                continue
        except OSError:
            continue
        if not stacks_at(child):
            continue
        try:
            entries = sorted(child.iterdir(), key=lambda p: p.name)
        except OSError:
            continue
        for item in entries:
            iname = item.name
            if iname in _NESTED_DISCOVERY_NAMES or iname.endswith((".sln", ".slnx", ".csproj", ".fsproj")):
                nested_paths.append(f"{name}/{iname}")
    return nested_paths


def compute_input_snapshot(root):
    """Hash relevant manifest, lockfile, discovery input, and guide presence/contents without leaking raw content."""
    relevant = sorted({
        *(pat for pats in MARKERS.values() for pat in pats if "*" not in pat),
        *LOCKFILES,
        *DISCOVERY_INPUTS,
        *GUIDES,
        *(p.name for p in root.glob("*.sln")),
        *(p.name for p in root.glob("*.slnx")),
        *(p.name for p in root.glob("*.csproj")),
        *(p.name for p in root.glob("*.fsproj")),
        *_nested_workspace_snapshot_paths(root),
    })
    snapshot = {}
    for name in relevant:
        if _has_symlink_component(root, name):
            snapshot[name] = "OTHER"
            continue
        path = root / name
        try:
            exists = os.path.lexists(path)
        except OSError:
            exists = False
        if not exists:
            snapshot[name] = None
        elif regular(path):
            try:
                snapshot[name] = _sha256_file(path)
            except OSError:
                snapshot[name] = "OTHER"
        else:
            try:
                snapshot[name] = "DIR" if path.is_dir() else "OTHER"
            except OSError:
                snapshot[name] = "OTHER"
    return snapshot


def build_plan_artifact(root, inventory, requested, scaffold_only=False, policy_digest=None):
    """Build a versioned, digest-bound install plan artifact without mutating target."""
    if scaffold_only and requested:
        raise ValueError("--scaffold-only cannot be combined with --check.")
    if not scaffold_only and not requested:
        raise ValueError("Select at least one --check or pass --scaffold-only.")
    files = render(root, inventory, requested)
    layout = inspect_harness_layout(root, kit_root=KIT)
    checks = [{"id": key, "argv": inventory["candidates"][key]} for key in requested]
    preserved_paths = sorted(
        (["AGENTS.md"] if "AGENTS.md" not in files else [])
        + ([BUNDLE_DIR] if layout["bundle_only"] else [])
    )
    body = {
        "version": 1,
        "kit_version": KIT_VERSION,
        "target_root_sha256": _sha256_bytes(str(root).encode("utf-8")),
        "template_digests": compute_template_digests(),
        "input_snapshot": compute_input_snapshot(root),
        "checks": checks,
        "scaffold_only": bool(scaffold_only),
        "outputs": {name: _sha256_bytes(contents.encode("utf-8")) for name, contents in sorted(files.items())},
        "preserved_paths": preserved_paths,
    }
    if policy_digest is not None:
        body["policy_digest"] = policy_digest
    body["plan_digest"] = _canonical_sha256(body)
    return body, files


def verify_plan_and_render(root, plan_data, policy_digest=None):
    """Verify exact plan integrity and current inputs before writing any file."""
    required = {
        "version", "kit_version", "target_root_sha256", "template_digests",
        "input_snapshot", "checks", "scaffold_only", "outputs", "preserved_paths", "plan_digest",
    }
    optional = {"policy_digest"}
    if (
        not isinstance(plan_data, dict)
        or not required.issubset(plan_data.keys())
        or (set(plan_data.keys()) - required - optional)
        or plan_data.get("version") != 1
    ):
        raise ValueError("Invalid install plan artifact structure.")
    check_copy = {k: v for k, v in plan_data.items() if k != "plan_digest"}
    if _canonical_sha256(check_copy) != plan_data["plan_digest"]:
        raise ValueError("Plan digest mismatch (plan was tampered with).")
    if plan_data.get("policy_digest") != policy_digest:
        raise ValueError("Policy digest mismatch between plan and current --policy.")
    if plan_data["target_root_sha256"] != _sha256_bytes(str(root).encode("utf-8")):
        raise ValueError("Plan target_root_sha256 does not match the chosen target directory.")
    if plan_data["template_digests"] != compute_template_digests():
        raise ValueError("Kit templates changed since the plan was created; re-run plan.")
    if plan_data["input_snapshot"] != compute_input_snapshot(root):
        raise ValueError("Target manifests, lockfiles, or guides changed since the plan was created; re-run plan.")

    checks = plan_data["checks"]
    if not isinstance(checks, list):
        raise ValueError("Plan checks must be a list.")
    if plan_data["scaffold_only"] and checks:
        raise ValueError("Scaffold-only plan cannot contain checks.")
    if not plan_data["scaffold_only"] and not checks:
        raise ValueError("Plan has no checks and is not marked scaffold_only.")

    requested = [c["id"] for c in checks]
    live_inventory = inspect_root(root)
    files = render(root, live_inventory, requested)
    live_layout = inspect_harness_layout(root, kit_root=KIT)
    live_checks = [{"id": key, "argv": live_inventory["candidates"][key]} for key in requested]
    if live_checks != checks:
        raise ValueError("Resolved check commands changed since the plan was created; re-run plan.")
    live_outputs = {name: _sha256_bytes(contents.encode("utf-8")) for name, contents in sorted(files.items())}
    if live_outputs != plan_data["outputs"]:
        raise ValueError("Rendered outputs differ from the reviewed plan; re-run plan.")
    live_preserved = sorted(
        (["AGENTS.md"] if "AGENTS.md" not in files else [])
        + ([BUNDLE_DIR] if live_layout["bundle_only"] else [])
    )
    if live_preserved != plan_data["preserved_paths"]:
        raise ValueError("Preserved paths differ from the reviewed plan; re-run plan.")
    return files


ACTION_ALLOWED_OPTIONS = {
    "assess": frozenset(),
    "plan": frozenset({"check", "scaffold_only", "plan_out", "policy"}),
    "apply": frozenset({"plan", "policy"}),
    "status": frozenset({"plan", "receipt", "approval", "require_approval", "mandatory_check"}),
    "recover": frozenset({"plan", "apply"}),
    "bundle": frozenset({"skill", "apply"}),
    "diagnose": frozenset({"policy"}),
    "upgrade-plan": frozenset({"policy", "plan_out"}),
    "upgrade": frozenset({"policy", "plan", "apply"}),
    "ci-propose": frozenset({"policy"}),
    "ci-verify": frozenset({"policy", "baseline", "candidate", "receipt", "approval"}),
}
_OPTION_FLAGS = (
    ("check", "--check"),
    ("skill", "--skill"),
    ("scaffold_only", "--scaffold-only"),
    ("plan_out", "--plan-out"),
    ("plan", "--plan"),
    ("policy", "--policy"),
    ("apply", "--apply"),
    ("receipt", "--receipt"),
    ("approval", "--approval"),
    ("require_approval", "--require-approval"),
    ("mandatory_check", "--mandatory-check"),
    ("baseline", "--baseline"),
    ("candidate", "--candidate"),
)


def build_parser():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("assess", "plan", "apply", "status", "recover", "bundle", "diagnose", "upgrade-plan", "upgrade", "ci-propose", "ci-verify"))
    parser.add_argument("target", type=Path, help="explicit local project directory")
    parser.add_argument("--check", action="append", default=[], help="candidate ID from assess (repeatable)")
    parser.add_argument("--skill", action="append", default=[], help="skill name to bundle (repeatable, for bundle)")
    parser.add_argument("--scaffold-only", action="store_true", help="explicitly plan an empty scaffold gate")
    parser.add_argument("--plan-out", type=Path, help="write reviewed plan JSON outside target (for plan)")
    parser.add_argument("--plan", type=Path, help="exact reviewed plan JSON (required for apply, optional for status/recover)")
    parser.add_argument("--policy", type=Path, help="team policy JSON path (optional for plan/apply)")
    parser.add_argument("--apply", action="store_true", help="authorize file removal during recover")
    parser.add_argument("--receipt", type=Path, help="verify.py receipt JSON path for status")
    parser.add_argument("--approval", type=Path, help="approval JSON path for status")
    parser.add_argument("--require-approval", action="store_true", help="require policy approval for READY")
    parser.add_argument("--mandatory-check", action="append", default=[], help="mandatory check ID for status")
    parser.add_argument("--baseline", type=Path, help="baseline manifest JSON path for ci-verify")
    parser.add_argument("--candidate", type=Path, help="candidate manifest JSON path for ci-verify")
    return parser


def _validate_parsed_args(parser, args):
    allowed = ACTION_ALLOWED_OPTIONS[args.action]
    disallowed = [flag for dest, flag in _OPTION_FLAGS if getattr(args, dest, None) and dest not in allowed]
    if disallowed:
        parser.error(f"{args.action} does not accept {', '.join(disallowed)}")


def validate_cli_invocation(argv):
    """Pure static validation of a kit.py CLI invocation against the real argparse parser."""
    parser = build_parser()
    buf = io.StringIO()
    try:
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            args = parser.parse_args(list(argv))
            _validate_parsed_args(parser, args)
    except SystemExit as exc:
        if exc.code == 0:
            return {"valid": True, "errors": []}
        lines = [line.strip() for line in buf.getvalue().splitlines() if line.strip()]
        return {"valid": False, "errors": [lines[-1] if lines else f"argparse exited with code {exc.code}"]}

    errors = []
    if args.action == "plan":
        if args.scaffold_only and args.check:
            errors.append("--scaffold-only cannot be combined with --check.")
        elif not args.scaffold_only and not args.check:
            errors.append("Select at least one --check or pass --scaffold-only.")
    elif args.action == "apply" and not args.plan:
        errors.append("apply requires --plan PATH from a reviewed plan invocation.")
    elif args.action == "upgrade" and not args.plan:
        errors.append("upgrade requires --plan PATH from upgrade-plan.")
    elif args.action == "ci-verify" and (not args.baseline or not args.candidate or not args.receipt):
        errors.append("ci-verify requires --baseline, --candidate, and --receipt.")
    return {"valid": not errors, "errors": errors}


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    _validate_parsed_args(parser, args)
    root = args.target.resolve(strict=True)
    if not root.is_dir():
        raise ValueError("Expected a project directory")
    if args.action in ("ci-propose", "ci-verify"):
        from tools.ci_integration import evaluate_protected_changes, propose_ci_integration

        ci_pol = json.loads(args.policy.read_text(encoding="utf-8")) if args.policy else None
        if args.action == "ci-propose":
            print(json.dumps(propose_ci_integration(root, policy=ci_pol), indent=2))
            return
        if not args.baseline or not args.candidate or not args.receipt:
            raise ValueError("ci-verify requires --baseline, --candidate, and --receipt.")
        base_m = json.loads(args.baseline.read_text(encoding="utf-8"))
        cand_m = json.loads(args.candidate.read_text(encoding="utf-8"))
        rec_m = json.loads(args.receipt.read_text(encoding="utf-8"))
        app_m = json.loads(args.approval.read_text(encoding="utf-8")) if args.approval else None
        res = evaluate_protected_changes(base_m, cand_m, rec_m, approval=app_m, policy=ci_pol)
        print(json.dumps(res, indent=2))
        if res["status"] != "PASS":
            sys.exit(1)
        return
    if args.action in ("diagnose", "upgrade-plan", "upgrade"):
        from tools.maintenance import apply_upgrade, diagnose_harness, plan_upgrade
    if args.action == "diagnose":
        pol = None
        if args.policy:
            merged = merge_policies(project_overlay=parse_policy(args.policy.read_bytes()))
            if merged["status"] != "OK":
                raise ValueError("; ".join(merged["errors"]))
            pol = merged["effective_policy"]
        print(json.dumps(diagnose_harness(root, policy=pol), indent=2))
        return
    if args.action == "upgrade-plan":
        pol = None
        pol_dig = None
        if args.policy:
            merged = merge_policies(project_overlay=parse_policy(args.policy.read_bytes()))
            if merged["status"] != "OK":
                raise ValueError("; ".join(merged["errors"]))
            pol = merged["effective_policy"]
            pol_dig = merged["effective_policy_digest"]
        uplan = plan_upgrade(args.target, policy=pol, policy_digest=pol_dig)
        if args.plan_out:
            out_r = args.plan_out.resolve()
            if out_r == root or out_r.is_relative_to(root):
                raise ValueError("--plan-out must be outside the target project directory.")
            out_r.parent.mkdir(parents=True, exist_ok=True)
            out_r.write_text(json.dumps(uplan, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(uplan, indent=2))
        return
    if args.action == "upgrade":
        if not args.plan:
            raise ValueError("upgrade requires --plan PATH from upgrade-plan.")
        pol_dig = None
        if args.policy:
            merged = merge_policies(project_overlay=parse_policy(args.policy.read_bytes()))
            if merged["status"] != "OK":
                raise ValueError("; ".join(merged["errors"]))
            pol_dig = merged["effective_policy_digest"]
        uplan = json.loads(args.plan.read_text(encoding="utf-8"))
        res = apply_upgrade(args.target, uplan, policy_digest=pol_dig, apply=args.apply)
        print(json.dumps(res, indent=2))
        if res["status"] == "CONFLICT":
            sys.exit(1)
        return
    if args.action == "bundle":
        res = apply_skill_bundle(args.target, skills=args.skill or None, apply=args.apply)
        print(json.dumps(res, indent=2))
        if res["status"] == "CONFLICT":
            sys.exit(1)
        return
    if args.action == "recover":
        root = validate_target_root(args.target, kit_root=KIT)
        plan_data = json.loads(args.plan.read_text(encoding="utf-8")) if args.plan else None
        print(json.dumps(recover_partial_install(root, plan_data=plan_data, apply=args.apply), indent=2))
        return
    if args.action == "status":
        from tools.lifecycle import derive_adoption_state

        plan_data = json.loads(args.plan.read_text(encoding="utf-8")) if args.plan else None
        receipt_data = json.loads(args.receipt.read_text(encoding="utf-8")) if args.receipt else None
        approval_data = json.loads(args.approval.read_text(encoding="utf-8")) if args.approval else None
        status_data = derive_adoption_state(
            root,
            plan=plan_data,
            receipt=receipt_data,
            approval=approval_data,
            policy_requires_approval=args.require_approval,
            mandatory_checks=args.mandatory_check or None,
        )
        print(json.dumps(status_data, indent=2))
        return
    data = inspect_root(root)
    if args.action == "assess":
        print(json.dumps(data, indent=2))
        return
    root = validate_target_root(args.target, kit_root=KIT)
    policy_digest = None
    if args.policy:
        parsed_pol = parse_policy(args.policy.read_bytes())
        merged_pol = merge_policies(project_overlay=parsed_pol)
        if merged_pol["status"] != "OK":
            raise ValueError("; ".join(merged_pol["errors"]))
        policy_digest = merged_pol["effective_policy_digest"]

    if args.action == "plan":
        plan_artifact, files = build_plan_artifact(
            root, data, args.check, scaffold_only=args.scaffold_only, policy_digest=policy_digest
        )
        print(f"Target: {root}")
        if "AGENTS.md" not in files:
            print("Existing AGENTS.md preserved. Propose a separate link to the gate if needed.")
        if BUNDLE_DIR in plan_artifact["preserved_paths"]:
            print(f"Existing {BUNDLE_DIR} skill bundle preserved.")
        if args.scaffold_only:
            print("Scaffold-only plan selected. The generated gate will return NOT_RUN until configured.")
        for name, contents in files.items():
            sys.stdout.writelines(difflib.unified_diff([], contents.splitlines(True),
                                                       fromfile="/dev/null", tofile=name))
        if args.plan_out:
            out_resolved = args.plan_out.resolve()
            if out_resolved == root or out_resolved.is_relative_to(root):
                raise ValueError("--plan-out must be outside the target project directory.")
            out_resolved.parent.mkdir(parents=True, exist_ok=True)
            out_resolved.write_text(json.dumps(plan_artifact, indent=2) + "\n", encoding="utf-8")
            print(f"Plan written to {out_resolved} (digest: {plan_artifact['plan_digest']})")
        else:
            print(f"Plan digest: {plan_artifact['plan_digest']}")
    else:
        if not args.plan:
            raise ValueError("apply requires --plan PATH from a reviewed plan invocation.")
        plan_data = json.loads(args.plan.read_text(encoding="utf-8"))
        files = verify_plan_and_render(root, plan_data, policy_digest=policy_digest)
        print(f"Target: {root}")
        print("Plan integrity verified (human authorization remains separate).")
        if "AGENTS.md" not in files:
            print("Existing AGENTS.md preserved. Propose a separate link to the gate if needed.")
        if BUNDLE_DIR in plan_data["preserved_paths"]:
            print(f"Existing {BUNDLE_DIR} skill bundle preserved.")
        install(root, files)
        print("No project commands were executed. Review checks.json before running verify.py.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as exc:
        sys.exit(f"kit: {exc}")
