"""Inspect a root, preview a portable verification gate, or add it without overwrites."""
import argparse
import difflib
import json
import os
from pathlib import Path
import stat
import sys

KIT = Path(__file__).resolve().parents[1]
if str(KIT) not in sys.path:
    sys.path.insert(0, str(KIT))
FOLDER = ".agent-harness"
MARKERS = {
    "Node": ("package.json",),
    "Python": ("pyproject.toml", "requirements.txt", "setup.cfg", "pytest.ini"),
    "Rust": ("Cargo.toml",),
    "JVM / Maven": ("pom.xml",),
    "JVM / Gradle": ("settings.gradle", "settings.gradle.kts", "build.gradle", "build.gradle.kts"),
    ".NET": ("*.sln", "*.slnx", "*.csproj", "*.fsproj"),
    "Go": ("go.mod",),
}
GUIDES = ("AGENTS.md", "CLAUDE.md", "CONTRIBUTING.md", ".github", ".gitlab-ci.yml",
          "azure-pipelines.yml", "Jenkinsfile", "Makefile", "justfile", "scripts", FOLDER)


def regular(path):
    try:
        info = path.lstat()
        return stat.S_ISREG(info.st_mode) and not (
            getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
        )
    except FileNotFoundError:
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
    return {"root": str(root), "mode": "existing" if names - {".git"} else "empty",
            "stacks": stacks, "nested": nested, "review": [p for p in GUIDES if p in names],
            "candidates": checks, "notes": notes}


def render(root, inventory, requested):
    if os.path.lexists(root / FOLDER):
        raise ValueError(f"{FOLDER} already exists. Inspect it in place. No changes made.")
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
    # Never merge into a pre-existing directory. Exclusive creation protects concurrent writers.
    (root / FOLDER).mkdir()
    for name, contents in files.items():
        with (root / name).open("x", encoding="utf-8", newline="\n") as handle:
            handle.write(contents)
        print("Added " + name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("assess", "plan", "apply", "status"))
    parser.add_argument("target", type=Path, help="explicit local project directory")
    parser.add_argument("--check", action="append", default=[], help="candidate ID from assess (repeatable)")
    parser.add_argument("--plan", type=Path, help="plan JSON path for status")
    parser.add_argument("--receipt", type=Path, help="verify.py receipt JSON path for status")
    parser.add_argument("--approval", type=Path, help="approval JSON path for status")
    parser.add_argument("--require-approval", action="store_true", help="require policy approval for READY")
    parser.add_argument("--mandatory-check", action="append", default=[], help="mandatory check ID for status")
    args = parser.parse_args()
    if args.action in ("assess", "status") and args.check:
        parser.error("--check applies to plan or apply")
    root = args.target.resolve(strict=True)
    if not root.is_dir():
        raise ValueError("Expected a project directory")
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
    if root == KIT or root.parent == root or root == Path.home().resolve():
        raise ValueError("Choose a target project separate from the kit, home and filesystem root.")
    files = render(root, data, args.check)
    print(f"Target: {root}")
    if "AGENTS.md" not in files:
        print("Existing AGENTS.md preserved. Propose a separate link to the gate if needed.")
    if not args.check:
        print("No checks selected. The generated gate will return NOT_RUN until configured.")
    if args.action == "plan":
        for name, contents in files.items():
            sys.stdout.writelines(difflib.unified_diff([], contents.splitlines(True),
                                                       fromfile="/dev/null", tofile=name))
    else:
        install(root, files)
        print("No project commands were executed. Review checks.json before running verify.py.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as exc:
        sys.exit(f"kit: {exc}")
