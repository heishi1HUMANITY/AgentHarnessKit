"""Inspect a root, preview an exact reviewed plan, apply it, or derive status."""
import argparse
import contextlib
import difflib
import hashlib
import io
import json
import os
from pathlib import Path
import re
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
    validate_output_path,
    validate_target_root,
)
from tools.php_discovery import discover_php
from tools.policy import (
    effective_check_requirements,
    merge_policies,
    parse_policy,
    resolve_effective_policy,
    validate_checks_against_policy,
)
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


def _render_files(
    inventory,
    requested,
    *,
    include_agents_md,
    effective_policy=None,
    policy_digest=None,
    active_exceptions=None,
):
    candidates = inventory["candidates"]
    if len(set(requested)) != len(requested) or set(requested) - candidates.keys():
        raise ValueError("Unknown or duplicate --check. Choose IDs from assess.")

    if effective_policy is None:
        config = {"version": 1, "checks": [{"id": key, "argv": candidates[key]} for key in requested]}
    else:
        expected_digest = _canonical_sha256(effective_policy)
        if policy_digest is None:
            policy_digest = expected_digest
        elif policy_digest != expected_digest:
            raise ValueError("Policy digest mismatch with effective policy.")

        mandatory_ids = [req["id"] for req in effective_policy.get("mandatory_checks", [])]
        missing_mandatory = [cid for cid in mandatory_ids if cid not in requested]
        if missing_mandatory:
            not_discovered = [cid for cid in missing_mandatory if cid not in candidates]
            detail = ", ".join(f"missing_mandatory_check:{cid}" for cid in missing_mandatory)
            if not_discovered:
                detail += f" (not discovered in target: {', '.join(not_discovered)})"
            raise ValueError(f"Selected checks do not satisfy policy: {detail}")

        eff_reqs = effective_check_requirements(effective_policy, active_exceptions)
        rendered_checks = []
        for key in requested:
            req = eff_reqs.get(key)
            if req is not None:
                if req["min_evidence"] == "junit":
                    if not re.fullmatch(r"[A-Za-z0-9._-]+", key):
                        raise ValueError(f"Invalid check id for JUnit report path: {key!r}")
                    rendered_checks.append({
                        "id": key,
                        "argv": candidates[key],
                        "kind": "junit",
                        "report_path": f"build/junit-{key}.xml",
                        "skip_policy": req["skip_policy"],
                    })
                else:
                    rendered_checks.append({
                        "id": key,
                        "argv": candidates[key],
                        "kind": "command",
                        "skip_policy": req["skip_policy"],
                    })
            else:
                rendered_checks.append({
                    "id": key,
                    "argv": candidates[key],
                    "kind": "command",
                    "skip_policy": "forbid",
                })
        config = {
            "version": 2,
            "scope": effective_policy["scope"],
            "policy_digest": policy_digest,
            "checks": rendered_checks,
        }
        pol_check = validate_checks_against_policy(
            config,
            effective_policy,
            active_exceptions,
            require_scope=True,
            expected_policy_digest=policy_digest,
        )
        if not pol_check["valid"]:
            raise ValueError("Selected checks do not satisfy policy: " + ", ".join(pol_check["errors"]))

    files = {
        FOLDER + "/checks.json": json.dumps(config, indent=2) + "\n",
        FOLDER + "/verify.py": (KIT / "templates/verify.py").read_text(encoding="utf-8"),
    }
    if include_agents_md:
        files["AGENTS.md"] = (KIT / "templates/AGENTS.md").read_text(encoding="utf-8")
    return files


def render(root, inventory, requested, *, effective_policy=None, policy_digest=None, active_exceptions=None):
    layout = inspect_harness_layout(root, kit_root=KIT)
    if not layout["can_install_gate"]:
        raise ValueError(layout["install_conflict_reason"])
    return _render_files(
        inventory,
        requested,
        include_agents_md=not os.path.lexists(root / "AGENTS.md"),
        effective_policy=effective_policy,
        policy_digest=policy_digest,
        active_exceptions=active_exceptions,
    )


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


def _is_sha256_hex(value):
    return isinstance(value, str) and len(value) == 64 and all(ch in "0123456789abcdef" for ch in value)


_PRESERVED_DIFFER = "Preserved paths differ from the reviewed plan; re-run plan."


def _canonical_sha256(obj):
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return _sha256_bytes(raw)


def compute_target_root_sha256(root):
    """Compute canonical SHA-256 identity of the resolved target project directory."""
    target = Path(root).resolve(strict=True)
    return _sha256_bytes(str(target).encode("utf-8"))


def compute_plan_digest(plan_body):
    """Compute the canonical plan digest over all plan fields except 'plan_digest'."""
    body = {k: v for k, v in plan_body.items() if k != "plan_digest"}
    return _canonical_sha256(body)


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


def build_plan_artifact(
    root,
    inventory,
    requested,
    scaffold_only=False,
    policy_digest=None,
    *,
    effective_policy=None,
    active_exceptions=None,
):
    """Build a versioned, digest-bound install plan artifact without mutating target."""
    if scaffold_only and requested:
        raise ValueError("--scaffold-only cannot be combined with --check.")
    if not scaffold_only and not requested:
        raise ValueError("Select at least one --check or pass --scaffold-only.")
    if effective_policy is not None:
        computed = _canonical_sha256(effective_policy)
        if policy_digest is None:
            policy_digest = computed
        elif policy_digest != computed:
            raise ValueError("Policy digest mismatch with effective policy.")
    files = render(
        root,
        inventory,
        requested,
        effective_policy=effective_policy,
        policy_digest=policy_digest,
        active_exceptions=active_exceptions,
    )
    layout = inspect_harness_layout(root, kit_root=KIT)
    checks = [{"id": key, "argv": inventory["candidates"][key]} for key in requested]
    preserved_paths = sorted(
        (["AGENTS.md"] if "AGENTS.md" not in files else [])
        + ([BUNDLE_DIR] if layout["bundle_only"] else [])
    )
    body = {
        "version": 1,
        "kit_version": KIT_VERSION,
        "target_root_sha256": compute_target_root_sha256(root),
        "template_digests": compute_template_digests(),
        "input_snapshot": compute_input_snapshot(root),
        "checks": checks,
        "scaffold_only": bool(scaffold_only),
        "outputs": {name: _sha256_bytes(contents.encode("utf-8")) for name, contents in sorted(files.items())},
        "preserved_paths": preserved_paths,
    }
    if policy_digest is not None:
        body["policy_digest"] = policy_digest
    body["plan_digest"] = compute_plan_digest(body)
    return body, files


def validate_plan_artifact(
    root,
    plan_data,
    *,
    policy_digest=None,
    effective_policy=None,
    active_exceptions=None,
    check_policy_digest=False,
    allow_applied=False,
):
    """Validate an emitted install plan artifact against current target state without mutating disk."""
    def _fail(reason, message):
        return {
            "valid": False,
            "reasons": [reason],
            "error_message": message,
            "plan_digest": None,
            "checks": None,
            "outputs": None,
            "preserved_paths": [],
            "scaffold_only": False,
            "files": None,
        }

    required = {
        "version", "kit_version", "target_root_sha256", "template_digests",
        "input_snapshot", "checks", "scaffold_only", "outputs", "preserved_paths", "plan_digest",
    }
    optional = {"policy_digest"}
    if (
        not isinstance(plan_data, dict)
        or not required.issubset(plan_data.keys())
        or (set(plan_data.keys()) - required - optional)
        or type(plan_data.get("version")) is not int
        or plan_data.get("version") != 1
        or not isinstance(plan_data.get("kit_version"), str)
        or not plan_data["kit_version"].strip()
        or not _is_sha256_hex(plan_data.get("target_root_sha256"))
        or not _is_sha256_hex(plan_data.get("plan_digest"))
        or type(plan_data.get("scaffold_only")) is not bool
        or not isinstance(plan_data.get("template_digests"), dict)
        or not all(
            isinstance(k, str) and bool(k) and isinstance(v, str) and bool(v)
            for k, v in plan_data["template_digests"].items()
        )
        or not isinstance(plan_data.get("input_snapshot"), dict)
        or not all(
            isinstance(k, str) and bool(k) and (v is None or isinstance(v, str))
            for k, v in plan_data["input_snapshot"].items()
        )
        or not isinstance(plan_data.get("outputs"), dict)
        or not all(
            isinstance(k, str) and bool(k) and _is_sha256_hex(v)
            for k, v in plan_data["outputs"].items()
        )
        or not isinstance(plan_data.get("preserved_paths"), list)
        or not all(isinstance(p, str) and bool(p) for p in plan_data["preserved_paths"])
    ):
        return _fail("invalid_plan_artifact", "Invalid install plan artifact structure.")

    if "policy_digest" in plan_data:
        pd = plan_data["policy_digest"]
        if pd is not None and not _is_sha256_hex(pd):
            return _fail("invalid_plan_artifact", "Invalid install plan policy_digest.")

    if compute_plan_digest(plan_data) != plan_data["plan_digest"]:
        return _fail("invalid_plan_digest", "Plan digest mismatch (plan was tampered with).")

    checks = plan_data["checks"]
    if not isinstance(checks, list):
        return _fail("invalid_plan_artifact", "Plan checks must be a list.")
    seen_ids = set()
    for item in checks:
        if (
            not isinstance(item, dict)
            or set(item.keys()) != {"id", "argv"}
            or not isinstance(item["id"], str)
            or not item["id"].strip()
            or item["id"] in seen_ids
            or not isinstance(item["argv"], list)
            or not item["argv"]
            or not all(isinstance(arg, str) and bool(arg) and "\0" not in arg for arg in item["argv"])
        ):
            return _fail("invalid_plan_artifact", "Invalid check entry in install plan.")
        seen_ids.add(item["id"])

    if plan_data["scaffold_only"] and checks:
        return _fail("invalid_plan_artifact", "Scaffold-only plan cannot contain checks.")
    if not plan_data["scaffold_only"] and not checks:
        return _fail("invalid_plan_artifact", "Plan has no checks and is not marked scaffold_only.")

    preserved_paths = plan_data["preserved_paths"]
    plan_snapshot = plan_data["input_snapshot"]
    plan_outputs = plan_data["outputs"]
    if (
        preserved_paths != sorted(set(preserved_paths))
        or not set(preserved_paths).issubset({"AGENTS.md", BUNDLE_DIR})
        or "AGENTS.md" not in plan_snapshot
        or FOLDER not in plan_snapshot
        or plan_snapshot[FOLDER] not in (None, "DIR")
    ):
        return _fail("invalid_plan_artifact", "Invalid preserved_paths in install plan.")
    if "AGENTS.md" in preserved_paths:
        if plan_snapshot.get("AGENTS.md") is None or "AGENTS.md" in plan_outputs:
            return _fail("invalid_plan_artifact", "Inconsistent preserved_paths for existing AGENTS.md.")
    else:
        if plan_snapshot.get("AGENTS.md") is not None or "AGENTS.md" not in plan_outputs:
            return _fail("invalid_plan_artifact", "Inconsistent preserved_paths for generated AGENTS.md.")
    bundle_preserved = BUNDLE_DIR in preserved_paths
    if bundle_preserved != (plan_snapshot[FOLDER] == "DIR"):
        return _fail("invalid_plan_artifact", _PRESERVED_DIFFER)

    if effective_policy is not None:
        computed_pol = _canonical_sha256(effective_policy)
        if policy_digest is not None and policy_digest != computed_pol:
            return _fail("plan_policy_mismatch", "Policy digest mismatch with effective policy.")
        policy_digest = computed_pol

    plan_pol_digest = plan_data.get("policy_digest")
    if check_policy_digest or policy_digest is not None or effective_policy is not None or plan_pol_digest is not None:
        if plan_pol_digest is not None and effective_policy is None:
            if policy_digest is None:
                return _fail("missing_required_policy", "Plan requires --policy matching its policy_digest.")
            if policy_digest != plan_pol_digest:
                return _fail("plan_policy_mismatch", "Policy digest mismatch between plan and current --policy.")
            return _fail("missing_required_policy", "Effective policy is required to verify a policy-bound plan.")
        if plan_pol_digest != policy_digest:
            return _fail("plan_policy_mismatch", "Policy digest mismatch between plan and current --policy.")

    target = Path(root).resolve(strict=True)
    if plan_data["target_root_sha256"] != compute_target_root_sha256(target):
        return _fail("plan_target_root_mismatch", "Plan target_root_sha256 does not match the chosen target directory.")

    if plan_data["template_digests"] != compute_template_digests():
        return _fail("stale_plan_templates_changed", "Kit templates changed since the plan was created; re-run plan.")

    live_snapshot = compute_input_snapshot(target)
    live_layout = inspect_harness_layout(target, kit_root=KIT)
    if not allow_applied:
        if plan_snapshot != live_snapshot:
            return _fail(
                "stale_plan_inputs_changed",
                "Target manifests, lockfiles, or guides changed since the plan was created; re-run plan.",
            )
    else:
        if set(plan_snapshot.keys()) != set(live_snapshot.keys()):
            return _fail(
                "stale_plan_inputs_changed",
                "Target manifests, lockfiles, or guides changed since the plan was created; re-run plan.",
            )
        gate_present = live_layout["exists"] and not live_layout["bundle_only"]
        for key, expected_val in plan_snapshot.items():
            live_val = live_snapshot[key]
            if key == FOLDER:
                if bundle_preserved:
                    folder_ok = live_val == "DIR"
                else:
                    # A bundle-only .agent-harness that appeared after planning is drift, not an install.
                    folder_ok = live_val is None or (live_val == "DIR" and gate_present)
                if not folder_ok:
                    return _fail(
                        "stale_plan_inputs_changed",
                        "Target manifests, lockfiles, or guides changed since the plan was created; re-run plan.",
                    )
            elif key == "AGENTS.md" and "AGENTS.md" in plan_outputs and gate_present:
                # Post-apply AGENTS.md content is verified explicitly against plan['outputs'] in Step 3.
                continue
            elif live_val != expected_val:
                return _fail(
                    "stale_plan_inputs_changed",
                    "Target manifests, lockfiles, or guides changed since the plan was created; re-run plan.",
                )

    requested = [c["id"] for c in checks]
    live_inventory = inspect_root(target)
    if set(requested) - live_inventory["candidates"].keys():
        return _fail(
            "stale_plan_checks_changed",
            "Resolved check commands changed since the plan was created; re-run plan.",
        )
    live_checks = [{"id": key, "argv": live_inventory["candidates"][key]} for key in requested]
    if live_checks != checks:
        return _fail(
            "stale_plan_checks_changed",
            "Resolved check commands changed since the plan was created; re-run plan.",
        )

    try:
        if not allow_applied:
            files = render(
                target,
                live_inventory,
                requested,
                effective_policy=effective_policy,
                policy_digest=policy_digest,
                active_exceptions=active_exceptions,
            )
        else:
            files = _render_files(
                live_inventory,
                requested,
                include_agents_md="AGENTS.md" not in preserved_paths,
                effective_policy=effective_policy,
                policy_digest=policy_digest,
                active_exceptions=active_exceptions,
            )
    except ValueError as exc:
        return _fail("stale_plan_outputs_changed", str(exc))

    live_outputs = {name: _sha256_bytes(contents.encode("utf-8")) for name, contents in sorted(files.items())}
    if live_outputs != plan_outputs:
        return _fail(
            "stale_plan_outputs_changed",
            "Rendered outputs differ from the reviewed plan; re-run plan.",
        )
    if not allow_applied:
        live_preserved = sorted(
            (["AGENTS.md"] if "AGENTS.md" not in files else [])
            + ([BUNDLE_DIR] if live_layout["bundle_only"] else [])
        )
        if live_preserved != preserved_paths:
            return _fail("stale_plan_preserved_paths_changed", _PRESERVED_DIFFER)
    for rel_path in plan_outputs:
        try:
            validate_output_path(target, rel_path)
        except ValueError as exc:
            return _fail("invalid_plan_artifact", str(exc))

    return {
        "valid": True,
        "reasons": [],
        "error_message": None,
        "plan_digest": plan_data["plan_digest"],
        "checks": checks,
        "outputs": plan_outputs,
        "preserved_paths": preserved_paths,
        "scaffold_only": plan_data["scaffold_only"],
        "files": files,
    }


def verify_plan_and_render(root, plan_data, policy_digest=None, *, effective_policy=None, active_exceptions=None):
    """Verify exact plan integrity and current inputs before writing any file."""
    result = validate_plan_artifact(
        root,
        plan_data,
        policy_digest=policy_digest,
        effective_policy=effective_policy,
        active_exceptions=active_exceptions,
        check_policy_digest=True,
        allow_applied=False,
    )
    if not result["valid"]:
        raise ValueError(result["error_message"])
    return result["files"]


ACTION_ALLOWED_OPTIONS = {
    "assess": frozenset(),
    "plan": frozenset({"check", "scaffold_only", "plan_out", "policy"}),
    "apply": frozenset({"plan", "policy"}),
    "status": frozenset({"plan", "policy", "receipt", "approval", "require_approval", "mandatory_check"}),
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
    parser.add_argument("--policy", type=Path, help="team policy JSON path (optional for plan/apply/status)")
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
        pol_dig = None
        pol_excs = None
        if args.policy:
            pol, pol_dig, pol_excs = resolve_effective_policy(args.policy.read_bytes())
        print(json.dumps(diagnose_harness(root, policy=pol, policy_digest=pol_dig, active_exceptions=pol_excs), indent=2))
        return
    if args.action == "upgrade-plan":
        pol = None
        pol_dig = None
        pol_excs = None
        if args.policy:
            pol, pol_dig, pol_excs = resolve_effective_policy(args.policy.read_bytes())
        uplan = plan_upgrade(args.target, policy=pol, policy_digest=pol_dig, active_exceptions=pol_excs)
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
            _, pol_dig, _ = resolve_effective_policy(args.policy.read_bytes())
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

        eff_pol = None
        policy_digest = None
        active_excs = None
        if args.policy:
            eff_pol, policy_digest, active_excs = resolve_effective_policy(args.policy.read_bytes())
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
            policy_digest=policy_digest,
            effective_policy=eff_pol,
            active_exceptions=active_excs,
            receipt_path=args.receipt,
            approval_path=args.approval,
        )
        print(json.dumps(status_data, indent=2))
        return
    data = inspect_root(root)
    if args.action == "assess":
        print(json.dumps(data, indent=2))
        return
    root = validate_target_root(args.target, kit_root=KIT)
    eff_pol = None
    policy_digest = None
    active_excs = None
    if args.policy:
        eff_pol, policy_digest, active_excs = resolve_effective_policy(args.policy.read_bytes())

    if args.action == "plan":
        plan_artifact, files = build_plan_artifact(
            root,
            data,
            args.check,
            scaffold_only=args.scaffold_only,
            policy_digest=policy_digest,
            effective_policy=eff_pol,
            active_exceptions=active_excs,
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
        files = verify_plan_and_render(
            root,
            plan_data,
            policy_digest=policy_digest,
            effective_policy=eff_pol,
            active_exceptions=active_excs,
        )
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
