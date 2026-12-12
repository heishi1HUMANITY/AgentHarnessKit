"""Path confinement, staged atomic-style installation, and safe partial-install recovery."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import stat

KIT = Path(__file__).resolve().parents[1]
FOLDER = ".agent-harness"


def _is_reparse_or_symlink(path):
    try:
        info = path.lstat()
        return stat.S_ISLNK(info.st_mode) or bool(
            getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
        )
    except OSError:
        return False


def _looks_like_kit_tree(directory):
    return (
        (directory / "tools/kit.py").is_file()
        and (directory / "templates/verify.py").is_file()
        and (directory / "skills").is_dir()
    )


def validate_target_root(target_path, kit_root=None):
    """Resolve target_path and reject kit trees, nested kit subdirs, home, filesystem root, and symlinks."""
    raw = Path(target_path)
    if _is_reparse_or_symlink(raw):
        raise ValueError("Refusing symlink or reparse-point target root.")
    root = raw.resolve(strict=True)
    if not root.is_dir():
        raise ValueError("Expected a project directory.")
    effective_kit = (kit_root or KIT).resolve()
    if root == effective_kit or root.is_relative_to(effective_kit):
        raise ValueError("Choose a target project separate from and outside the kit tree.")
    for ancestor in (root, *root.parents):
        if _looks_like_kit_tree(ancestor):
            raise ValueError("Choose a target project outside any AgentHarnessKit copy.")
    if root.parent == root or root == Path.home().resolve():
        raise ValueError("Choose a target project separate from home and filesystem root.")
    return root


def validate_output_path(root, rel_path):
    """Ensure rel_path stays strictly inside root without traversing symlinks or '..'."""
    if not isinstance(rel_path, str) or not rel_path or "\0" in rel_path:
        raise ValueError(f"Invalid output path: {rel_path!r}")
    p = Path(rel_path)
    if p.is_absolute() or p.drive or p.root or ".." in p.parts:
        raise ValueError(f"Output path escapes target root: {rel_path}")
    resolved_root = Path(root).resolve(strict=True)
    cur = resolved_root
    for part in p.parts:
        cur = cur / part
        if os.path.lexists(cur) and _is_reparse_or_symlink(cur):
            raise ValueError(f"Refusing symlink or reparse point in output path: {rel_path}")
    resolved = (resolved_root / p).resolve()
    if resolved == resolved_root or not resolved.is_relative_to(resolved_root):
        raise ValueError(f"Resolved output path escapes target root: {rel_path}")
    return resolved_root / p


def install_staged(root, files, fail_after=None):
    """Validate all paths and conflicts first, then write files and report exact outcomes."""
    root = Path(root).resolve(strict=True)
    validated = [(name, validate_output_path(root, name), contents) for name, contents in files.items()]

    # Recheck conflicts immediately before any mutation
    if os.path.lexists(root / FOLDER):
        raise ValueError(f"{FOLDER} already exists. Inspect or recover it before retrying.")
    for name, dest, _ in validated:
        if os.path.lexists(dest):
            raise ValueError(f"Target path '{name}' already exists (created after planning).")

    preserved = ["AGENTS.md"] if "AGENTS.md" not in files and os.path.lexists(root / "AGENTS.md") else []
    added = []
    try:
        (root / FOLDER).mkdir()
        for idx, (name, dest, contents) in enumerate(validated):
            if fail_after is not None and idx >= fail_after:
                raise OSError(f"Simulated write failure at position {idx} ({name})")
            with dest.open("x", encoding="utf-8", newline="\n") as handle:
                handle.write(contents)
            added.append(name)
        return {
            "status": "APPLIED",
            "added": added,
            "preserved": preserved,
            "incomplete": False,
            "failed_path": None,
            "error": None,
        }
    except OSError as exc:
        failed_path = validated[len(added)][0] if len(added) < len(validated) else FOLDER
        return {
            "status": "INCOMPLETE",
            "added": added,
            "preserved": preserved,
            "incomplete": True,
            "failed_path": failed_path,
            "error": str(exc),
        }


def _sha256_file(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def recover_partial_install(root, plan_data=None, apply=False):
    """Safely inspect or remove only proven kit-owned partial install artifacts."""
    root = Path(root).resolve(strict=True)
    harness_dir = root / FOLDER
    tpl_verify_sha = hashlib.sha256((KIT / "templates/verify.py").read_bytes()).hexdigest()
    tpl_agents_sha = hashlib.sha256((KIT / "templates/AGENTS.md").read_bytes()).hexdigest()
    plan_outputs = (plan_data or {}).get("outputs") or {}

    would_remove = []
    preserved = []

    if os.path.lexists(harness_dir):
        if _is_reparse_or_symlink(harness_dir) or not harness_dir.is_dir():
            preserved.append(FOLDER)
        else:
            for item in sorted(harness_dir.iterdir(), key=lambda p: p.name):
                rel = f"{FOLDER}/{item.name}"
                if _is_reparse_or_symlink(item) or not item.is_file():
                    preserved.append(rel)
                    continue
                item_sha = _sha256_file(item)
                if item.name == "verify.py" and item_sha in {tpl_verify_sha, plan_outputs.get(rel)}:
                    would_remove.append(rel)
                elif item.name == "checks.json":
                    if plan_outputs.get(rel) == item_sha:
                        would_remove.append(rel)
                    elif not plan_data:
                        try:
                            parsed = json.loads(item.read_text(encoding="utf-8"))
                            if isinstance(parsed, dict) and parsed.get("version") in (1, 2) and isinstance(parsed.get("checks"), list):
                                would_remove.append(rel)
                            else:
                                preserved.append(rel)
                        except (OSError, ValueError):
                            preserved.append(rel)
                    else:
                        preserved.append(rel)
                else:
                    preserved.append(rel)

    agents_path = root / "AGENTS.md"
    if os.path.lexists(agents_path):
        if not _is_reparse_or_symlink(agents_path) and agents_path.is_file():
            if plan_outputs.get("AGENTS.md") == tpl_agents_sha and _sha256_file(agents_path) == tpl_agents_sha:
                would_remove.append("AGENTS.md")
            else:
                preserved.append("AGENTS.md")
        else:
            preserved.append("AGENTS.md")

    if not apply:
        return {
            "status": "PREVIEW",
            "would_remove": would_remove,
            "preserved": preserved,
            "mutated": False,
        }

    removed = []
    for rel in would_remove:
        target_file = validate_output_path(root, rel)
        if target_file.is_file():
            target_file.unlink()
            removed.append(rel)
    if harness_dir.is_dir() and not any(harness_dir.iterdir()):
        harness_dir.rmdir()
        removed.append(FOLDER)

    return {
        "status": "RECOVERED",
        "removed": removed,
        "preserved": preserved,
        "mutated": bool(removed),
    }
