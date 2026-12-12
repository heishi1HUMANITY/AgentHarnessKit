"""Portable project-local skill bundling and cross-session discovery without replacing guides."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re

from tools.installer import validate_output_path, validate_target_root

KIT = Path(__file__).resolve().parents[1]
BUNDLE_DIR = ".agent-harness/kit"
DEFAULT_BUNDLE_SKILLS = (
    "project-assessment",
    "verification-gate",
    "harness-audit",
    "harness-improvement",
)


def _sha256_text(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _collect_transitive_files(skills):
    """Collect selected SKILL.md files and all transitive local relative references inside KIT."""
    queue = []
    for name in skills:
        skill_path = (KIT / "skills" / name / "SKILL.md").resolve()
        if not skill_path.is_file() or not skill_path.is_relative_to(KIT):
            raise ValueError(f"Unknown skill: {name}")
        queue.append(skill_path)

    collected = {}
    while queue:
        cur = queue.pop(0)
        rel = cur.relative_to(KIT).as_posix()
        if rel in collected:
            continue
        raw = cur.read_text(encoding="utf-8")
        collected[rel] = raw
        if cur.suffix.lower() == ".md":
            for link in re.findall(r"\]\(([^)]+)\)", raw):
                if "://" in link or link.startswith("#"):
                    continue
                target = (cur.parent / link.partition("#")[0]).resolve()
                if target.is_file() and target.is_relative_to(KIT):
                    t_rel = target.relative_to(KIT).as_posix()
                    if t_rel not in collected:
                        queue.append(target)
    return collected


def _render_index_md(skills):
    lines = [
        "# AgentHarnessKit Project Entry Point",
        "",
        "Portable local skills bundled for fresh sessions (no global config or absolute paths required).",
        "",
        "## Bundled skills",
        "",
    ]
    for name in skills:
        lines.append(f"- [{name}](skills/{name}/SKILL.md)")
    lines.extend([
        "",
        "## Quick-start prompts",
        "",
        "- **Read-only assessment**: `Read .agent-harness/kit/INDEX.md and use project-assessment without modifying files or running scripts.`",
        "- **New or existing adoption**: `Read .agent-harness/kit/INDEX.md and use verification-gate to preview and verify checks.`",
        "- **Audit or improve**: `Read .agent-harness/kit/INDEX.md and use harness-audit or harness-improvement.`",
        "",
    ])
    return "\n".join(lines)


def plan_skill_bundle(target_root, skills=None, kit_version="0.2.0"):
    """Plan a portable project-local skill bundle without mutating target_root."""
    root = validate_target_root(target_root, kit_root=KIT)
    chosen = list(skills or DEFAULT_BUNDLE_SKILLS)
    transitive = _collect_transitive_files(chosen)

    files = {}
    managed = {}
    for rel, content in sorted(transitive.items()):
        dest_rel = f"{BUNDLE_DIR}/{rel}"
        files[dest_rel] = content
        managed[dest_rel] = _sha256_text(content)

    index_md = _render_index_md(chosen)
    files[f"{BUNDLE_DIR}/INDEX.md"] = index_md
    managed[f"{BUNDLE_DIR}/INDEX.md"] = _sha256_text(index_md)

    manifest = {
        "version": 1,
        "kit_version": kit_version,
        "skills": chosen,
        "managed_files": managed,
    }
    files[f"{BUNDLE_DIR}/manifest.json"] = json.dumps(manifest, indent=2) + "\n"

    snippet = (
        "## AgentHarnessKit\n\n"
        f"See [{BUNDLE_DIR}/INDEX.md]({BUNDLE_DIR}/INDEX.md) for local assessment, verification, audit, and improvement skills.\n"
    )
    agents_exists = os.path.lexists(root / "AGENTS.md")
    preserved = ["AGENTS.md"] if agents_exists else []
    if not agents_exists:
        files["AGENTS.md"] = "# Project Agent Guide\n\n" + snippet

    return {
        "status": "PREVIEW",
        "root": str(root),
        "skills": chosen,
        "files": files,
        "preserved": preserved,
        "proposed_guide_snippet": snippet if agents_exists else None,
        "mutated": False,
    }


def apply_skill_bundle(target_root, skills=None, apply=False):
    """Preview or idempotently install the portable skill bundle without overwriting user files."""
    plan = plan_skill_bundle(target_root, skills=skills)
    if not apply:
        return plan

    root = Path(plan["root"])
    written = []
    unchanged = []
    conflicts = []

    for rel, content in sorted(plan["files"].items()):
        dest = validate_output_path(root, rel)
        dest.parent.mkdir(parents=True, exist_ok=True)
        if os.path.lexists(dest):
            existing = dest.read_text(encoding="utf-8") if dest.is_file() else None
            if existing == content:
                unchanged.append(rel)
            else:
                conflicts.append(rel)
            continue
        with dest.open("x", encoding="utf-8", newline="\n") as handle:
            handle.write(content)
        written.append(rel)

    return {
        "status": "CONFLICT" if conflicts else "APPLIED",
        "root": str(root),
        "skills": plan["skills"],
        "written": written,
        "unchanged": unchanged,
        "conflicts": conflicts,
        "preserved": plan["preserved"],
        "proposed_guide_snippet": plan["proposed_guide_snippet"],
        "mutated": bool(written),
    }


def verify_distributed_bundle(target_root):
    """Verify that a bundled skill layout resolves cleanly from a moved or fresh checkout."""
    root = Path(target_root).resolve(strict=True)
    bundle_root = (root / BUNDLE_DIR).resolve()
    errors = []

    index_path = bundle_root / "INDEX.md"
    manifest_path = bundle_root / "manifest.json"
    if not index_path.is_file():
        errors.append(f"Missing {BUNDLE_DIR}/INDEX.md")
    if not manifest_path.is_file():
        errors.append(f"Missing {BUNDLE_DIR}/manifest.json")
    if errors:
        return {"valid": False, "errors": errors}

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    for skill_name in manifest.get("skills", []):
        skill_file = bundle_root / "skills" / skill_name / "SKILL.md"
        if not skill_file.is_file():
            errors.append(f"Missing bundled skill: {skill_name}")
        elif f"name: {skill_name}" not in skill_file.read_text(encoding="utf-8"):
            errors.append(f"Skill frontmatter mismatch: {skill_name}")

    kit_str = str(KIT)
    for md_file in sorted(bundle_root.rglob("*.md")):
        text = md_file.read_text(encoding="utf-8")
        if kit_str in text:
            errors.append(f"Absolute developer kit path leaked in {md_file.relative_to(root).as_posix()}")
        for link in re.findall(r"\]\(([^)]+)\)", text):
            if "://" in link or link.startswith("#"):
                continue
            target = (md_file.parent / link.partition("#")[0]).resolve()
            if not target.is_relative_to(bundle_root) or not target.exists():
                errors.append(f"Broken bundle link in {md_file.relative_to(root).as_posix()}: {link}")

    return {"valid": len(errors) == 0, "errors": errors}
