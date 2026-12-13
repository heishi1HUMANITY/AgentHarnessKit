"""Portable project-local skill bundling and cross-session discovery without replacing guides."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re

from tools.installer import BUNDLE_DIR, inspect_skill_bundle, validate_output_path, validate_target_root

KIT = Path(__file__).resolve().parents[1]
PORTABLE_BUNDLE_SUFFIXES = frozenset({".md", ".json", ".yml", ".yaml", ".txt"})
DEFAULT_BUNDLE_SKILLS = (
    "project-assessment",
    "verification-gate",
    "harness-audit",
    "harness-improvement",
)
_PY_INVOCATION_RE = re.compile(
    r'(\b(?:python(?:3(?:\.\d+)?)?|py|\{python\})(?:\s+(?:-(?:[BEIOPSsuvbqid]|OO|bb)|-[XW](?:\s+\S+|\S+)))*)'
    r'\s+(?:"([^"\n]+\.py)"|([^\s`\'"\)\]\,;]+\.py))(?=\s|`|$|[.,;:\'"\)\]])'
)


def _sha256_text(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _rewrite_kit_python_invocations(text):
    """Rewrite unprefixed kit-relative Python script commands in bundled Markdown to '<KIT>/<rel>'."""
    def _replace(match):
        prefix = match.group(1)
        raw_script = match.group(2) if match.group(2) is not None else match.group(3)
        norm = raw_script.replace("\\", "/")
        if norm.startswith("./"):
            norm = norm[2:]
        if (
            not norm
            or norm.startswith("/")
            or norm.startswith("<")
            or norm.startswith(".agent-harness/")
            or ".." in Path(norm).parts
        ):
            return match.group(0)
        candidate = (KIT / norm).resolve()
        if candidate.is_file() and candidate.is_relative_to(KIT) and candidate.suffix.lower() == ".py":
            rel_posix = candidate.relative_to(KIT).as_posix()
            return f'{prefix} "<KIT>/{rel_posix}"'
        return match.group(0)

    return _PY_INVOCATION_RE.sub(_replace, text)


def _transform_bundled_markdown(cur, raw):
    """Rewrite non-portable kit links and local script invocations; return (transformed_text, portable_targets)."""
    discovered = []

    def _replace_link(match):
        label, link = match.group(1), match.group(2)
        if "://" in link or link.startswith("#"):
            return match.group(0)
        link_path = link.partition("#")[0]
        if not link_path:
            return match.group(0)
        target = (cur.parent / link_path).resolve()
        if not target.is_file() or not target.is_relative_to(KIT):
            return match.group(0)
        t_rel = target.relative_to(KIT).as_posix()
        if target.suffix.lower() not in PORTABLE_BUNDLE_SUFFIXES:
            cleaned_label = label.strip("` ")
            if cleaned_label in {target.name, t_rel}:
                return f"`<KIT>/{t_rel}`"
            return f"{label} (`<KIT>/{t_rel}`)"
        discovered.append(target)
        return match.group(0)

    rewritten = re.sub(r"(?<!!)\[([^\]]+)\]\(([^)]+)\)", _replace_link, raw)
    rewritten = _rewrite_kit_python_invocations(rewritten)
    return rewritten, discovered


def _collect_transitive_files(skills):
    """Collect selected SKILL.md files and portable transitive references inside KIT (never Python modules)."""
    queue = []
    for name in skills:
        skill_path = (KIT / "skills" / name / "SKILL.md").resolve()
        if not skill_path.is_file() or not skill_path.is_relative_to(KIT):
            raise ValueError(f"Unknown skill: {name}")
        queue.append(skill_path)

    collected = {}
    while queue:
        cur = queue.pop(0)
        if cur.suffix.lower() not in PORTABLE_BUNDLE_SUFFIXES:
            continue
        rel = cur.relative_to(KIT).as_posix()
        if rel in collected:
            continue
        raw = cur.read_text(encoding="utf-8")
        if cur.suffix.lower() == ".md":
            transformed, targets = _transform_bundled_markdown(cur, raw)
            collected[rel] = transformed
            for target in targets:
                t_rel = target.relative_to(KIT).as_posix()
                if t_rel not in collected:
                    queue.append(target)
        else:
            collected[rel] = raw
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
        "## Running CLI tools vs. Python-free sessions",
        "",
        "- **External-kit CLI sessions**: This bundle intentionally ships portable Markdown guidance, patterns, and JSON schemas only (no copied Python tools). Run CLI helpers (`assess`, `plan`, `apply`, `status`, `diagnose`, `upgrade-plan`, `upgrade`) from a separate AgentHarnessKit checkout via `python \"<KIT>/tools/kit.py\" ...`.",
        "- **Python-free target sessions**: Follow the bundled skills, `patterns/gate.md`, and `schemas/` directly with the target project's native build and test runner without requiring Python or an external kit checkout.",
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
    res = inspect_skill_bundle(target_root, kit_root=KIT)
    return {"valid": res["valid"], "errors": res["errors"]}
