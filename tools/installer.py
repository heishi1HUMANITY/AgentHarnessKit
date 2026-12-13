"""Path confinement, staged atomic-style installation, and safe partial-install recovery."""
from __future__ import annotations

import ast
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shlex
import stat
import sys

KIT = Path(__file__).resolve().parents[1]
FOLDER = ".agent-harness"
BUNDLE_SUBDIR = "kit"
BUNDLE_DIR = f"{FOLDER}/{BUNDLE_SUBDIR}"
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def _is_reparse_or_symlink(path):
    try:
        info = path.lstat()
        return stat.S_ISLNK(info.st_mode) or bool(
            getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
        )
    except OSError:
        return False


def _is_regular_file(path):
    try:
        info = path.lstat()
        return stat.S_ISREG(info.st_mode) and not (
            getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
        )
    except OSError:
        return False


def _is_safe_single_segment(name):
    if not isinstance(name, str) or not name or "\0" in name:
        return False
    if "/" in name or "\\" in name or name in (".", ".."):
        return False
    return Path(name).parts == (name,)


def _is_canonical_bundle_relpath(rel):
    if not isinstance(rel, str) or not rel or "\0" in rel or "\\" in rel:
        return False
    prefix = f"{BUNDLE_DIR}/"
    if not rel.startswith(prefix) or rel.endswith("/") or "//" in rel:
        return False
    pp = PurePosixPath(rel)
    if pp.is_absolute() or ".." in pp.parts or "." in pp.parts:
        return False
    return pp.as_posix() == rel and len(pp.parts) >= 3


def _has_symlink_component(root, rel_posix):
    cur = root
    for part in PurePosixPath(rel_posix).parts:
        cur = cur / part
        if os.path.lexists(cur) and _is_reparse_or_symlink(cur):
            return True
    return False


_PYTHON_BOOL_FLAGS = frozenset(
    {"-B", "-E", "-I", "-O", "-OO", "-P", "-S", "-s", "-u", "-v", "-b", "-bb", "-q", "-i", "-d"}
)
_PYTHON_VALUE_FLAGS = frozenset({"-X", "-W"})
_PYTHON_LAUNCHER_RE = re.compile(r"^(?:python(?:3(?:\.\d+)?)?(?:\.exe)?|py(?:\.exe)?|\{python\})$", re.IGNORECASE)
_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_SHELL_SEPARATORS = frozenset({";", "&&", "||", "|"})
_REDIR_OPS = frozenset({">", ">>", "<", "1>", "1>>", "2>", "2>>", "&>", "&>>", "<&", ">&"})
_ATTACHED_REDIR_RE = re.compile(r"^(?:[0-9]*>>?|[0-9]*<&|[0-9]*>&|&>>?).+$")
_DIRECT_BUNDLE_PY_RE = re.compile(r"(?:\./)?\.agent-harness/kit/[A-Za-z0-9_./-]+\.py\b")


def _flush_fenced_lines(block_lines):
    """Join shell backslash continuations inside a fenced code block into logical lines."""
    out = []
    acc = ""
    start_no = None
    for lineno, raw_line in block_lines:
        stripped = raw_line.strip()
        if not acc:
            if not stripped or stripped.startswith("#"):
                continue
            start_no = lineno
            piece = stripped
        else:
            piece = stripped
        if piece.endswith("\\") and not piece.endswith("\\\\"):
            acc = f"{acc} {piece[:-1].rstrip()}".strip() if acc else piece[:-1].rstrip()
        else:
            combined = f"{acc} {piece}".strip() if acc else piece
            if combined and not combined.startswith("#"):
                out.append((start_no, combined, "fence"))
            acc = ""
            start_no = None
    if acc:
        out.append((start_no, acc, "fence"))
    return out


def extract_markdown_code_snippets(text):
    """Extract (lineno, snippet, kind) from fenced code blocks and non-fenced inline code spans."""
    snippets = []
    in_fence = False
    fence_char = ""
    fence_len = 0
    block_lines = []

    for lineno, line in enumerate(text.splitlines(), 1):
        if not in_fence:
            fence_m = re.match(r"^\s*(`{3,}|~{3,})(.*)$", line)
            if fence_m:
                in_fence = True
                fence_char = fence_m.group(1)[0]
                fence_len = len(fence_m.group(1))
                block_lines = []
                continue
            idx = 0
            n = len(line)
            while idx < n:
                if line[idx] == "`":
                    ticks = 0
                    while idx + ticks < n and line[idx + ticks] == "`":
                        ticks += 1
                    delim = "`" * ticks
                    end = line.find(delim, idx + ticks)
                    if end != -1:
                        span = line[idx + ticks : end].strip()
                        if span:
                            snippets.append((lineno, span, "inline"))
                        idx = end + ticks
                        continue
                    idx += ticks
                else:
                    idx += 1
        else:
            if re.match(r"^\s*" + re.escape(fence_char) + r"{" + str(fence_len) + r",}\s*$", line):
                snippets.extend(_flush_fenced_lines(block_lines))
                in_fence = False
                block_lines = []
            else:
                block_lines.append((lineno, line))
    if in_fence and block_lines:
        snippets.extend(_flush_fenced_lines(block_lines))
    return snippets


def _strip_shell_redirections(tokens):
    """Remove shell redirection operators and target filenames while preserving <placeholder> args."""
    cleaned = []
    i = 0
    n = len(tokens)
    while i < n:
        tok = tokens[i]
        if tok in _REDIR_OPS:
            if i + 1 < n and tokens[i + 1] == "&" and i + 2 < n and tokens[i + 2].isdigit():
                i += 3
            elif i + 1 < n:
                i += 2
            else:
                i += 1
            continue
        if tok == "&" and i + 1 < n and tokens[i + 1].startswith(">"):
            if tokens[i + 1] in (">", ">>") and i + 2 < n:
                i += 3
            else:
                i += 2
            continue
        if _ATTACHED_REDIR_RE.match(tok):
            i += 1
            continue
        if tok.startswith("<") and len(tok) > 1 and ">" not in tok:
            i += 1
            continue
        cleaned.append(tok)
        i += 1
    return cleaned


def split_shell_commands(snippet):
    """Tokenize a shell command line into cleaned command argv lists, preserving <placeholder> args."""
    cleaned_line = re.sub(r"^(?:\$|PS>|>)+\s+", "", snippet.strip())
    if not cleaned_line:
        return []
    lexer = shlex.shlex(cleaned_line, posix=True, punctuation_chars=";|&")
    lexer.whitespace_split = True
    lexer.commenters = ""
    raw_tokens = list(lexer)
    segments = []
    current = []
    for tok in raw_tokens:
        if tok in _SHELL_SEPARATORS:
            if current:
                cleaned = _strip_shell_redirections(current)
                if cleaned:
                    segments.append(cleaned)
                current = []
        else:
            current.append(tok)
    if current:
        cleaned = _strip_shell_redirections(current)
        if cleaned:
            segments.append(cleaned)
    return segments


def parse_python_invocation(tokens):
    """Parse a Python CLI command token list into ('script'|'module', target_ref, argv) or None."""
    idx = 0
    while idx < len(tokens) and _ENV_ASSIGN_RE.match(tokens[idx]):
        idx += 1
    if idx >= len(tokens):
        return None
    head = tokens[idx]
    head_name = PurePosixPath(head.replace("\\", "/")).name
    if _PYTHON_LAUNCHER_RE.match(head_name):
        idx += 1
        while idx < len(tokens):
            tok = tokens[idx]
            if tok == "-c":
                return None
            if tok == "-m":
                if idx + 1 < len(tokens):
                    return ("module", tokens[idx + 1], tokens[idx + 2 :])
                return None
            if tok in _PYTHON_BOOL_FLAGS:
                idx += 1
                continue
            if tok in _PYTHON_VALUE_FLAGS:
                idx += 2
                continue
            if (tok.startswith("-X") or tok.startswith("-W")) and len(tok) > 2:
                idx += 1
                continue
            if tok.startswith("-"):
                idx += 1
                continue
            return ("script", tok, tokens[idx + 1 :])
        return None
    if len(tokens) - idx >= 2 and head_name in {"kit.py", "ticket_flow.py"}:
        return ("script", head, tokens[idx + 1 :])
    return None


def _walk_link_components_symlink_free(start_dir, link_path, boundary_dir):
    """Verify a relative Markdown link has no symlink/reparse components and never leaves boundary_dir."""
    if not isinstance(link_path, str) or not link_path or "\0" in link_path:
        return False, None
    raw = Path(link_path)
    if raw.is_absolute() or raw.drive or raw.root:
        return False, None
    boundary = Path(boundary_dir).resolve()
    cur = Path(start_dir)
    if _is_reparse_or_symlink(cur) or not cur.is_relative_to(boundary):
        return False, None
    for part in raw.parts:
        if part == ".":
            continue
        if part == "..":
            if cur == boundary or not cur.is_relative_to(boundary):
                return False, None
            cur = cur.parent
            if not cur.is_relative_to(boundary) or _is_reparse_or_symlink(cur):
                return False, None
        else:
            cur = cur / part
            if os.path.lexists(cur) and _is_reparse_or_symlink(cur):
                return False, None
    resolved = cur.resolve()
    if not resolved.is_relative_to(boundary) or not resolved.exists() or _is_reparse_or_symlink(resolved):
        return False, None
    return True, resolved


def _resolve_module_in_bundle(parts, search_root, bundle_root):
    """Resolve a dotted Python module path strictly inside bundle_root without following symlinks."""
    if not parts or not all(_is_safe_single_segment(p) for p in parts):
        return None
    boundary = Path(bundle_root).resolve()
    cur = Path(search_root)
    if _is_reparse_or_symlink(cur) or not cur.is_relative_to(boundary):
        return None
    for seg in parts[:-1]:
        cur = cur / seg
        if not os.path.lexists(cur) or _is_reparse_or_symlink(cur) or not cur.is_dir():
            return None
        if not cur.resolve().is_relative_to(boundary):
            return None
    leaf = parts[-1]
    py_cand = cur / f"{leaf}.py"
    if os.path.lexists(py_cand) and not _is_reparse_or_symlink(py_cand) and _is_regular_file(py_cand):
        if py_cand.resolve().is_relative_to(boundary):
            return "module"
    dir_cand = cur / leaf
    if os.path.lexists(dir_cand) and not _is_reparse_or_symlink(dir_cand) and dir_cand.is_dir():
        if dir_cand.resolve().is_relative_to(boundary):
            init_cand = dir_cand / "__init__.py"
            if os.path.lexists(init_cand) and not _is_reparse_or_symlink(init_cand) and _is_regular_file(init_cand):
                if init_cand.resolve().is_relative_to(boundary):
                    return "module"
            return "namespace_dir"
    return None


def _check_from_import_target(parts, names, search_root, bundle_root):
    kind = _resolve_module_in_bundle(parts, search_root, bundle_root)
    if kind == "module":
        return True
    if kind == "namespace_dir":
        if not names or any(alias.name == "*" for alias in names):
            return False
        return all(_resolve_module_in_bundle([*parts, alias.name], search_root, bundle_root) == "module" for alias in names)
    return False


def _check_bundled_python_file(py_file, bundle_root, root):
    """Statically verify a bundled Python file's syntax and imports resolve to stdlib or bundle_root."""
    rel_py = py_file.relative_to(root).as_posix()
    errors = []
    try:
        source = py_file.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return [f"Unreadable bundled Python file {rel_py}: {exc}"]
    try:
        tree = ast.parse(source, filename=str(py_file))
    except SyntaxError as exc:
        return [f"Unimportable bundled Python file {rel_py}: syntax error ({exc.msg})"]

    stdlib = set(sys.stdlib_module_names) | {"__future__"}
    boundary = Path(bundle_root).resolve()
    search_roots = [boundary]
    if py_file.parent != boundary and py_file.parent.is_relative_to(boundary):
        search_roots.append(py_file.parent)

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                parts = alias.name.split(".")
                if parts[0] in stdlib:
                    continue
                if not any(_resolve_module_in_bundle(parts, sr, boundary) == "module" for sr in search_roots):
                    errors.append(f"Unimportable bundled Python file {rel_py}: unresolved import '{alias.name}'")
        elif isinstance(node, ast.ImportFrom):
            if node.level > 0:
                base = py_file.parent
                escaped = False
                for _ in range(node.level - 1):
                    if base == boundary or not base.is_relative_to(boundary):
                        escaped = True
                        break
                    base = base.parent
                    if not base.is_relative_to(boundary) or _is_reparse_or_symlink(base):
                        escaped = True
                        break
                if escaped:
                    errors.append(f"Unimportable bundled Python file {rel_py}: relative import escapes bundle root")
                    continue
                if base == boundary:
                    root_init = boundary / "__init__.py"
                    if _is_reparse_or_symlink(root_init) or not _is_regular_file(root_init):
                        errors.append(
                            f"Unimportable bundled Python file {rel_py}: relative import targets non-package bundle root"
                        )
                        continue
                if node.module:
                    parts = node.module.split(".")
                    if not _check_from_import_target(parts, node.names, base, boundary):
                        errors.append(
                            f"Unimportable bundled Python file {rel_py}: unresolved relative import '{'.' * node.level}{node.module}'"
                        )
                else:
                    base_init = base / "__init__.py"
                    has_init = (
                        not _is_reparse_or_symlink(base_init)
                        and _is_regular_file(base_init)
                        and base_init.resolve().is_relative_to(boundary)
                    )
                    if not has_init:
                        if (
                            not node.names
                            or any(alias.name == "*" for alias in node.names)
                            or not all(
                                _resolve_module_in_bundle([alias.name], base, boundary) == "module"
                                for alias in node.names
                            )
                        ):
                            errors.append(
                                f"Unimportable bundled Python file {rel_py}: unresolved relative import '{'.' * node.level}'"
                            )
            else:
                if not node.module:
                    continue
                parts = node.module.split(".")
                if parts[0] in stdlib:
                    continue
                if not any(_check_from_import_target(parts, node.names, sr, boundary) for sr in search_roots):
                    errors.append(
                        f"Unimportable bundled Python file {rel_py}: unresolved import 'from {node.module} import ...'"
                    )
    return errors


def _check_bundled_markdown_tool_paths(md_file, text, bundle_root, root):
    """Reject broken local Python tool paths in bundled Markdown code blocks, inline code, and paths."""
    rel_md = md_file.relative_to(root).as_posix()
    boundary = Path(bundle_root).resolve()
    errors = []

    for lineno, snippet, _kind in extract_markdown_code_snippets(text):
        try:
            commands = split_shell_commands(snippet)
        except ValueError:
            continue
        for cmd in commands:
            inv = parse_python_invocation(cmd)
            if inv is None:
                continue
            mode, target_ref, _args = inv
            if mode == "module":
                if target_ref == "tools" or target_ref.startswith("tools."):
                    parts = target_ref.split(".")
                    if _resolve_module_in_bundle(parts, boundary, boundary) != "module":
                        errors.append(f"Broken local tool path in {rel_md}:{lineno}: -m {target_ref}")
                continue
            norm = target_ref.replace("\\", "/")
            if not norm.lower().endswith(".py"):
                continue
            if norm.lower().startswith("<kit>/"):
                continue
            if norm.lower() in {
                ".agent-harness/verify.py",
                "./.agent-harness/verify.py",
                "<target>/.agent-harness/verify.py",
            }:
                continue
            stripped = norm[2:] if norm.startswith("./") else norm
            if stripped.startswith(f"{BUNDLE_DIR}/"):
                rel_in_bundle = stripped[len(BUNDLE_DIR) + 1 :]
                ok, resolved = _walk_link_components_symlink_free(boundary, rel_in_bundle, boundary)
                if not (ok and _is_regular_file(resolved)):
                    errors.append(f"Broken local tool path in {rel_md}:{lineno}: {target_ref}")
            elif stripped.startswith(("tools/", "examples/", "templates/")):
                ok, resolved = _walk_link_components_symlink_free(boundary, stripped, boundary)
                if not (ok and _is_regular_file(resolved)):
                    errors.append(f"Broken local tool path in {rel_md}:{lineno}: {target_ref}")
            elif norm.startswith("../"):
                ok, resolved = _walk_link_components_symlink_free(md_file.parent, norm, boundary)
                if not (ok and _is_regular_file(resolved)):
                    errors.append(f"Broken local tool path in {rel_md}:{lineno}: {target_ref}")

    for match in _DIRECT_BUNDLE_PY_RE.findall(text):
        stripped = match[2:] if match.startswith("./") else match
        rel_in_bundle = stripped[len(BUNDLE_DIR) + 1 :]
        ok, resolved = _walk_link_components_symlink_free(boundary, rel_in_bundle, boundary)
        if not (ok and _is_regular_file(resolved)):
            msg = f"Broken local tool path in {rel_md}: {match}"
            if msg not in errors:
                errors.append(msg)
    return errors


def inspect_skill_bundle(target_root, kit_root=None):
    """Read-only validation of .agent-harness/kit/ without following symlinks or raising on corrupt data."""
    root = Path(target_root).resolve(strict=True)
    effective_kit = (kit_root or KIT).resolve()
    harness_dir = root / FOLDER
    bundle_dir = harness_dir / BUNDLE_SUBDIR
    errors = []

    if not os.path.lexists(harness_dir):
        return {"present": False, "valid": False, "skills": [], "errors": [f"Missing {BUNDLE_DIR}"]}
    if _is_reparse_or_symlink(harness_dir) or not harness_dir.is_dir():
        return {"present": False, "valid": False, "skills": [], "errors": [f"{FOLDER} is not a regular directory"]}
    if not os.path.lexists(bundle_dir):
        return {"present": False, "valid": False, "skills": [], "errors": [f"Missing {BUNDLE_DIR}"]}
    if _is_reparse_or_symlink(bundle_dir) or not bundle_dir.is_dir():
        return {"present": True, "valid": False, "skills": [], "errors": [f"{BUNDLE_DIR} must be a regular directory"]}

    bundle_root = bundle_dir.resolve()
    if not bundle_root.is_relative_to(root):
        return {"present": True, "valid": False, "skills": [], "errors": [f"{BUNDLE_DIR} escapes target root"]}

    index_path = bundle_root / "INDEX.md"
    manifest_path = bundle_root / "manifest.json"
    if not _is_regular_file(index_path):
        errors.append(f"Missing {BUNDLE_DIR}/INDEX.md")
    if not _is_regular_file(manifest_path):
        errors.append(f"Missing {BUNDLE_DIR}/manifest.json")
    if errors:
        return {"present": True, "valid": False, "skills": [], "errors": errors}

    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        return {
            "present": True,
            "valid": False,
            "skills": [],
            "errors": [f"Invalid {BUNDLE_DIR}/manifest.json: {exc}"],
        }

    if not isinstance(manifest, dict):
        return {
            "present": True,
            "valid": False,
            "skills": [],
            "errors": [f"Invalid {BUNDLE_DIR}/manifest.json: expected JSON object"],
        }
    if type(manifest.get("version")) is not int or manifest.get("version") != 1:
        errors.append(f"Unsupported {BUNDLE_DIR}/manifest.json version: {manifest.get('version')!r}")

    raw_skills = manifest.get("skills")
    skills = []
    if not isinstance(raw_skills, list) or not raw_skills:
        errors.append(f"{BUNDLE_DIR}/manifest.json must declare a non-empty skills list")
    else:
        seen_skills = set()
        for skill_name in raw_skills:
            if not _is_safe_single_segment(skill_name):
                errors.append(f"Invalid skill name in manifest: {skill_name!r}")
            elif skill_name in seen_skills:
                errors.append(f"Duplicate skill name in manifest: {skill_name}")
            else:
                seen_skills.add(skill_name)
                skills.append(skill_name)

    raw_managed = manifest.get("managed_files")
    if not isinstance(raw_managed, dict) or not raw_managed:
        errors.append(f"{BUNDLE_DIR}/manifest.json must declare a non-empty managed_files mapping")
    else:
        for rel, digest in sorted(raw_managed.items()):
            if not _is_canonical_bundle_relpath(rel):
                errors.append(f"Invalid managed_files path: {rel!r}")
                continue
            if not isinstance(digest, str) or not _SHA256_RE.match(digest):
                errors.append(f"Invalid managed_files digest for {rel}")
                continue
            if _has_symlink_component(root, rel):
                errors.append(f"Symlink or reparse point in managed file path: {rel}")
                continue
            target_file = root / PurePosixPath(rel)
            if not _is_regular_file(target_file) or not target_file.resolve().is_relative_to(bundle_root):
                errors.append(f"Missing or non-regular managed file: {rel}")

        required_managed = {f"{BUNDLE_DIR}/INDEX.md"} | {
            f"{BUNDLE_DIR}/skills/{skill_name}/SKILL.md" for skill_name in skills
        }
        for req_rel in sorted(required_managed):
            if req_rel not in raw_managed:
                errors.append(f"manifest.json managed_files missing required entry: {req_rel}")

    for skill_name in skills:
        skill_rel = f"{BUNDLE_DIR}/skills/{skill_name}/SKILL.md"
        skill_file = bundle_root / "skills" / skill_name / "SKILL.md"
        if _has_symlink_component(root, skill_rel) or not _is_regular_file(skill_file):
            errors.append(f"Missing bundled skill: {skill_name}")
        else:
            try:
                skill_text = skill_file.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError) as exc:
                errors.append(f"Unreadable bundled skill {skill_name}: {exc}")
            else:
                if f"name: {skill_name}" not in skill_text:
                    errors.append(f"Skill frontmatter mismatch: {skill_name}")

    md_files = []
    py_files = []
    for cur_dir_str, dirnames, filenames in os.walk(bundle_root, followlinks=False):
        cur_dir = Path(cur_dir_str)
        kept_dirs = []
        for dname in sorted(dirnames):
            dpath = cur_dir / dname
            if _is_reparse_or_symlink(dpath):
                errors.append(f"Symlink or reparse point not allowed in bundle: {dpath.relative_to(root).as_posix()}")
            else:
                kept_dirs.append(dname)
        dirnames[:] = kept_dirs
        for fname in sorted(filenames):
            fpath = cur_dir / fname
            if _is_reparse_or_symlink(fpath) or not _is_regular_file(fpath):
                errors.append(
                    f"Non-regular or symlink file not allowed in bundle: {fpath.relative_to(root).as_posix()}"
                )
            elif fpath.suffix.lower() == ".md":
                md_files.append(fpath)
            elif fpath.suffix.lower() == ".py":
                py_files.append(fpath)

    for py_file in sorted(py_files, key=lambda p: p.relative_to(root).as_posix()):
        errors.extend(_check_bundled_python_file(py_file, bundle_root, root))

    kit_str = str(effective_kit)
    kit_posix = effective_kit.as_posix()
    for md_file in sorted(md_files, key=lambda p: p.relative_to(root).as_posix()):
        rel_md = md_file.relative_to(root).as_posix()
        try:
            text = md_file.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            errors.append(f"Unreadable bundle markdown {rel_md}: {exc}")
            continue
        if kit_str in text or kit_posix in text:
            errors.append(f"Absolute developer kit path leaked in {rel_md}")
        for link in re.findall(r"\]\(([^)]+)\)", text):
            if "://" in link or link.startswith("#"):
                continue
            link_path = link.partition("#")[0]
            if not link_path:
                continue
            ok, _resolved = _walk_link_components_symlink_free(md_file.parent, link_path, bundle_root)
            if not ok:
                errors.append(f"Broken bundle link in {rel_md}: {link}")
        errors.extend(_check_bundled_markdown_tool_paths(md_file, text, bundle_root, root))

    valid = len(errors) == 0
    return {
        "present": True,
        "valid": valid,
        "skills": skills if valid else [],
        "errors": errors,
    }


def inspect_harness_layout(target_root, kit_root=None):
    """Return a single read-only classification of <target>/.agent-harness/ layout."""
    root = Path(target_root).resolve(strict=True)
    effective_kit = (kit_root or KIT).resolve()
    harness_dir = root / FOLDER

    if not os.path.lexists(harness_dir):
        return {
            "exists": False,
            "is_dir": False,
            "entries": [],
            "has_checks": False,
            "has_verify": False,
            "checks_regular": False,
            "verify_regular": False,
            "has_gate_files": False,
            "gate_files_present": False,
            "has_bundle": False,
            "bundle_status": "absent",
            "bundle_valid": False,
            "bundle_skills": [],
            "bundle_errors": [],
            "unknown_entries": [],
            "bundle_only": False,
            "can_install_gate": True,
            "install_conflict_reason": None,
        }

    if _is_reparse_or_symlink(harness_dir) or not harness_dir.is_dir():
        return {
            "exists": True,
            "is_dir": False,
            "entries": [],
            "has_checks": False,
            "has_verify": False,
            "checks_regular": False,
            "verify_regular": False,
            "has_gate_files": False,
            "gate_files_present": False,
            "has_bundle": False,
            "bundle_status": "absent",
            "bundle_valid": False,
            "bundle_skills": [],
            "bundle_errors": [],
            "unknown_entries": [],
            "bundle_only": False,
            "can_install_gate": False,
            "install_conflict_reason": (
                f"{FOLDER} already exists and is not a regular directory. Inspect it in place. No changes made."
            ),
        }

    entries = sorted(p.name for p in harness_dir.iterdir())
    entry_set = set(entries)
    has_checks = "checks.json" in entry_set
    has_verify = "verify.py" in entry_set
    checks_regular = has_checks and _is_regular_file(harness_dir / "checks.json")
    verify_regular = has_verify and _is_regular_file(harness_dir / "verify.py")
    has_gate_files = has_checks or has_verify
    gate_files_present = checks_regular and verify_regular
    has_bundle = BUNDLE_SUBDIR in entry_set
    unknown_entries = sorted(name for name in entries if name not in {"checks.json", "verify.py", BUNDLE_SUBDIR})

    if has_bundle:
        bundle_info = inspect_skill_bundle(root, kit_root=effective_kit)
        bundle_valid = bundle_info["valid"]
        bundle_status = "valid" if bundle_valid else "invalid"
        bundle_skills = list(bundle_info["skills"])
        bundle_errors = list(bundle_info["errors"])
    else:
        bundle_valid = False
        bundle_status = "absent"
        bundle_skills = []
        bundle_errors = []

    bundle_only = (not has_gate_files) and (not unknown_entries) and bundle_valid
    can_install_gate = bundle_only

    conflict_reason = None
    if not can_install_gate:
        if has_gate_files:
            present_gate = [name for name in ("checks.json", "verify.py") if name in entry_set]
            conflict_reason = (
                f"{FOLDER} already contains verification gate files ({', '.join(present_gate)}). "
                "Inspect or recover it before retrying."
            )
        elif unknown_entries:
            conflict_reason = (
                f"{FOLDER} contains unexpected entries ({', '.join(unknown_entries)}). "
                "Inspect it in place. No changes made."
            )
        elif has_bundle and not bundle_valid:
            detail = "; ".join(bundle_errors) if bundle_errors else "invalid skill bundle"
            conflict_reason = (
                f"{BUNDLE_DIR} is not a valid skill bundle ({detail}). Inspect or repair it before retrying."
            )
        else:
            conflict_reason = (
                f"{FOLDER} already exists (empty directory). Inspect or recover it before retrying."
            )

    return {
        "exists": True,
        "is_dir": True,
        "entries": entries,
        "has_checks": has_checks,
        "has_verify": has_verify,
        "checks_regular": checks_regular,
        "verify_regular": verify_regular,
        "has_gate_files": has_gate_files,
        "gate_files_present": gate_files_present,
        "has_bundle": has_bundle,
        "bundle_status": bundle_status,
        "bundle_valid": bundle_valid,
        "bundle_skills": bundle_skills,
        "bundle_errors": bundle_errors,
        "unknown_entries": unknown_entries,
        "bundle_only": bundle_only,
        "can_install_gate": can_install_gate,
        "install_conflict_reason": conflict_reason,
    }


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
    layout = inspect_harness_layout(root, kit_root=KIT)
    if not layout["can_install_gate"]:
        raise ValueError(layout["install_conflict_reason"])
    for name, dest, _ in validated:
        if os.path.lexists(dest):
            raise ValueError(f"Target path '{name}' already exists (created after planning).")

    preserved = sorted(
        (["AGENTS.md"] if "AGENTS.md" not in files and os.path.lexists(root / "AGENTS.md") else [])
        + ([BUNDLE_DIR] if layout["bundle_only"] else [])
    )
    added = []
    try:
        if not layout["exists"]:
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
    if not _is_reparse_or_symlink(harness_dir) and harness_dir.is_dir() and not any(harness_dir.iterdir()):
        harness_dir.rmdir()
        removed.append(FOLDER)

    return {
        "status": "RECOVERED",
        "removed": removed,
        "preserved": preserved,
        "mutated": bool(removed),
    }
