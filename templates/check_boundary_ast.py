"""Stdlib-only static AST dependency boundary checker with baseline debt support."""
from __future__ import annotations

import argparse
import ast
from collections import deque
import datetime
import json
import os
from pathlib import Path
import re
import stat
import sys

ALLOWED_TOP = frozenset({"version", "source_roots", "rules", "baseline_debt"})
ALLOWED_RULE = frozenset({"id", "from", "forbid", "mode", "require_modules_present"})
ALLOWED_DEBT = frozenset({"from", "to", "owner", "reason", "expires_on"})
SKIP_DIRS = frozenset({
    ".git",
    "__pycache__",
    ".venv",
    "venv",
    "node_modules",
    "build",
    "dist",
    "vendor",
    ".agent-harness",
})
BLIND_SPOTS = (
    "dynamic_imports (importlib, __import__)",
    "runtime_monkeypatching",
    "string_annotations_or_exec",
)
_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_MODULE_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*$")


def _unique_pairs(pairs):
    out = dict(pairs)
    if len(out) != len(pairs):
        raise ValueError("Duplicate JSON key in boundary rules.")
    return out


def _parse_iso_date(value, label):
    if not isinstance(value, str) or not _ISO_DATE_RE.fullmatch(value):
        raise ValueError(f"Invalid {label} date: {value!r}")
    try:
        return datetime.date.fromisoformat(value)
    except ValueError as exc:
        raise ValueError(f"Invalid {label} date: {value!r}") from exc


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


def _validate_module_name(value, label):
    if not isinstance(value, str) or not _MODULE_NAME_RE.fullmatch(value):
        raise ValueError(f"Invalid module identifier for {label}: {value!r}")
    return value


def _matches_prefix(module_name, prefix):
    return module_name == prefix or module_name.startswith(prefix + ".")


def load_rules(raw_bytes):
    text = raw_bytes.decode("utf-8") if isinstance(raw_bytes, (bytes, bytearray)) else raw_bytes
    data = json.loads(text, object_pairs_hook=_unique_pairs)
    if not isinstance(data, dict):
        raise ValueError("Boundary rules must be a JSON object.")
    unknown = sorted(set(data.keys()) - ALLOWED_TOP)
    if unknown:
        raise ValueError(f"Unknown boundary rules field(s): {unknown}")
    if type(data.get("version")) is not int or data["version"] != 1:
        raise ValueError("Boundary rules version must be integer 1.")

    raw_roots = data.get("source_roots", ["."])
    if not isinstance(raw_roots, list) or not raw_roots:
        raise ValueError("source_roots must be a non-empty list of relative paths.")
    source_roots = []
    for item in raw_roots:
        if not isinstance(item, str) or not item.strip() or "\0" in item:
            raise ValueError(f"Invalid source_root: {item!r}")
        p = Path(item)
        if p.is_absolute() or p.drive or p.root or ".." in p.parts:
            raise ValueError(f"source_root escapes project root: {item!r}")
        source_roots.append(item)

    raw_rules = data.get("rules")
    if not isinstance(raw_rules, list) or not raw_rules:
        raise ValueError("rules must be a non-empty list.")
    seen_ids = set()
    rules = []
    for item in raw_rules:
        if not isinstance(item, dict):
            raise ValueError("Each rule must be a JSON object.")
        if not {"id", "from", "forbid"}.issubset(item.keys()) or set(item.keys()) - ALLOWED_RULE:
            raise ValueError(f"Invalid rule fields: {item!r}")
        rid = item["id"]
        if not isinstance(rid, str) or not rid.strip() or rid in seen_ids:
            raise ValueError(f"Duplicate or empty rule id: {rid!r}")
        seen_ids.add(rid)
        mode = item.get("mode", "transitive")
        if mode not in ("direct", "transitive"):
            raise ValueError(f"Invalid rule mode: {mode!r}")
        req_present = item.get("require_modules_present", True)
        if type(req_present) is not bool:
            raise ValueError("require_modules_present must be a boolean.")
        rules.append({
            "id": rid.strip(),
            "from": _validate_module_name(item["from"], "rule.from"),
            "forbid": _validate_module_name(item["forbid"], "rule.forbid"),
            "mode": mode,
            "require_modules_present": req_present,
        })

    raw_debt = data.get("baseline_debt", [])
    if not isinstance(raw_debt, list):
        raise ValueError("baseline_debt must be a list.")
    baseline_debt = []
    for item in raw_debt:
        if not isinstance(item, dict):
            raise ValueError("Each baseline_debt entry must be a JSON object.")
        if not {"from", "to", "owner", "reason"}.issubset(item.keys()) or set(item.keys()) - ALLOWED_DEBT:
            raise ValueError(f"Invalid baseline_debt fields: {item!r}")
        for req_s in ("owner", "reason"):
            if not isinstance(item[req_s], str) or not item[req_s].strip():
                raise ValueError(f"baseline_debt '{req_s}' must be a non-empty string.")
        entry = {
            "from": _validate_module_name(item["from"], "baseline_debt.from"),
            "to": _validate_module_name(item["to"], "baseline_debt.to"),
            "owner": item["owner"].strip(),
            "reason": item["reason"].strip(),
        }
        if "expires_on" in item:
            _parse_iso_date(item["expires_on"], "expires_on")
            entry["expires_on"] = item["expires_on"]
        baseline_debt.append(entry)

    return {
        "version": 1,
        "source_roots": source_roots,
        "rules": rules,
        "baseline_debt": baseline_debt,
    }


def _resolve_confined_source_root(root, rel_str):
    p = Path(rel_str)
    cur = root
    if _is_reparse_or_symlink(cur):
        return None
    for part in p.parts:
        if part == ".":
            continue
        cur = cur / part
        if _is_reparse_or_symlink(cur):
            return None
    if not cur.exists() or not cur.is_dir():
        return None
    resolved = cur.resolve()
    if not resolved.is_relative_to(root):
        return None
    return resolved


def _discover_python_modules(root, source_roots):
    modules = {}
    incomplete = []
    for rel_str in source_roots:
        src_root = _resolve_confined_source_root(root, rel_str)
        if src_root is None:
            incomplete.append(f"missing_or_invalid_source_root:{rel_str}")
            continue
        for cur_dir_str, dirnames, filenames in os.walk(src_root, followlinks=False):
            cur_dir = Path(cur_dir_str)
            kept = []
            for dname in sorted(dirnames):
                if dname in SKIP_DIRS or dname.startswith("."):
                    continue
                dpath = cur_dir / dname
                if _is_reparse_or_symlink(dpath):
                    continue
                kept.append(dname)
            dirnames[:] = kept
            for fname in sorted(filenames):
                if not fname.endswith(".py"):
                    continue
                fpath = cur_dir / fname
                if _is_reparse_or_symlink(fpath) or not _is_regular_file(fpath):
                    continue
                rel_parts = fpath.relative_to(src_root).parts
                if fname == "__init__.py":
                    if len(rel_parts) == 1:
                        continue
                    mod_parts = rel_parts[:-1]
                    is_pkg = True
                else:
                    mod_parts = (*rel_parts[:-1], fpath.stem)
                    is_pkg = False
                if not all(part.isidentifier() for part in mod_parts):
                    continue
                mod_name = ".".join(mod_parts)
                modules[mod_name] = {
                    "path": fpath,
                    "rel_path": fpath.relative_to(root).as_posix(),
                    "parts": list(mod_parts),
                    "is_pkg": is_pkg,
                }
    if not modules and not incomplete:
        incomplete.append("no_python_modules_scanned")
    return modules, incomplete


def _longest_known_module(dotted, known_modules):
    if not dotted:
        return None
    parts = dotted.split(".")
    for idx in range(len(parts), 0, -1):
        cand = ".".join(parts[:idx])
        if cand in known_modules:
            return cand
    return None


def _extract_import_graph(modules):
    known = set(modules.keys())
    adj = {mod: set() for mod in known}
    edge_evidence = {}
    incomplete = []

    def _record_edge(src_mod, dst_mod, rel_path, lineno):
        if not dst_mod or dst_mod == src_mod:
            return
        adj[src_mod].add(dst_mod)
        key = (src_mod, dst_mod)
        if key not in edge_evidence:
            edge_evidence[key] = {"from": src_mod, "to": dst_mod, "file": rel_path, "line": lineno}

    for mod_name in sorted(modules):
        meta = modules[mod_name]
        fpath = meta["path"]
        rel_path = meta["rel_path"]
        try:
            source = fpath.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            incomplete.append(f"unreadable_source:{rel_path}:{exc}")
            continue
        try:
            tree = ast.parse(source, filename=str(fpath))
        except SyntaxError as exc:
            incomplete.append(f"syntax_error:{rel_path}:{exc.lineno or 0}:{exc.msg}")
            continue

        pkg_parts = list(meta["parts"]) if meta["is_pkg"] else list(meta["parts"][:-1])
        for node in ast.walk(tree):
            lineno = getattr(node, "lineno", 0) or 0
            if isinstance(node, ast.Import):
                for alias in node.names:
                    dst = _longest_known_module(alias.name, known)
                    _record_edge(mod_name, dst, rel_path, lineno)
            elif isinstance(node, ast.ImportFrom):
                if node.level > 0:
                    up = node.level - 1
                    if up > len(pkg_parts):
                        incomplete.append(f"relative_import_escapes_root:{rel_path}:{lineno}")
                        continue
                    base_parts = pkg_parts[: len(pkg_parts) - up] if up > 0 else list(pkg_parts)
                    if node.module:
                        target_base = ".".join([*base_parts, *node.module.split(".")])
                        for alias in node.names:
                            if alias.name != "*":
                                sub = f"{target_base}.{alias.name}"
                                if sub in known:
                                    _record_edge(mod_name, sub, rel_path, lineno)
                                    continue
                            dst = _longest_known_module(target_base, known)
                            _record_edge(mod_name, dst, rel_path, lineno)
                    else:
                        for alias in node.names:
                            if alias.name == "*":
                                dst = _longest_known_module(".".join(base_parts), known)
                            else:
                                cand = ".".join([*base_parts, alias.name])
                                dst = _longest_known_module(cand, known)
                            _record_edge(mod_name, dst, rel_path, lineno)
                else:
                    if not node.module:
                        continue
                    for alias in node.names:
                        if alias.name != "*":
                            sub = f"{node.module}.{alias.name}"
                            if sub in known:
                                _record_edge(mod_name, sub, rel_path, lineno)
                                continue
                        dst = _longest_known_module(node.module, known)
                        _record_edge(mod_name, dst, rel_path, lineno)

    return adj, edge_evidence, incomplete


def _shortest_path(adj, start, forbid_set):
    queue = deque([[start]])
    visited = {start}
    while queue:
        path = queue.popleft()
        cur = path[-1]
        for nxt in sorted(adj.get(cur, ())):
            if nxt in forbid_set:
                return [*path, nxt]
            if nxt not in visited:
                visited.add(nxt)
                queue.append([*path, nxt])
    return None


def check_boundaries(root, rules_cfg, *, as_of=None):
    target_root = Path(root).resolve(strict=True)
    if not target_root.is_dir():
        raise ValueError("Project root must be an existing directory.")
    today = _parse_iso_date(as_of, "as_of") if as_of is not None else datetime.date.today()

    modules, disc_incomplete = _discover_python_modules(target_root, rules_cfg["source_roots"])
    adj, edge_evidence, parse_incomplete = _extract_import_graph(modules)
    incomplete = sorted(set(disc_incomplete + parse_incomplete))

    active_debt_by_edge = {}
    expired_debt = []
    for debt in rules_cfg["baseline_debt"]:
        exp = debt.get("expires_on")
        if exp is not None and _parse_iso_date(exp, "expires_on") < today:
            expired_debt.append(dict(debt))
            continue
        active_debt_by_edge.setdefault((debt["from"], debt["to"]), []).append(debt)

    non_debt_adj = {}
    baselined_debt_used = []
    for src in sorted(adj):
        kept_dsts = set()
        for dst in sorted(adj[src]):
            key = (src, dst)
            if key in active_debt_by_edge:
                for debt in active_debt_by_edge[key]:
                    baselined_debt_used.append({
                        **debt,
                        "file": edge_evidence[key]["file"],
                        "line": edge_evidence[key]["line"],
                    })
            else:
                kept_dsts.add(dst)
        non_debt_adj[src] = kept_dsts

    all_modules = sorted(modules.keys())
    violations = []
    for rule in rules_cfg["rules"]:
        from_mods = [m for m in all_modules if _matches_prefix(m, rule["from"])]
        forbid_mods = [m for m in all_modules if _matches_prefix(m, rule["forbid"])]
        if rule["require_modules_present"]:
            if not from_mods:
                incomplete.append(f"missing_module:{rule['id']}:from:{rule['from']}")
            if not forbid_mods:
                incomplete.append(f"missing_module:{rule['id']}:forbid:{rule['forbid']}")
        forbid_set = set(forbid_mods)
        if not from_mods or not forbid_set:
            continue
        if rule["mode"] == "direct":
            for src in from_mods:
                for dst in sorted(non_debt_adj.get(src, ())):
                    if dst in forbid_set:
                        violations.append({
                            "rule_id": rule["id"],
                            "mode": "direct",
                            "path": [src, dst],
                            "edges": [edge_evidence[(src, dst)]],
                        })
        else:
            for src in from_mods:
                path = _shortest_path(non_debt_adj, src, forbid_set)
                if path:
                    edges = [edge_evidence[(path[i], path[i + 1])] for i in range(len(path) - 1)]
                    violations.append({
                        "rule_id": rule["id"],
                        "mode": "transitive",
                        "path": path,
                        "edges": edges,
                    })

    incomplete = sorted(set(incomplete))
    if incomplete:
        status = "INCOMPLETE"
    elif violations or expired_debt:
        status = "FAIL"
    else:
        status = "PASS"

    return {
        "version": 1,
        "status": status,
        "modules_scanned": len(modules),
        "edges_scanned": len(edge_evidence),
        "violations": violations,
        "baselined_debt_used": baselined_debt_used,
        "expired_debt": expired_debt,
        "incomplete_reasons": incomplete,
        "blind_spots": list(BLIND_SPOTS),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path.cwd(), help="Project root directory")
    parser.add_argument("--rules", type=Path, required=True, help="Boundary rules JSON path")
    parser.add_argument("--as-of", help="Reference ISO date (YYYY-MM-DD) for baseline_debt expiry")
    args = parser.parse_args(argv)

    try:
        rules_cfg = load_rules(args.rules.read_bytes())
        report = check_boundaries(args.root, rules_cfg, as_of=args.as_of)
    except (OSError, ValueError) as exc:
        report = {
            "version": 1,
            "status": "INCOMPLETE",
            "modules_scanned": 0,
            "edges_scanned": 0,
            "violations": [],
            "baselined_debt_used": [],
            "expired_debt": [],
            "incomplete_reasons": [str(exc)],
            "blind_spots": list(BLIND_SPOTS),
        }
        print(f"boundary-ast: {exc}", file=sys.stderr)
        print(json.dumps(report, indent=2))
        return 2

    for viol in report["violations"]:
        print(f"[{viol['rule_id']}] Unexpected dependency: {' -> '.join(viol['path'])}", file=sys.stderr)
    for exp in report["expired_debt"]:
        print(f"[expired_debt] {exp['from']} -> {exp['to']} expired on {exp['expires_on']}", file=sys.stderr)
    for inc in report["incomplete_reasons"]:
        print(f"[incomplete] {inc}", file=sys.stderr)

    print(json.dumps(report, indent=2))
    return {"PASS": 0, "FAIL": 1, "INCOMPLETE": 2}[report["status"]]


if __name__ == "__main__":
    sys.exit(main())
