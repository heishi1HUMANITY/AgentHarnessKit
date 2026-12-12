"""Executable CLI for backlog selection, review packets, and the nine-stage ticket-flow."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

KIT = Path(__file__).resolve().parents[1]
if str(KIT) not in sys.path:
    sys.path.insert(0, str(KIT))

from tools.backlog import (  # noqa: E402
    analyze_backlog,
    fetch_github_backlog,
    load_backlog_fixture,
    select_named,
    select_next,
    select_wave,
)
from tools.review_packet import generate_review_packet, verify_packet_freshness  # noqa: E402
from tools.workflow import (  # noqa: E402
    AUTHORIZATIONS,
    MODES,
    STAGES,
    advance_stage,
    init_run,
    resume_run,
    validate_run_state,
)


def _parse_phase_order(raw_list):
    if not raw_list:
        return None
    order = []
    for item in raw_list:
        for part in item.split(","):
            cleaned = part.strip()
            if cleaned:
                order.append(cleaned)
    return order or None


def _load_snapshot(args):
    phase_order = _parse_phase_order(args.phase_order)
    if args.fixture:
        snap = load_backlog_fixture(args.fixture)
    else:
        snap = fetch_github_backlog(repo=args.repo, phase_order=phase_order)
    return analyze_backlog(snap, phase_order=phase_order)


def _format_next_text(result):
    status = result.get("status")
    lines = [f"status: {status}"]
    if status == "READY":
        if result.get("delivery_mode") == "wave":
            items = result["selected"]
            lines.append(f"wave ({result.get('group')}): " + ", ".join(f"#{i['id']} {i['title']}" for i in items))
        else:
            item = result["selected"]
            lines.append(f"selected: #{item['id']} {item['title']}")
            lines.append(
                f"phase={item.get('phase')} priority={item.get('priority')} "
                f"path={item.get('longest_remaining_path')} downstream={item.get('distinct_downstream_count')}"
            )
    elif status == "BLOCKED":
        lines.append(f"issue: #{result['issue_id']}")
        lines.append(f"blockers: {json.dumps(result['blockers'])}")
    else:
        if result.get("reason"):
            lines.append(f"reason: {result['reason']}")
    if result.get("next_action"):
        lines.append(f"next_action: {result['next_action']}")
    return "\n".join(lines)


def cmd_next(args):
    analysis = _load_snapshot(args)
    if args.issue is not None and args.wave:
        raise ValueError("--issue and --wave cannot be combined.")
    if args.issue is not None:
        result = select_named(analysis, args.issue)
    elif args.wave:
        result = select_wave(analysis)
    else:
        result = select_next(analysis)

    if args.format == "text":
        print(_format_next_text(result))
    else:
        print(json.dumps(result, indent=2, ensure_ascii=False))

    status = result.get("status")
    if status == "READY":
        return 0
    if status in ("INCOMPLETE_DATA", "INVALID_GRAPH", "NOT_FOUND"):
        return 1
    return 2


def cmd_graph(args):
    analysis = _load_snapshot(args)
    summary = {
        "status": analysis["status"],
        "source": analysis["source"],
        "complete": analysis["complete"],
        "incomplete_reasons": analysis["incomplete_reasons"],
        "phase_order": analysis["phase_order"],
        "cycles": analysis["cycles"],
        "unknown_blockers": analysis["unknown_blockers"],
        "ready_ids": [item["id"] for item in analysis["ready"]],
        "issues": [
            {
                "id": issue["id"],
                "title": issue["title"],
                "state": issue["state"],
                "phase": issue["phase_label"],
                "phase_rank": issue["phase_rank"],
                "priority": issue["priority"],
                "eligibility": issue["eligibility"],
                "is_tracking": issue["is_tracking"],
                "is_checkpoint": issue["is_checkpoint"],
                "open_blockers": issue["open_blockers"],
                "in_progress_blockers": issue["in_progress_blockers"],
                "missing_blockers": issue["missing_blockers"],
                "checkpoint_blockers": issue["checkpoint_blockers"],
                "longest_remaining_path": issue["longest_remaining_path"],
                "distinct_downstream_count": issue["distinct_downstream_count"],
                "rank": issue.get("rank"),
            }
            for issue in (analysis["issues"][k] for k in sorted(analysis["issues"]))
        ],
    }
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    return 0 if analysis["status"] == "OK" else 1


def cmd_packet(args):
    plan_text = Path(args.plan).read_text(encoding="utf-8") if args.plan else None
    checks = json.loads(Path(args.checks).read_text(encoding="utf-8")) if args.checks else None
    packet = generate_review_packet(
        repo_root=args.repo_root,
        issue_ids=args.issue,
        acceptance_criteria=args.criteria,
        kind=args.kind,
        base_ref=args.base,
        plan_text=plan_text,
        checks=checks,
        gaps=args.gap,
    )
    rendered = json.dumps(packet, indent=2, ensure_ascii=False)
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)
    return 0


def cmd_packet_check(args):
    packet = json.loads(Path(args.packet).read_text(encoding="utf-8"))
    plan_text = Path(args.plan).read_text(encoding="utf-8") if args.plan else None
    checks = json.loads(Path(args.checks).read_text(encoding="utf-8")) if args.checks else None
    res = verify_packet_freshness(
        packet=packet,
        repo_root=args.repo_root,
        base_ref=args.base,
        plan_text=plan_text,
        checks=checks,
    )
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0 if res["fresh"] else 1


def _read_state(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _write_state(path, state):
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(state, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def cmd_run(args):
    if args.run_action == "init":
        state = init_run(
            issues=args.issue,
            mode=args.mode,
            authorization=args.authorization,
            delivery_mode=args.delivery_mode,
            run_id=args.run_id,
        )
        _write_state(args.state, state)
        print(json.dumps(state, indent=2, ensure_ascii=False))
        return 0
    if args.run_action == "advance":
        state = _read_state(args.state)
        evidence = json.loads(Path(args.evidence).read_text(encoding="utf-8")) if args.evidence else {}
        updated = advance_stage(state, args.stage, evidence=evidence)
        _write_state(args.state, updated)
        print(json.dumps(updated, indent=2, ensure_ascii=False))
        if updated["status"] in ("stopped", "blocked"):
            return 2
        return 0
    if args.run_action == "resume":
        state = _read_state(args.state)
        res = resume_run(state, owner=args.owner)
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 2 if res["status"] == "BLOCKED" else 0
    if args.run_action == "status":
        state = _read_state(args.state)
        print(json.dumps(state, indent=2, ensure_ascii=False))
        return 0
    if args.run_action == "validate":
        state = _read_state(args.state)
        res = validate_run_state(state)
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if res["valid"] else 1
    raise ValueError(f"Unknown run action: {args.run_action}")


def build_parser():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    for name in ("next", "graph"):
        p = sub.add_parser(name, help=f"Read-only {name} inspection")
        src = p.add_mutually_exclusive_group(required=True)
        src.add_argument("--fixture", type=Path, help="Backlog JSON fixture path")
        src.add_argument("--github", action="store_true", help="Read live GitHub backlog via gh GraphQL")
        p.add_argument("--repo", help="GitHub OWNER/REPO (defaults to git origin)")
        p.add_argument("--phase-order", action="append", default=[], help="Explicit phase order (repeatable or comma-separated)")
        if name == "next":
            p.add_argument("--issue", type=int, help="Evaluate a specific issue number")
            p.add_argument("--wave", action="store_true", help="Select 2-4 related ready P2 issues")
            p.add_argument("--format", choices=("json", "text"), default="json")

    p_pkt = sub.add_parser("packet", help="Generate a local read-only review packet")
    p_pkt.add_argument("--repo-root", type=Path, default=Path.cwd())
    p_pkt.add_argument("--issue", type=int, action="append", required=True)
    p_pkt.add_argument("--base", default="main")
    p_pkt.add_argument("--criteria", action="append", required=True)
    p_pkt.add_argument("--kind", choices=("design", "implementation", "re-review"), default="implementation")
    p_pkt.add_argument("--plan", type=Path)
    p_pkt.add_argument("--checks", type=Path)
    p_pkt.add_argument("--gap", action="append", default=[])
    p_pkt.add_argument("--out", type=Path)

    p_chk = sub.add_parser("packet-check", help="Check whether a review packet is still fresh")
    p_chk.add_argument("--packet", type=Path, required=True)
    p_chk.add_argument("--repo-root", type=Path, default=Path.cwd())
    p_chk.add_argument("--base")
    p_chk.add_argument("--plan", type=Path)
    p_chk.add_argument("--checks", type=Path)

    p_run = sub.add_parser("run", help="Manage nine-stage ticket-flow state")
    run_sub = p_run.add_subparsers(dest="run_action", required=True)

    p_init = run_sub.add_parser("init")
    p_init.add_argument("--state", type=Path, required=True)
    p_init.add_argument("--issue", type=int, action="append", required=True)
    p_init.add_argument("--mode", choices=MODES, default="next")
    p_init.add_argument("--authorization", choices=AUTHORIZATIONS, default="implement")
    p_init.add_argument("--delivery-mode", choices=("single", "wave"), default="single")
    p_init.add_argument("--run-id")

    p_adv = run_sub.add_parser("advance")
    p_adv.add_argument("--state", type=Path, required=True)
    p_adv.add_argument("--stage", choices=STAGES, required=True)
    p_adv.add_argument("--evidence", type=Path)

    p_res = run_sub.add_parser("resume")
    p_res.add_argument("--state", type=Path, required=True)
    p_res.add_argument("--owner")

    p_stat = run_sub.add_parser("status")
    p_stat.add_argument("--state", type=Path, required=True)

    p_val = run_sub.add_parser("validate")
    p_val.add_argument("--state", type=Path, required=True)

    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "next":
        return cmd_next(args)
    if args.command == "graph":
        return cmd_graph(args)
    if args.command == "packet":
        return cmd_packet(args)
    if args.command == "packet-check":
        return cmd_packet_check(args)
    if args.command == "run":
        return cmd_run(args)
    parser.error(f"Unknown command: {args.command}")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"ticket_flow: {exc}", file=sys.stderr)
        sys.exit(1)
