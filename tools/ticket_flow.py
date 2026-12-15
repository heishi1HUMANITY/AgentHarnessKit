"""Executable CLI for backlog selection, review packets, and the nine-stage ticket-flow."""
from __future__ import annotations

import argparse
import contextlib
import io
import json
from pathlib import Path
import re
import sys

KIT = Path(__file__).resolve().parents[1]
if str(KIT) not in sys.path:
    sys.path.insert(0, str(KIT))

from tools.backlog import (  # noqa: E402
    analyze_backlog,
    detect_github_remote,
    detect_github_repo,
    fetch_github_backlog,
    load_backlog_fixture,
    select_named,
    select_next,
    select_wave,
)
from tools.board import (  # noqa: E402
    CANONICAL_STATES,
    InMemoryBoardAdapter,
    load_board_config,
    reconcile_aborted_work,
    sync_board_status,
)
from tools.delivery import (  # noqa: E402
    FakeDeliveryAdapter,
    GitHubDeliveryAdapter,
    check_git_preflight,
    create_scoped_branch,
    execute_authorized_merge,
    prepare_or_open_pr,
    render_pr_body,
    safe_post_merge_cleanup,
    stage_intended_paths,
    wait_for_required_ci,
)
from tools.review_gate import (  # noqa: E402
    _UNSET,
    bind_review_approval_to_head,
    evaluate_review_gate,
    run_verification_loop,
)
from tools.review_packet import generate_review_packet, verify_packet_freshness  # noqa: E402
from tools.triage import (  # noqa: E402
    GitHubTrackerAdapter,
    InMemoryTrackerAdapter,
    apply_triage_plan,
    fetch_github_triage_context,
    plan_triage_operations,
    validate_proposal,
    validate_wave_candidate,
)
from tools.workflow import (  # noqa: E402
    AUTHORIZATIONS,
    MODES,
    STAGES,
    advance_stage,
    init_run,
    resume_run,
    validate_run_state,
)
from tools.workflow_config import (  # noqa: E402
    DEFAULT_CONFIG_RELPATH,
    DEFAULT_WORKFLOW_CONFIG,
    effective_allowed_hosts,
    load_workflow_config,
    validate_hostname,
)


def _has_explicit_or_discovered_config(config_path, repo_root):
    if config_path is not None:
        return True
    if repo_root is not None:
        return (Path(repo_root).resolve() / DEFAULT_CONFIG_RELPATH).exists()
    return False


def _load_workflow_cfg(args, config_attr="config"):
    config_path = getattr(args, config_attr, None)
    repo_root = getattr(args, "repo_root", None)
    cfg = load_workflow_config(config_path=config_path, repo_root=repo_root)
    loaded_custom = _has_explicit_or_discovered_config(config_path, repo_root)
    return cfg, loaded_custom


def _resolve_github_target(args, cfg):
    extra_host = getattr(args, "host", None)
    allowed_hosts = effective_allowed_hosts(cfg, extra_host=extra_host)
    eff_host = validate_hostname(extra_host, "host") if extra_host else cfg["github"].get("host")
    repo = getattr(args, "repo", None)
    if repo is None:
        remote_info = detect_github_remote(
            repo_root=getattr(args, "repo_root", None),
            allowed_hosts=allowed_hosts,
        )
        repo = remote_info["repo"]
        if eff_host is None:
            eff_host = remote_info["host"]
    return repo, eff_host, allowed_hosts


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
    cfg, loaded_custom = _load_workflow_cfg(args)
    prio_cfg = cfg["priorities"] if loaded_custom else None
    cli_phase_order = _parse_phase_order(args.phase_order)
    phase_order = cli_phase_order if cli_phase_order is not None else (
        cfg["phase_order"] if loaded_custom and cfg["phase_order"] != DEFAULT_WORKFLOW_CONFIG["phase_order"] else None
    )
    if args.fixture:
        snap = load_backlog_fixture(args.fixture, priority_config=prio_cfg)
    else:
        repo, eff_host, allowed_hosts = _resolve_github_target(args, cfg)
        snap = fetch_github_backlog(
            repo=repo,
            phase_order=phase_order,
            host=eff_host,
            allowed_hosts=allowed_hosts,
            repo_root=getattr(args, "repo_root", None),
            priority_config=prio_cfg,
        )
    return analyze_backlog(snap, phase_order=phase_order, priority_config=prio_cfg)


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
        issue_ids=args.issue or None,
        acceptance_criteria=args.criteria,
        kind=args.kind,
        base_ref=args.base,
        plan_text=plan_text,
        checks=checks,
        gaps=args.gap,
        work_refs=args.work_refs or None,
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


def _merge_cli_evidence_field(evidence, key, value, label, aliases=()):
    if value is None:
        return
    for candidate_key in (key, *aliases):
        if candidate_key in evidence and evidence[candidate_key] is not None and evidence[candidate_key] != value:
            raise ValueError(f"Conflicting {label} between --evidence and CLI flag.")
    evidence[key] = value


def cmd_run(args):
    if args.run_action == "init":
        cfg, loaded_custom = _load_workflow_cfg(args)
        state = init_run(
            issues=args.issue,
            mode=args.mode,
            authorization=args.authorization,
            delivery_mode=args.delivery_mode,
            run_id=args.run_id,
            designer_id=args.designer_id,
            designer_context=args.designer_context,
            author_id=args.author_id,
            author_context=args.author_context,
            protected_patterns=cfg["branches"]["protected_patterns"] if loaded_custom else None,
        )
        _write_state(args.state, state)
        print(json.dumps(state, indent=2, ensure_ascii=False))
        return 0
    if args.run_action == "advance":
        if args.repo_root is None and (args.base is not None or args.plan is not None or args.checks is not None):
            raise ValueError("--base, --plan, and --checks require --repo-root for live packet freshness verification.")
        cfg, loaded_custom = _load_workflow_cfg(args)
        state = _read_state(args.state)
        evidence = json.loads(Path(args.evidence).read_text(encoding="utf-8")) if args.evidence else {}
        if not isinstance(evidence, dict):
            raise ValueError("Evidence JSON must be an object.")
        if loaded_custom and args.stage == "implement" and "protected_patterns" not in evidence:
            evidence["protected_patterns"] = list(cfg["branches"]["protected_patterns"])
        if args.result is not None:
            result_obj = json.loads(Path(args.result).read_text(encoding="utf-8"))
            if not isinstance(result_obj, dict):
                raise ValueError("--result JSON must be an object.")
            _merge_cli_evidence_field(evidence, "review_result", result_obj, "review_result", aliases=("result",))
        if args.packet is not None:
            packet_obj = json.loads(Path(args.packet).read_text(encoding="utf-8"))
            if not isinstance(packet_obj, dict):
                raise ValueError("--packet JSON must be an object.")
            _merge_cli_evidence_field(evidence, "review_packet", packet_obj, "review_packet", aliases=("packet",))
        if args.prior:
            cli_priors = [json.loads(Path(p).read_text(encoding="utf-8")) for p in args.prior]
            if not all(isinstance(item, dict) for item in cli_priors):
                raise ValueError("--prior JSON files must each be an object.")
            existing_priors = evidence.get("prior_results")
            if existing_priors is not None and not isinstance(existing_priors, list):
                raise ValueError("Evidence prior_results must be a list.")
            evidence["prior_results"] = list(existing_priors or []) + cli_priors
        _merge_cli_evidence_field(evidence, "author_id", args.author_id, "author_id")
        _merge_cli_evidence_field(evidence, "author_context", args.author_context, "author_context")
        _merge_cli_evidence_field(evidence, "designer_id", args.designer_id, "designer_id")
        _merge_cli_evidence_field(evidence, "designer_context", args.designer_context, "designer_context")
        _merge_cli_evidence_field(
            evidence,
            "expected_thread_id",
            args.thread_id,
            "thread_id",
            aliases=("thread_id",),
        )
        if args.repo_root is not None:
            _merge_cli_evidence_field(evidence, "repo_root", str(args.repo_root), "repo_root")
        if args.base is not None:
            _merge_cli_evidence_field(evidence, "base_ref", args.base, "base_ref")
        if args.plan is not None:
            plan_text = Path(args.plan).read_text(encoding="utf-8")
            _merge_cli_evidence_field(evidence, "plan_text", plan_text, "plan_text")
        if args.checks is not None:
            checks_obj = json.loads(Path(args.checks).read_text(encoding="utf-8"))
            _merge_cli_evidence_field(evidence, "checks", checks_obj, "checks")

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


def _load_triage_context(args, cfg, loaded_custom):
    if getattr(args, "context", None):
        return json.loads(Path(args.context).read_text(encoding="utf-8"))
    repo, eff_host, allowed_hosts = _resolve_github_target(args, cfg)
    eff_phase_order = cfg["phase_order"] if loaded_custom and cfg["phase_order"] != DEFAULT_WORKFLOW_CONFIG["phase_order"] else None
    return fetch_github_triage_context(
        repo=repo,
        phase_order=eff_phase_order,
        host=eff_host,
        allowed_hosts=allowed_hosts,
        repo_root=getattr(args, "repo_root", None),
        priority_config=cfg["priorities"] if loaded_custom else None,
    )


def cmd_triage(args):
    cfg, loaded_custom = _load_workflow_cfg(args)
    wf_cfg = cfg if loaded_custom else None
    if args.triage_action == "wave-check":
        prio_cfg = cfg["priorities"] if loaded_custom else None
        eff_phase_order = cfg["phase_order"] if loaded_custom and cfg["phase_order"] != DEFAULT_WORKFLOW_CONFIG["phase_order"] else None
        snap = load_backlog_fixture(args.fixture, priority_config=prio_cfg)
        analysis = analyze_backlog(snap, phase_order=eff_phase_order, priority_config=prio_cfg)
        res = validate_wave_candidate(args.issue, analysis, workflow_config=wf_cfg)
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if res["valid"] else 1

    proposal = json.loads(Path(args.proposal).read_text(encoding="utf-8"))
    ctx = _load_triage_context(args, cfg, loaded_custom)

    if args.triage_action == "validate":
        res = validate_proposal(proposal, ctx, workflow_config=wf_cfg)
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if res["valid"] else 1
    if args.triage_action == "preview":
        res = plan_triage_operations(proposal, ctx, workflow_config=wf_cfg)
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if res["valid"] else 1
    if args.triage_action == "apply":
        if args.context:
            adapter = InMemoryTrackerAdapter(
                issues=ctx.get("issues", []),
                milestones=ctx.get("milestones", []),
            )
        else:
            repo, eff_host, _allowed = _resolve_github_target(args, cfg)
            adapter = GitHubTrackerAdapter(repo, host=eff_host, priority_config=cfg["priorities"] if loaded_custom else None)
        res = apply_triage_plan(proposal, ctx, adapter, authorized=args.apply, workflow_config=wf_cfg)
        print(json.dumps(res, indent=2, ensure_ascii=False))
        if res["status"] == "PREVIEW_ONLY":
            return 2
        return 0 if res["status"] in ("APPLIED", "SKIPPED_ALREADY_FIXED") else 1
    raise ValueError(f"Unknown triage action: {args.triage_action}")


def cmd_board(args):
    cfg = load_board_config(args.config)
    wf_cfg, _loaded = _load_workflow_cfg(args, config_attr="workflow_config")
    adapter = None
    if args.board_fixture:
        raw_board = json.loads(Path(args.board_fixture).read_text(encoding="utf-8"))
        adapter = InMemoryBoardAdapter(
            items=raw_board.get("items", {}),
            permission_denied=bool(raw_board.get("permission_denied", False)),
            fail_on_update=bool(raw_board.get("fail_on_update", False)),
        )
    need_gh = cfg["mode"] == "github_projects" and args.apply and adapter is None
    if need_gh:
        repo, eff_host, _allowed = _resolve_github_target(args, wf_cfg)
    else:
        repo = args.repo
        eff_host = validate_hostname(args.host, "host") if args.host else wf_cfg["github"].get("host")
    if args.board_action == "sync":
        res = sync_board_status(
            cfg,
            issue_id=args.issue,
            target_state=args.target,
            actor=args.actor,
            adapter=adapter,
            merge_confirmed=args.merge_confirmed,
            issue_closed=args.issue_closed,
            apply=args.apply,
            repo=repo,
            host=eff_host,
        )
    elif args.board_action == "reconcile-abort":
        res = reconcile_aborted_work(
            cfg,
            issue_id=args.issue,
            actor=args.actor,
            adapter=adapter,
            apply=args.apply,
            repo=repo,
            host=eff_host,
        )
    else:
        raise ValueError(f"Unknown board action: {args.board_action}")
    print(json.dumps(res, indent=2, ensure_ascii=False))
    if res.get("incomplete"):
        return 1
    return 0


def cmd_review(args):
    if args.review_action == "validate":
        if args.repo_root is None and (args.base is not None or args.plan is not None or args.checks is not None):
            raise ValueError("--base, --plan, and --checks require --repo-root for live packet freshness verification.")
        result = json.loads(Path(args.result).read_text(encoding="utf-8"))
        packet = json.loads(Path(args.packet).read_text(encoding="utf-8"))
        priors = [json.loads(Path(p).read_text(encoding="utf-8")) for p in (args.prior or [])]
        if not all(isinstance(item, dict) for item in priors):
            raise ValueError("--prior JSON files must each be an object.")
        plan_text = Path(args.plan).read_text(encoding="utf-8") if args.plan else None
        checks = json.loads(Path(args.checks).read_text(encoding="utf-8")) if args.checks else None
        res = evaluate_review_gate(
            result,
            packet,
            author_id=args.author_id,
            author_context=args.author_context,
            designer_id=args.designer_id,
            designer_context=args.designer_context,
            prior_results=priors,
            expected_thread_id=args.thread_id,
            repo_root=args.repo_root,
            base_ref=args.base,
            plan_text=plan_text,
            checks=checks,
        )
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if res["passed"] else (2 if res["status"] == "STOPPED" else 1)
    if args.review_action == "verify":
        cfg, loaded_custom = _load_workflow_cfg(args)
        req_tests = False if args.build_only else _UNSET
        sp = args.skip_policy if args.skip_policy is not None else _UNSET
        receipt = run_verification_loop(
            repo_root=args.repo_root,
            mode=args.mode,
            modules=args.module,
            base_ref=args.base,
            command=args.verify_command,
            require_executed_tests=req_tests,
            skip_policy=sp,
            workflow_config=cfg if loaded_custom else None,
        )
        rendered = json.dumps(receipt, indent=2, ensure_ascii=False)
        if args.out:
            out_p = Path(args.out)
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(rendered + "\n", encoding="utf-8")
        else:
            print(rendered)
        return {"PASS": 0, "FAIL": 1, "NOT_RUN": 2}.get(receipt["status"], 1)
    if args.review_action == "bind-head":
        approval = json.loads(Path(args.approval).read_text(encoding="utf-8"))
        bound = bind_review_approval_to_head(
            repo_root=args.repo_root,
            review_approval=approval,
            head_sha=args.head,
        )
        rendered = json.dumps(bound, indent=2, ensure_ascii=False)
        if args.out:
            out_p = Path(args.out)
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(rendered + "\n", encoding="utf-8")
        else:
            print(rendered)
        return 0
    raise ValueError(f"Unknown review action: {args.review_action}")


def _read_pr_body_input(args):
    if args.body_stdin or args.body_file == "-":
        return sys.stdin.read()
    return Path(args.body_file).read_text(encoding="utf-8")


def _load_delivery_fixture(path):
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("Delivery fixture must be a JSON object.")
    return FakeDeliveryAdapter(issues=raw.get("issues", {}), prs=raw.get("prs", {}))


def _save_delivery_fixture(path, adapter):
    out_p = Path(path)
    out_p.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "issues": {str(k): v for k, v in sorted(adapter.issues.items())},
        "prs": {str(k): v for k, v in sorted(adapter.prs.items())},
    }
    out_p.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def _emit_json_or_out(payload, out_path=None):
    rendered = json.dumps(payload, indent=2, ensure_ascii=False)
    if out_path:
        out_p = Path(out_path)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)


def cmd_deliver(args):
    if args.deliver_action == "preflight":
        res = check_git_preflight(args.repo_root, base_ref=args.base, remote=args.remote)
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0
    if args.deliver_action == "branch":
        cfg, _loaded = _load_workflow_cfg(args)
        prefix = args.prefix if args.prefix is not None else cfg["branches"]["prefix"]
        branch_name = create_scoped_branch(
            repo_root=args.repo_root,
            issue_ids=args.issue,
            slug=args.slug,
            design_approved=args.design_approved,
            base_ref=args.base,
            branch_prefix=prefix,
            protected_patterns=cfg["branches"]["protected_patterns"],
        )
        print(json.dumps({"branch": branch_name, "base_ref": args.base}, indent=2, ensure_ascii=False))
        return 0
    if args.deliver_action == "stage":
        res = stage_intended_paths(args.repo_root, args.path)
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0
    if args.deliver_action == "pr-body":
        checks = json.loads(Path(args.checks).read_text(encoding="utf-8")) if args.checks else {"status": "MISSING"}
        body = render_pr_body(
            issue_ids=args.issue,
            acceptance_evidence=args.criteria,
            check_results=checks,
            review_disposition=args.disposition,
            gaps=args.gap,
        )
        if args.out:
            out_p = Path(args.out)
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(body, encoding="utf-8")
        else:
            print(body, end="")
        return 0
    if args.deliver_action == "pr":
        cfg, _loaded = _load_workflow_cfg(args)
        body = _read_pr_body_input(args)
        adapter = None
        if args.apply:
            if args.delivery_fixture:
                adapter = _load_delivery_fixture(args.delivery_fixture)
            elif args.github:
                repo, eff_host, _allowed = _resolve_github_target(args, cfg)
                adapter = GitHubDeliveryAdapter(repo, host=eff_host)
            else:
                raise ValueError("deliver pr --apply requires --github or --delivery-fixture.")
        res = prepare_or_open_pr(
            tracker_adapter=adapter,
            branch=args.branch,
            base_ref=args.base,
            head_sha=args.head_sha,
            title=args.title,
            body=body,
            apply=args.apply,
        )
        if args.apply and isinstance(adapter, FakeDeliveryAdapter) and args.fixture_out:
            _save_delivery_fixture(args.fixture_out, adapter)
        _emit_json_or_out(res, args.out)
        return 0
    if args.deliver_action == "ci-wait":
        cfg, _loaded = _load_workflow_cfg(args)
        if args.ci_fixture:
            raw_ci = json.loads(Path(args.ci_fixture).read_text(encoding="utf-8"))
            if isinstance(raw_ci, list):
                if not raw_ci or not all(isinstance(item, dict) for item in raw_ci):
                    raise ValueError("CI fixture list must contain non-empty snapshot objects.")
                ci_reader = lambda _pr, attempt: raw_ci[min(attempt - 1, len(raw_ci) - 1)]
            elif isinstance(raw_ci, dict):
                ci_reader = lambda _pr, _attempt: raw_ci
            else:
                raise ValueError("CI fixture must be a JSON object or list of snapshot objects.")
        else:
            repo, eff_host, _allowed = _resolve_github_target(args, cfg)
            gh_adapter = GitHubDeliveryAdapter(repo, host=eff_host)
            ci_reader = gh_adapter.read_ci_status
        res = wait_for_required_ci(
            ci_reader=ci_reader,
            pr_number=args.pr,
            expected_head_sha=args.head_sha,
            required_checks=args.required_check or None,
            max_polls=args.max_polls,
            poll_interval=args.poll_interval,
        )
        _emit_json_or_out(res, args.out)
        if res["status"] == "PASS":
            return 0
        if res["status"] == "PENDING":
            return 2
        return 1
    if args.deliver_action == "merge":
        cfg, _loaded = _load_workflow_cfg(args)
        approval = json.loads(Path(args.approval).read_text(encoding="utf-8"))
        verification = json.loads(Path(args.verification).read_text(encoding="utf-8"))
        ci_result = json.loads(Path(args.ci_result).read_text(encoding="utf-8"))
        board_cfg = load_board_config(args.board_config) if args.board_config else None
        board_adapter = None
        if args.board_fixture:
            raw_board = json.loads(Path(args.board_fixture).read_text(encoding="utf-8"))
            board_adapter = InMemoryBoardAdapter(
                items=raw_board.get("items", {}),
                permission_denied=bool(raw_board.get("permission_denied", False)),
                fail_on_update=bool(raw_board.get("fail_on_update", False)),
            )
        if args.delivery_fixture:
            adapter = _load_delivery_fixture(args.delivery_fixture)
        else:
            repo, eff_host, _allowed = _resolve_github_target(args, cfg)
            adapter = GitHubDeliveryAdapter(repo, host=eff_host)
        res = execute_authorized_merge(
            tracker_adapter=adapter,
            pr_number=args.pr,
            expected_head_sha=args.head_sha,
            review_approval=approval,
            ci_result=ci_result,
            authorization=args.authorization,
            issue_ids=args.issue,
            board_config=board_cfg,
            board_adapter=board_adapter,
            actor=args.actor,
            verification=verification,
            repo_root=args.repo_root,
            required_checks=args.required_check or None,
        )
        if isinstance(adapter, FakeDeliveryAdapter) and args.fixture_out:
            _save_delivery_fixture(args.fixture_out, adapter)
        _emit_json_or_out(res, args.out)
        if res["status"] == "MERGED_AND_CLOSED":
            return 0
        if res["status"] == "BLOCKED":
            return 2
        return 1
    if args.deliver_action == "cleanup":
        cfg, _loaded = _load_workflow_cfg(args)
        merge_result = json.loads(Path(args.merge_result).read_text(encoding="utf-8")) if args.merge_result else None
        res = safe_post_merge_cleanup(
            repo_root=args.repo_root,
            base_ref=args.base,
            branch=args.branch,
            owned_branches=args.owned or [],
            remote=args.remote,
            apply=args.apply,
            merge_result=merge_result,
            protected_patterns=cfg["branches"]["protected_patterns"],
        )
        print(json.dumps(res, indent=2, ensure_ascii=False))
        blocking_skip = {"merge_not_confirmed", "dirty_checkout", "protected_branch"}
        if args.apply and any(item.get("reason") in blocking_skip for item in res.get("skipped", [])):
            return 1
        return 0
    raise ValueError(f"Unknown deliver action: {args.deliver_action}")


def build_parser():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    for name in ("next", "graph"):
        p = sub.add_parser(name, help=f"Read-only {name} inspection")
        src = p.add_mutually_exclusive_group(required=True)
        src.add_argument("--fixture", type=Path, help="Backlog JSON fixture path")
        src.add_argument("--github", action="store_true", help="Read live GitHub/GHES backlog via gh GraphQL")
        p.add_argument("--repo", help="GitHub OWNER/REPO (defaults to git origin)")
        p.add_argument("--host", help="GitHub or GitHub Enterprise Server hostname")
        p.add_argument("--repo-root", type=Path, default=None, help="Repository root for remote/config detection")
        p.add_argument("--config", type=Path, default=None, help="Declarative workflow config JSON path")
        p.add_argument("--phase-order", action="append", default=[], help="Explicit phase order (repeatable or comma-separated)")
        if name == "next":
            p.add_argument("--issue", type=int, help="Evaluate a specific issue number")
            p.add_argument("--wave", action="store_true", help="Select 2-4 related ready wave-priority issues")
            p.add_argument("--format", choices=("json", "text"), default="json")

    p_pkt = sub.add_parser("packet", help="Generate a local read-only review packet")
    p_pkt.add_argument("--repo-root", type=Path, default=Path.cwd())
    p_pkt.add_argument("--issue", type=int, action="append", default=[])
    p_pkt.add_argument("--ref", dest="work_refs", action="append", default=[], help="Tracker-neutral work reference (e.g. JIRA-123)")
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
    p_init.add_argument("--designer-id")
    p_init.add_argument("--designer-context")
    p_init.add_argument("--author-id")
    p_init.add_argument("--author-context")
    p_init.add_argument("--config", type=Path, default=None)

    p_adv = run_sub.add_parser("advance")
    p_adv.add_argument("--state", type=Path, required=True)
    p_adv.add_argument("--stage", choices=STAGES, required=True)
    p_adv.add_argument("--evidence", type=Path)
    p_adv.add_argument("--result", type=Path)
    p_adv.add_argument("--packet", type=Path)
    p_adv.add_argument("--author-id")
    p_adv.add_argument("--author-context")
    p_adv.add_argument("--designer-id")
    p_adv.add_argument("--designer-context")
    p_adv.add_argument("--thread-id")
    p_adv.add_argument("--prior", type=Path, action="append", default=[])
    p_adv.add_argument("--repo-root", type=Path, default=None)
    p_adv.add_argument("--base", default=None)
    p_adv.add_argument("--plan", type=Path, default=None)
    p_adv.add_argument("--checks", type=Path, default=None)
    p_adv.add_argument("--config", type=Path, default=None)

    p_res = run_sub.add_parser("resume")
    p_res.add_argument("--state", type=Path, required=True)
    p_res.add_argument("--owner")

    p_stat = run_sub.add_parser("status")
    p_stat.add_argument("--state", type=Path, required=True)

    p_val = run_sub.add_parser("validate")
    p_val.add_argument("--state", type=Path, required=True)

    p_tri = sub.add_parser("triage", help="Issue triage, deduplication, dependency wiring, and wave checks")
    tri_sub = p_tri.add_subparsers(dest="triage_action", required=True)
    for t_name in ("validate", "preview", "apply"):
        pt = tri_sub.add_parser(t_name)
        pt.add_argument("--proposal", type=Path, required=True)
        tsrc = pt.add_mutually_exclusive_group(required=True)
        tsrc.add_argument("--context", type=Path, help="Triage context JSON fixture")
        tsrc.add_argument("--github", action="store_true", help="Read context from GitHub/GHES")
        pt.add_argument("--repo", help="GitHub OWNER/REPO")
        pt.add_argument("--host", help="GitHub or GitHub Enterprise Server hostname")
        pt.add_argument("--repo-root", type=Path, default=None)
        pt.add_argument("--config", type=Path, default=None)
        if t_name == "apply":
            pt.add_argument("--apply", action="store_true", help="Authorize tracker mutation")
    pt_wave = tri_sub.add_parser("wave-check")
    pt_wave.add_argument("--fixture", type=Path, required=True)
    pt_wave.add_argument("--issue", type=int, action="append", required=True)
    pt_wave.add_argument("--config", type=Path, default=None)

    p_brd = sub.add_parser("board", help="Configurable Kanban board synchronization")
    brd_sub = p_brd.add_subparsers(dest="board_action", required=True)
    for b_name in ("sync", "reconcile-abort"):
        pb = brd_sub.add_parser(b_name)
        pb.add_argument("--config", type=Path, required=True)
        pb.add_argument("--issue", type=int, required=True)
        pb.add_argument("--actor", required=True)
        pb.add_argument("--board-fixture", type=Path, help="Isolated board JSON fixture")
        pb.add_argument("--repo", help="GitHub OWNER/REPO")
        pb.add_argument("--host", help="GitHub or GitHub Enterprise Server hostname")
        pb.add_argument("--repo-root", type=Path, default=None)
        pb.add_argument("--workflow-config", type=Path, default=None)
        pb.add_argument("--apply", action="store_true", help="Authorize board mutation")
        if b_name == "sync":
            pb.add_argument("--target", choices=CANONICAL_STATES, required=True)
            pb.add_argument("--merge-confirmed", action="store_true")
            pb.add_argument("--issue-closed", action="store_true")

    p_rev = sub.add_parser("review", help="Validate independent review gates and run verification loops")
    rev_sub = p_rev.add_subparsers(dest="review_action", required=True)
    p_rv = rev_sub.add_parser("validate")
    p_rv.add_argument("--result", type=Path, required=True)
    p_rv.add_argument("--packet", type=Path, required=True)
    p_rv.add_argument("--author-id")
    p_rv.add_argument("--author-context")
    p_rv.add_argument("--designer-id")
    p_rv.add_argument("--designer-context")
    p_rv.add_argument("--thread-id")
    p_rv.add_argument("--prior", type=Path, action="append", default=[])
    p_rv.add_argument("--repo-root", type=Path, default=None)
    p_rv.add_argument("--base", default=None)
    p_rv.add_argument("--plan", type=Path, default=None)
    p_rv.add_argument("--checks", type=Path, default=None)

    p_rver = rev_sub.add_parser("verify")
    p_rver.add_argument("--mode", choices=("affected", "full"), default="full")
    p_rver.add_argument("--module", action="append", default=[])
    p_rver.add_argument("--repo-root", type=Path, default=Path.cwd())
    p_rver.add_argument("--base", default="main")
    p_rver.add_argument("--skip-policy", choices=("forbid", "allow_partial"), default=None)
    p_rver.add_argument("--command", dest="verify_command", action="append", default=None)
    p_rver.add_argument("--build-only", action="store_true")
    p_rver.add_argument("--config", type=Path, default=None)
    p_rver.add_argument("--out", type=Path)

    p_rbh = rev_sub.add_parser("bind-head")
    p_rbh.add_argument("--approval", type=Path, required=True)
    p_rbh.add_argument("--repo-root", type=Path, default=Path.cwd())
    p_rbh.add_argument("--head", required=True)
    p_rbh.add_argument("--out", type=Path)

    p_del = sub.add_parser("deliver", help="Git preflight, branching, staging, PR, CI polling, merge, and cleanup")
    del_sub = p_del.add_subparsers(dest="deliver_action", required=True)
    p_dp = del_sub.add_parser("preflight")
    p_dp.add_argument("--repo-root", type=Path, default=Path.cwd())
    p_dp.add_argument("--base", default="main")
    p_dp.add_argument("--remote", default="origin")

    p_db = del_sub.add_parser("branch")
    p_db.add_argument("--repo-root", type=Path, default=Path.cwd())
    p_db.add_argument("--issue", type=int, action="append", required=True)
    p_db.add_argument("--slug", required=True)
    p_db.add_argument("--base", default="main")
    p_db.add_argument("--design-approved", action="store_true")
    p_db.add_argument("--prefix", default=None)
    p_db.add_argument("--config", type=Path, default=None)

    p_ds = del_sub.add_parser("stage")
    p_ds.add_argument("--repo-root", type=Path, default=Path.cwd())
    p_ds.add_argument("--path", action="append", required=True)

    p_dpr = del_sub.add_parser("pr-body")
    p_dpr.add_argument("--issue", type=int, action="append", required=True)
    p_dpr.add_argument("--criteria", action="append", required=True)
    p_dpr.add_argument("--checks", type=Path)
    p_dpr.add_argument("--disposition", default="approved")
    p_dpr.add_argument("--gap", action="append", default=[])
    p_dpr.add_argument("--out", type=Path, default=None)

    p_dopen = del_sub.add_parser("pr")
    p_dopen.add_argument("--branch", required=True)
    p_dopen.add_argument("--base", default="main")
    p_dopen.add_argument("--head-sha", required=True)
    p_dopen.add_argument("--title", required=True)
    body_src = p_dopen.add_mutually_exclusive_group(required=True)
    body_src.add_argument("--body-file", help="Path to UTF-8 PR body file, or '-' for stdin")
    body_src.add_argument("--body-stdin", action="store_true", help="Read UTF-8 PR body from stdin")
    pr_src = p_dopen.add_mutually_exclusive_group(required=False)
    pr_src.add_argument("--delivery-fixture", type=Path, help="Isolated delivery tracker fixture JSON")
    pr_src.add_argument("--github", action="store_true", help="Use live GitHub/GHES CLI adapter")
    p_dopen.add_argument("--fixture-out", type=Path, default=None)
    p_dopen.add_argument("--repo")
    p_dopen.add_argument("--host")
    p_dopen.add_argument("--repo-root", type=Path, default=None)
    p_dopen.add_argument("--config", type=Path, default=None)
    p_dopen.add_argument("--out", type=Path, default=None)
    p_dopen.add_argument("--apply", action="store_true")

    p_dci = del_sub.add_parser("ci-wait")
    p_dci.add_argument("--pr", type=int, required=True)
    p_dci.add_argument("--head-sha", required=True)
    p_dci.add_argument("--required-check", action="append", default=[])
    p_dci.add_argument("--max-polls", type=int, default=5)
    p_dci.add_argument("--poll-interval", type=float, default=0.0)
    ci_src = p_dci.add_mutually_exclusive_group(required=True)
    ci_src.add_argument("--ci-fixture", type=Path, help="CI snapshot JSON fixture")
    ci_src.add_argument("--github", action="store_true", help="Poll live GitHub/GHES PR checks")
    p_dci.add_argument("--repo")
    p_dci.add_argument("--host")
    p_dci.add_argument("--repo-root", type=Path, default=None)
    p_dci.add_argument("--config", type=Path, default=None)
    p_dci.add_argument("--out", type=Path, default=None)

    p_dm = del_sub.add_parser("merge")
    p_dm.add_argument("--pr", type=int, required=True)
    p_dm.add_argument("--head-sha", required=True)
    p_dm.add_argument("--approval", type=Path, required=True)
    p_dm.add_argument("--verification", type=Path, required=True)
    p_dm.add_argument("--ci-result", type=Path, required=True)
    p_dm.add_argument("--authorization", choices=AUTHORIZATIONS, required=True)
    p_dm.add_argument("--issue", type=int, action="append", required=True)
    p_dm.add_argument("--required-check", action="append", default=[])
    p_dm.add_argument("--board-config", type=Path, default=None)
    p_dm.add_argument("--board-fixture", type=Path, default=None)
    p_dm.add_argument("--actor", default="agent")
    p_dm.add_argument("--repo-root", type=Path, default=None)
    m_src = p_dm.add_mutually_exclusive_group(required=True)
    m_src.add_argument("--delivery-fixture", type=Path, help="Isolated delivery tracker fixture JSON")
    m_src.add_argument("--github", action="store_true", help="Merge via live GitHub/GHES CLI adapter")
    p_dm.add_argument("--fixture-out", type=Path, default=None)
    p_dm.add_argument("--repo")
    p_dm.add_argument("--host")
    p_dm.add_argument("--config", type=Path, default=None)
    p_dm.add_argument("--out", type=Path, default=None)

    p_dc = del_sub.add_parser("cleanup")
    p_dc.add_argument("--repo-root", type=Path, default=Path.cwd())
    p_dc.add_argument("--base", default="main")
    p_dc.add_argument("--branch", required=True)
    p_dc.add_argument("--owned", action="append", default=[])
    p_dc.add_argument("--remote", default="origin")
    p_dc.add_argument("--merge-result", type=Path, default=None)
    p_dc.add_argument("--config", type=Path, default=None)
    p_dc.add_argument("--apply", action="store_true")

    return parser


_INT_PLACEHOLDER_RE = re.compile(r"^<[A-Za-z0-9_.-]+>$")
_INT_PLACEHOLDER_FLAGS = frozenset({"--issue", "--pr", "--max-polls"})


def _normalize_doc_int_placeholders(argv):
    """Replace documentation placeholders like '<N>' strictly for int-typed flags."""
    normalized = []
    tokens = list(argv)
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok in _INT_PLACEHOLDER_FLAGS and i + 1 < len(tokens) and _INT_PLACEHOLDER_RE.match(tokens[i + 1]):
            normalized.extend([tok, "1"])
            i += 2
            continue
        if "=" in tok:
            flag, val = tok.split("=", 1)
            if flag in _INT_PLACEHOLDER_FLAGS and _INT_PLACEHOLDER_RE.match(val):
                normalized.append(f"{flag}=1")
                i += 1
                continue
        normalized.append(tok)
        i += 1
    return normalized


def validate_cli_invocation(argv):
    """Pure static validation of a ticket_flow.py CLI invocation against the real argparse parser."""
    parser = build_parser()
    buf = io.StringIO()
    normalized = _normalize_doc_int_placeholders(argv)
    try:
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            args = parser.parse_args(normalized)
    except SystemExit as exc:
        if exc.code == 0:
            return {"valid": True, "errors": []}
        lines = [line.strip() for line in buf.getvalue().splitlines() if line.strip()]
        return {"valid": False, "errors": [lines[-1] if lines else f"argparse exited with code {exc.code}"]}

    errors = []
    if args.command == "next" and args.issue is not None and args.wave:
        errors.append("--issue and --wave cannot be combined.")
    elif args.command == "run" and args.run_action == "advance":
        if args.repo_root is None and (args.base is not None or args.plan is not None or args.checks is not None):
            errors.append("--base, --plan, and --checks require --repo-root for live packet freshness verification.")
    elif args.command == "review" and args.review_action == "validate":
        if args.repo_root is None and (args.base is not None or args.plan is not None or args.checks is not None):
            errors.append("--base, --plan, and --checks require --repo-root for live packet freshness verification.")
    elif args.command == "review" and args.review_action == "verify":
        if args.mode == "affected" and not args.module and not args.verify_command and not args.config:
            errors.append("affected mode requires at least one test module, --command, or --config.")
    elif args.command == "deliver" and args.deliver_action == "pr":
        if args.apply and not args.github and not args.delivery_fixture:
            errors.append("deliver pr --apply requires --github or --delivery-fixture.")
    elif args.command == "deliver" and args.deliver_action == "ci-wait":
        if args.max_polls < 1:
            errors.append("--max-polls must be >= 1.")
        if args.poll_interval < 0:
            errors.append("--poll-interval must be >= 0.")
    return {"valid": not errors, "errors": errors}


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
    if args.command == "triage":
        return cmd_triage(args)
    if args.command == "board":
        return cmd_board(args)
    if args.command == "review":
        return cmd_review(args)
    if args.command == "deliver":
        return cmd_deliver(args)
    parser.error(f"Unknown command: {args.command}")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"ticket_flow: {exc}", file=sys.stderr)
        sys.exit(1)
