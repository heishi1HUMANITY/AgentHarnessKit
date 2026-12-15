---
name: issue-driven-development
description: Executable nine-stage ticket delivery workflow with dependency-aware ready-issue selection, review packets, and safe recovery.
---

# Issue-driven delivery (`ticket-flow`)

`ticket-flow` is **one optional, policy-configurable reference workflow** built on top of AgentHarnessKit (it is not required for core harness adoption or standalone [independent review](../independent-review/SKILL.md)). Use this skill when asked to pick the next ready issue, start a specific issue, resume an interrupted delivery, or prepare a plan-only proposal. Keep all backlog inspection read-only until authorized to implement.

## Entry modes and authorization

Distinguish the requested **mode** from the granted **authorization**:

| Request | Mode | Default authorization |
| --- | --- | --- |
| "Pick the next ready issue" / "次に着手できる Issue を選んで進めて" | `next` | `implement` (stop before merge unless `merge` is granted) |
| "Start issue #N" / "Issue #N に着手して" | `named` | `implement` (stop before merge unless `merge` is granted) |
| "Resume issue #N / run" | `resume` | Inherit existing run authorization |
| "Plan only" / "Register issues only" | `plan_only` / `next` | `plan_only` (stops after Stage 3) / `register_only` (stops after Stage 1) |

- **Never** treat a request to inspect, plan, or register issues as permission to edit code, claim work, open a PR, or merge.
- **One issue, one branch, one PR** is the default. Only use `--wave` when explicitly asked for a wave of **2–4 ready, related, non-checkpoint P2** issues (validated via `triage wave-check` in [issue-triage](../issue-triage/SKILL.md)).
- **Checkpoints**: An open non-tracking checkpoint in an earlier configured phase blocks all work in later phases.
- **Explicit phase order**: Rank phases by configured order (`Phase 0, Phase 1, Phase 2, Phase 3` by default, or `--phase-order`), then priority (`P0 > P1 > P2`), longest remaining path, distinct downstream count, and issue ID. Never sort by remote milestone number.

## CLI entry point and declarative configuration

All commands run from the kit root (or with its path) using Python 3.10+ standard library only via [ticket_flow.py](../../tools/ticket_flow.py). Customize GitHub Enterprise Server hosts, optional milestones, priority labels/order, branch prefixes, protected branch patterns, and verification commands via `--config <workflow.json>` or `.agent-harness/ticket-flow.json` (see [ticket-flow-config.schema.json](../../schemas/ticket-flow-config.schema.json); defaults preserve existing behavior):

```sh
python tools/ticket_flow.py next --github
python tools/ticket_flow.py next --github --issue 13
python tools/ticket_flow.py graph --github
python tools/ticket_flow.py next --github --config workflow-config.json --host ghe.example.com
```

For offline or provider-neutral testing, pass `--fixture <path>` instead of `--github`. See [backlog.schema.json](../../schemas/backlog.schema.json) and [ticket-flow-state.schema.json](../../schemas/ticket-flow-state.schema.json).

## Nine-stage delivery contract

Track progress in a local state file outside the repository working tree (e.g. a temporary or scratch path) using `python tools/ticket_flow.py run init --state /tmp/issue-13-state.json --issue 13` (followed by `run advance`, `run status`, `run resume`, and `run validate`). Skipping a required review, changing reviewed inputs without re-review, or skipping required CI blocks advancement.

1. **`select` — Select ready work and delivery mode**:
   Run `next` (or `next --issue N` / `next --wave`). Confirm `complete: true`, no cycles, and `status == "READY"`. If `BLOCKED`, report exact blockers (`open`, `in_progress`, `missing`, `checkpoint`) and the next valid action, then stop.
2. **`preflight` — Check base, criteria, baseline, and verification plan**:
   Fetch/compare against the current default branch, extract observable acceptance criteria, record actual baseline test results (e.g. `python -m unittest discover -s tests -v`), and write a concrete verification plan.
3. **`design_review` — Independent design review**:
   Generate a local `design` review packet (`packet --kind design --plan <plan-file>`) excluding implementer verdicts. Obtain an independent design review (manual fallback: request a fresh read-only context or human reviewer; stop as `reviewer_unavailable` if none is available). Under `plan_only` authorization, stop cleanly here (`plan_only_complete`).
4. **`implement` — Isolated branch, claim, implement, and test**:
   Re-check issue eligibility before claiming. Create an isolated non-default branch, record the claim in state (never double-claim), implement the smallest scoped change, and run the required verification command so `verification.status == "PASS"` binds to the exact `candidate_digest`.
5. **`impl_review` — Fresh independent implementation review**:
   Generate a local `implementation` review packet (`packet --kind implementation`) with criteria, base/head SHAs, tracked diff, relevant untracked additions, actual check results (or `MISSING`), and gaps. Raw secrets and implementer verdicts are excluded automatically. Submit to a fresh read-only reviewer (see [independent-review](../independent-review/SKILL.md)). If approved with zero blocking findings, stages 6–7 are `not_needed`.
6. **`fix_reverify` — Fix findings and reverify**:
   Address all findings, update tests, re-run verification bound to the new `candidate_digest`. Any prior review approval is invalidated.
7. **`re_review` — Re-review the exact candidate**:
   Verify packet freshness (`packet-check`), regenerate a `re-review` packet for the updated candidate, and obtain independent approval on the exact diff and checks.
8. **`pr_ci_merge` — PR, required CI, and authorized merge**:
   Confirm the active approval matches `candidate_digest`. Prepare PR evidence with closing links (`deliver pr-body --out ...` via [delivery.py](../../tools/delivery.py)), create/reuse the PR via file/stdin-safe `deliver pr --body-file <file>` (rejecting shell control-character corruption), poll required CI on the exact `head_sha` (`deliver ci-wait`), and execute `deliver merge` only when `merge` authorization was explicitly granted (otherwise stop cleanly as `awaiting_merge_authority`).
9. **`reconcile_close` — Confirm closure, sync base, clean up, report next**:
   Confirm PR merge and issue closure, prune stale remote refs (`git fetch --prune`), fast-forward/sync the local base, clean only owned merged non-protected branches (`deliver cleanup --apply`), update the project board (see [issue-triage](../issue-triage/SKILL.md)), and run `next` to report newly unblocked work.

```sh
python tools/ticket_flow.py deliver branch --repo-root . --issue 13 --slug scoped-fix --design-approved
python tools/ticket_flow.py deliver stage --repo-root . --path tools/delivery.py
python tools/ticket_flow.py deliver pr-body --issue 13 --criteria "Acceptance verified" --out /tmp/pr-body.md
python tools/ticket_flow.py deliver pr --branch feat/issue-13-scoped-fix --base main --head-sha abc1234 --title "Fix #13" --body-file /tmp/pr-body.md
python tools/ticket_flow.py deliver ci-wait --pr 18 --head-sha abc1234 --github
python tools/ticket_flow.py deliver merge --pr 18 --head-sha abc1234 --approval /tmp/approval.json --verification /tmp/checks.json --ci-result /tmp/ci.json --authorization merge --issue 13 --github
python tools/ticket_flow.py deliver cleanup --repo-root . --base main --branch feat/issue-13-scoped-fix --owned feat/issue-13-scoped-fix --apply
```

## Review packets and staleness

```sh
python tools/ticket_flow.py packet --repo-root . --issue 13 --base main --criteria "Selection is deterministic" --out /tmp/packet.json
python tools/ticket_flow.py packet-check --packet /tmp/packet.json --repo-root . --base main
```

- Packets are local and read-only. Sensitive paths (`.env`, `*.pem`, `*.key`, `*credentials*.json`) and secret patterns are redacted automatically and recorded in `gaps`.
- If tracked files, untracked files, acceptance criteria, plan, or check results change after packet generation, `packet-check` exits nonzero (`fresh: false`) and the stale review cannot advance Stage 8.

## Fresh-session invocation and recovery examples

**Start next ready issue (new session):**
> Read `AGENTS.md` and `skills/issue-driven-development/SKILL.md`. Run `python tools/ticket_flow.py next --github` to select the next ready issue, complete Stages 1–3, and implement on an isolated branch (stop before merge unless authorized).

**Start a specific issue (new session):**
> Read `AGENTS.md` and `skills/issue-driven-development/SKILL.md`. Run `python tools/ticket_flow.py next --github --issue 13`. If eligible, initialize a run state and execute Stages 1–8; if blocked, report the exact blockers and next valid action.

**Recover an interrupted session without double-claiming:**
```sh
python tools/ticket_flow.py run resume --state /tmp/issue-13-state.json
python tools/ticket_flow.py packet-check --packet /tmp/issue-13-packet.json --repo-root . --base main
```
`resume` inspects the existing claim owner (`claim_action: "reused"`), reports the exact `resume_stage` and `next_action`, and blocks if another owner holds the claim. See [ticket-flow-handoff](../../patterns/ticket-flow-handoff.md) for the Phase 0 checkpoint evidence and repeatable handoff.
