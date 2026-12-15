---
name: issue-triage
description: Turn findings into deduplicated, dependency-validated issue proposals, wire bidirectional blockers, and synchronize configurable Kanban boards.
---

# Issue triage and Kanban synchronization

Use this skill when turning a finding into an actionable issue, validating dependency wiring, checking P2 wave eligibility, or synchronizing Kanban state. Always preview tracker and board mutations before applying with explicit authorization.

## 1. Pre-filing check and deduplication

Before creating any issue, compare the finding against the default branch's recent commits, merged PRs, and open/recently closed issues (`assess_finding` via [triage.py](../../tools/triage.py)):

- **`DUPLICATE`**: Reuse the existing open issue (`reuse_issue`) instead of filing a second one.
- **`ALREADY_FIXED`**: Do not file if closed issues, merged PRs, or default-branch commits already satisfy every acceptance criterion.
- **`PARTIALLY_FIXED`**: File only the remaining uncovered gap (`remaining_criteria`) and reference the prior fix.
- **`NEW`**: File a new issue.

## 2. Proposal contract and Promote Downward

Every proposal must satisfy [triage-proposal.schema.json](../../schemas/triage-proposal.schema.json):

- `priority` (`P0`/`P1`/`P2` by default, or custom priorities configured via `--config` / [ticket-flow-config.schema.json](../../schemas/ticket-flow-config.schema.json)), `track`, `area` (both preserved in rendered issue bodies and previews), `milestone` (required by default; optional when `milestones.required` is `false`), `observed_behavior`, `evidence_paths`, `acceptance_criteria`, `prevention_layer` (`representation` → `static_check` → `executable_test` → `bounded_model` → `prose_policy`), and `verification_steps`.
- Separate **technical prerequisites** (`blocked_by` / `blocks`) from **priority preferences** (`priority_preferences`). Never wire a priority preference as a technical blocker.
- `validate_proposal` rejects missing milestones (when `milestones.required` is `true`, or whenever an explicit milestone name does not exist), self-dependencies, wrong-direction edges (cross-phase reversals or opposing edges), and dependency cycles.
- For wave-priority (`P2` by default) non-checkpoint proposals, `suggest_p2_group` surfaces up to 3 ready, related, same-phase peers. Explicit waves must pass `validate_wave_candidate` (2–4 ready, related, non-checkpoint wave-priority items only).

## 3. Dry-run preview, authorized apply, and read-back

```sh
python tools/ticket_flow.py triage validate --proposal proposal.json --github
python tools/ticket_flow.py triage preview --proposal proposal.json --github
python tools/ticket_flow.py triage apply --proposal proposal.json --github --apply
```

- `validate` and `preview` (and `apply` without `--apply`) perform **zero mutations**.
- Authorized `apply` re-checks idempotency keys and titles so retries after partial writes reuse the existing issue, preserve unrelated labels/metadata, attach sub-issues, wire bidirectional `blocked_by` edges, read back the result, and validate the resulting backlog graph before reporting `APPLIED`.

## 4. Configurable Kanban synchronization

Configure board behavior in JSON matching [board-config.schema.json](../../schemas/board-config.schema.json). Never hardcode board or field IDs.

- `disabled`: Intentionally disabled (`incomplete: false`).
- `issue_pr_fallback`: Derives status from issue/PR state without GitHub Projects.
- `github_projects`: Maps `todo`, `in_progress`, and `done` to configured project field values.

```sh
python tools/ticket_flow.py board sync --config board.json --issue 16 --target in_progress --actor agent-1 --apply
python tools/ticket_flow.py board reconcile-abort --config board.json --issue 16 --actor agent-1 --apply
```

- Refuses `in_progress` if already claimed by another actor (`CONCURRENT_CLAIM`).
- Refuses `done` unless both `merge_confirmed` and `issue_closed` are true.
- Distinguishes `PERMISSION_DENIED` (`incomplete: true`) and `INCOMPLETE` (`incomplete: true`) from `DISABLED` (`incomplete: false`).
- Connected to [issue-driven-development](../issue-driven-development/SKILL.md) for pre-filing triage, wave checks, and Stage 4/9 board updates.
