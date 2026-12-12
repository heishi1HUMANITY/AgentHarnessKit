# Phase 0 Ticket-Flow Handoff and Checkpoint Evidence

This document records the Phase 0 checkpoint for `AgentHarnessKit` (`#19`) and provides a repeatable fresh-session handoff without relying on prior conversation history or private plugins.

## Fresh-session handoff

Start in a clean checkout with Python 3.10+ (standard library only):

1. Read [AGENTS.md](../AGENTS.md) and [issue-driven-development](../skills/issue-driven-development/SKILL.md).
2. Run read-only queue selection:
   - Next ready issue: `python tools/ticket_flow.py next --github`
   - Named issue check: `python tools/ticket_flow.py next --github --issue <N>`
   - Full dependency graph: `python tools/ticket_flow.py graph --github`
3. Run the automated regression suite:
   ```sh
   python -m unittest discover -s tests -v
   ```
4. Follow the nine-stage contract (`select` -> `preflight` -> `design_review` -> `implement` -> `impl_review` -> `fix_reverify` -> `re_review` -> `pr_ci_merge` -> `reconcile_close`) using [ticket_flow.py](../tools/ticket_flow.py).

## Live vs. simulated evidence

### Live repository evidence (observed on `heishi1HUMANITY/AgentHarnessKit`)
- **#13** delivered via PR `#20` (`e2d6c29`), issue closed, unblocking `#16` and `#17`.
- **#16** delivered via PR `#21` (`1efc3aa`), issue closed, live read-only `triage preview` verified against repository milestones/issues.
- **#17** delivered via PR `#22` (`1fd7b09`), issue closed, independent read-only review + gate verification.
- **#18** delivered via PR `#23` (`4fa5a64`), issue closed, automated delivery & safe cleanup primitives.
- Live read-only `next --github` and `graph --github` verified Phase 0 milestone #4 ranking ahead of Phase 1 milestone #1.

### Simulated / isolated fixture evidence (`tests/test_phase0_checkpoint.py`)
- Full nine-stage lifecycle in a disposable Git repository with a bare remote, `FakeDeliveryAdapter`, and `InMemoryBoardAdapter`:
  - Clean checkout discovery, `next` & `named` selection, blocked-issue rejection, and explicit phase ordering.
  - Pre-filing triage, design review, isolated branch & claim, implementation, fresh review, major finding -> fix -> reverify -> re-review, PR & delayed CI, authorized merge, confirmed closure, board `Done` sync, safe cleanup, and next selection.
  - Negative/recovery paths: interruption & `resume_run` without double-claiming, `reviewer_unavailable` stop state, stale approval after diff edit, failed CI loop, unrelated dirty file preservation, and stopping at missing authorizations (`register_only`, `plan_only`, `implement`).
  - Synthetic closure of `#19` confirming Phase 1 items (`#2`, `#6`, `#8`) become newly eligible.

## Residual risks and follow-ups
- **Repository CI workflow (`#8`)**: No GitHub Actions workflow is configured yet; PR checks are currently verified locally via `python -m unittest discover -s tests -v`.
- **Live GitHub Projects v2 write verification**: `GitHubProjectsBoardAdapter` GraphQL mutations were verified against mocked GraphQL runners and in-memory fixtures rather than a live Projects v2 board.
- **Live `GitHubTrackerAdapter` / `GitHubDeliveryAdapter` writes**: Tested with mocked/in-memory adapters; live PR/issue mutations used `gh` CLI directly during Phase 0 delivery.
