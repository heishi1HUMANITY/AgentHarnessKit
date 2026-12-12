---
name: issue-driven-development
description: Turn a scoped engineering issue into an evidence-backed change, or organize a dependency-aware delivery queue.
---

# Issue delivery

When planning, compare the current base revision, open work and prior fixes. Extract observable acceptance criteria and the smallest failing example. Capture evidence paths, prerequisites, risk, validation and exclusions. Keep proposals local unless tracker updates were requested.

For a queue, distinguish a technical dependency from a priority preference. Record edges prerequisite → dependent. Detect cycles and unknown dependencies before ranking. Within the active milestone pick an unblocked, unclaimed item by impact, then longest dependent chain. Do not batch unrelated changes or cross an explicit release checkpoint.

For authorized implementation, establish the baseline. Test the failing case, make the smallest change, then run affected checks and required final gates. For a consequential change request an [independent review](../independent-review/SKILL.md) within the available authorization. Revisit the exact updated diff after fixes. If the same finding stalls twice, surface the decision and evidence.

Hand off acceptance criteria mapped to actual checks, gaps and the next unblocked work. Confirm the exact reviewed revision and required CI before any authorized merge. Respect local ownership of worktrees, branches and modified files.
