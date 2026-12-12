---
name: project-assessment
description: Inspect an unfamiliar codebase and produce a read-only, evidence-based plan for AI development adoption or migration.
---

# Project assessment

Run `python "<KIT>/tools/kit.py" assess "<TARGET>"` with absolute paths. Do not execute project scripts, install packages or write reports in assessment mode. Without Python, inventory root manifests and immediate module roots manually.

- Read the target guide, contribution rules, task runner and required CI jobs. Review nested projects indicated by `nested`, workspace declarations and the paths actually built by CI. A missing marker is inconclusive. Use the [stack notes](../../adapters/stacks.md) only for relevant ecosystems.
- Identify one important behavior, its owner, the current check and the evidence gap. Mark inferred constraints separately from documented policy. Inspect configuration selectively and avoid disclosing secrets, command bodies or customer data.
- Distinguish a baseline reported by an existing artifact from one reproduced now. Offer specific baseline commands for authorized execution later.
- Return a compact table with evidence paths, confirmed checks, uncovered paths, recommended change, risk, and verification. List human decisions only where necessary. When an existing gate is adequate recommend reusing it.
