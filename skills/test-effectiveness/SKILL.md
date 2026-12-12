---
name: test-effectiveness
description: Evaluate whether tests detect meaningful changes in behavior using a scoped negative experiment or mutation-testing pilot.
---

# Test effectiveness

Choose a documented decision with a high cost of silent failure. Write down the expected observable failure, detecting test and acceptable controls before experimenting. Reproduce the unmodified baseline first.

Run the smallest counterexample in a disposable local fixture. For instance, change an inclusive boundary to exclusive in a copy and exercise the exact boundary. Confirm the expected assertion fails and the neighboring control still passes. A crash, unrelated failure or timeout is inconclusive. Keep the product tree and trusted oracle intact.

For a larger authorized pilot, select modules, tool-compatible tests and a bounded time budget. Separate detected, survived, uncovered, invalid, timed out and reviewed-equivalent changes. Do not promote a trial percentage to a required gate without a stable baseline and owner decision.

For each meaningful survivor, add a focused regression, obtain a requirement decision or document equivalence with evidence. Report what remains untested. Model faults, production-code mutations and agent-performance evaluations answer different questions.
