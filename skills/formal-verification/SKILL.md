---
name: formal-verification
description: Model a bounded protocol or workflow with consequential interleavings and relate model properties to real implementation events.
---

# Formal verification

Use when ordering, retries or shared state make examples insufficient. Prefer a small executable state machine if that answers the question. Choose a dedicated model checker only with a concrete requirement and maintainable toolchain.

- Record actors, state, initial conditions, transitions, environmental assumptions and bounds. Separate safety from progress and state fairness assumptions explicitly.
- Give each property a positive witness that reaches the relevant transition. Run a known fault in a separate copy and require a counterexample naming the intended property. Report bounds and incomplete exploration.
- Map abstract events to real decision points using test-only observers. Use synthetic identifiers and exclude payloads. Check implementation traces against the model and drive actual components with model-derived scenarios. Do not let the runner decide the expected outcome for the component.
- Map property → model → configuration → witness → implementation observation → CI job. Review changes to bounds, fixtures and properties independently from implementation changes.

Example: for an approval workflow require at most one completion per request. Exercise an accepted request, an expired one and a duplicated completion. A model run alone says nothing about which implementation paths actually emitted observations.
