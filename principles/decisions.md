# Choosing a control

Use the least expensive control that reliably detects the observed failure. A project can use different controls in different modules. Avoid numeric maturity scores.

| Evidence | First investment | Escalate when |
| --- | --- | --- |
| New workspace with no executable behavior | One example of observable behavior and a native test command | Multiple checks need a single entry point |
| Existing service with CI | Inventory and reproduce its required checks | Local and CI results differ |
| Boundary repeatedly violated | Move ownership into types or module visibility, then enforce the resolved graph | Transitive paths or alternate build variants escape the rule |
| High-cost decision logic | Boundary examples, properties and a small fault experiment | State order or concurrency dominates behavior |
| Irreversible state transitions | Explicit states, forbidden outcomes and replayable traces | Interleavings justify a bounded model and someone can maintain it |

## Inverted Pyramid and Promote Downward

For each recurring failure try representation or API, static enforcement, then executable behavior checks. Keep policy decisions and non-obvious project facts in the agent guide. Retire a redundant instruction only after its replacement catches a known bad example and accepts a valid one.

## Artifact-first review

Anchor evidence to reviewed inputs. Check scope, omitted work, pre-existing failures and changes to expected answers before reading the implementation diff. Compare the approved baseline when an implementation and its tests change together. A check cannot independently approve a relaxation of its own criteria.

## Human ownership

Surface decisions about business policy, allowed data flows, destructive operations, acceptance criteria and exceptions to the responsible person. Existing authorization applies within its scope. Keep sensitive examples synthetic and evidence local unless sharing is authorized. An assessment or recommendation grants no permission to publish, edit issue trackers or change production settings.
