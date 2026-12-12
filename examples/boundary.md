# Example – a checkout module

A checkout team confirmed a rule: browser-facing code may use the quote API, but may never depend on the accounting adapter. Their original check saw only direct imports. The team added a shared library, which made an indirect dependency possible.

Run `python examples/demo.py` from the kit. It creates a disposable workspace, installs the scaffold, supplies a synthetic dependency graph and configures a real process to check it. Expect NOT_RUN → PASS → FAIL → PASS. No project or package installation is needed.

The bad case adds `ui → shared → accounting`. The control uses `ui → shared → quote-api` with an allowed cycle. The detector returns a concrete path to help the agent fix the owner of the dependency. A missing module leaves the check incomplete and exits nonzero.

In a real project, generate the graph from the build tool for each required variant. A hand-maintained graph cannot detect changes in deployed code. Run the negative fixture against the detector separately from checking the current graph. Keep the module names and business rule with the project.
