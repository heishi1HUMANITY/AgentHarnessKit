# Adoption Guide and Local Conformance Procedure

## 1. Adopting AgentHarnessKit on a target project

1. **Assess read-only**: `python tools/kit.py assess <target>` (never runs target commands).
2. **Preview and bind plan**: `python tools/kit.py plan <target> --check <id> --plan-out <outside/plan.json>` (or `--scaffold-only`).
3. **Install safely**: `python tools/kit.py apply <target> --plan <outside/plan.json>`.
4. **Run the gate**: `python <target>/.agent-harness/verify.py` (optionally `--policy <policy.json>`).
5. **Check readiness**: `python tools/kit.py status <target> --plan <plan.json> --receipt <receipt.json>`.
6. **Maintain & upgrade**: `python tools/kit.py diagnose <target>`, then `upgrade-plan --plan-out ...` and `upgrade --plan ... --apply`.
7. **Propose CI integration (opt-in)**: `python tools/kit.py ci-propose <target>`.

## 2. Local conformance and verification procedure

Run the full dependency-free kit verification suite:

```sh
python tools/verify_kit.py --mode full
python -m unittest discover -s tests -v
```

## 3. Conformance model assumptions and residual risks

- **Bounded model**: [conformance.py](../tools/conformance.py) models the 6 lifecycle states (`UNINITIALIZED` -> `ASSESSED` -> `PLANNED` -> `APPLIED` -> `VERIFIED` -> `READY`) aligned with [lifecycle.py](../tools/lifecycle.py).
- **Assumptions**: Sequential single-target execution; local CLI and `.agent-harness/verify.py` are the ground-truth implementation under test.
- **Explicitly unexecuted / uncovered**:
  - Live `php`/`composer` binary execution is labeled `UNEXECUTED_HOST_DEPENDENCY_ABSENT` when those binaries are absent on the host/CI runner; synthetic Laravel fixtures exercise the gate contract.
  - Concurrent multi-actor writes to `.agent-harness/` and live remote GitHub branch-protection enforcement are outside the local unit-test boundary.
