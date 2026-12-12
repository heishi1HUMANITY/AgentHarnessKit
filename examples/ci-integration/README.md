# Opt-In Target CI Integration Example

This directory provides a minimal, opt-in CI integration example for target repositories adopting AgentHarnessKit.

- **Separate from Kit CI**: `.github/workflows/kit-ci.yml` verifies AgentHarnessKit itself and is never copied or coupled to target repositories.
- **Preserves Existing Jobs**: Use `python tools/kit.py ci-propose <target>` to inspect existing workflows (`.github/workflows/*.yml`, `.gitlab-ci.yml`, `azure-pipelines.yml`, `Jenkinsfile`) read-only and generate a reviewable proposal without modifying target files.
- **Repository Settings & Prerequisites**:
  - Protect the default branch (`main`) and require pull-request status checks from the trusted CI runner.
  - Store `trusted-ci-policy.json` and owner approval records outside candidate-controlled files (e.g., on the protected base branch or external review system).
  - Never enable repository-wide enforcement or external publishing as an incidental side effect of onboarding.
- **Files**:
  - [minimal-gate-workflow.yml](minimal-gate-workflow.yml): Minimal GitHub Actions workflow for repositories without existing CI.
  - [trusted-ci-policy.json](trusted-ci-policy.json): Example trusted CI policy matching [ci-policy.schema.json](../../schemas/ci-policy.schema.json).
