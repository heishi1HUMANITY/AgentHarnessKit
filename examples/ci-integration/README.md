# Opt-In Target CI Integration Example

This directory provides a minimal, opt-in CI integration example for target repositories adopting AgentHarnessKit.

- **Separate from Kit CI**: `.github/workflows/kit-ci.yml` verifies AgentHarnessKit itself and is never copied or coupled to target repositories.
- **Preserves Existing Jobs**: Use `python tools/kit.py ci-propose <target>` to inspect existing workflows (`.github/workflows/*.yml`, `.gitlab-ci.yml`, `azure-pipelines.yml`, `Jenkinsfile`) read-only and generate a reviewable proposal without modifying target files.
- **Repository Settings & Prerequisites**:
  - Protect the default branch (`main`) and require pull-request status checks from the trusted CI runner.
  - Pin third-party GitHub Actions to full 40-character commit SHAs rather than floating major tags.
  - **Separate gate policy from CI protected-surface policy**:
    - Gate execution (`python .agent-harness/verify.py --org-policy ... --policy ...`) consumes Team Policy files matching [team-policy.schema.json](../../schemas/team-policy.schema.json) fetched from a trusted external or protected-base location (never from the untrusted PR workspace, and never `ci-policy.json`).
    - Protected-surface change verification (`kit.py ci-verify`) separately consumes `trusted-ci-policy.json` matching [ci-policy.schema.json](../../schemas/ci-policy.schema.json) alongside external owner approval records stored outside candidate-controlled files.
  - Never enable repository-wide enforcement or external publishing as an incidental side effect of onboarding.
- **Files**:
  - [minimal-gate-workflow.yml](minimal-gate-workflow.yml): Minimal GitHub Actions workflow for repositories without existing CI.
  - [trusted-ci-policy.json](trusted-ci-policy.json): Example trusted CI policy matching [ci-policy.schema.json](../../schemas/ci-policy.schema.json).
