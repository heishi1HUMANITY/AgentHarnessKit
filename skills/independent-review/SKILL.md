---
name: independent-review
description: Enforceable design review, implementation review, and re-review bound to exact review packets and verification evidence.
---

# Independent review

Use a fresh read-only context (independent agent or human reviewer) when available and authorized. Otherwise stop as `reviewer_unavailable` or explicitly mark the result as `self` (which cannot pass an independent review gate). Do not represent a second prompt in the same conversation as independent.

This workflow is **tracker-neutral and stack-neutral**: it does not require GitHub integer issue IDs, `ticket_flow` backlog state, or Python `unittest`.

## Review packet and result schema

Build a local read-only review packet via [review_packet.py](../../tools/review_packet.py) so raw secrets and the implementer's verdict are excluded automatically. `--issue` is optional; pass `--ref <ID>` for any external tracker or omit both for standalone branch reviews:

```sh
python tools/ticket_flow.py packet --repo-root . --base main --criteria "<criterion>" --out "<OUTSIDE/packet.json>"
python tools/ticket_flow.py packet --repo-root . --base main --ref PROJ-123 --criteria "<criterion>" --out "<OUTSIDE/packet.json>"
python tools/ticket_flow.py packet-check --packet "<OUTSIDE/packet.json>" --repo-root . --base main
```

Record the review disposition in JSON matching [review-result.schema.json](../../schemas/review-result.schema.json) and validate it via [review_gate.py](../../tools/review_gate.py). For `review verify`, full mode runs configured `verification.command` (`--config` or `.agent-harness/ticket-flow.json`), then `.agent-harness/verify.py` when present, falling back to Python `unittest` only when neither exists; pass `--command` for any stack or `--build-only` for non-test build checks:

```sh
python tools/ticket_flow.py review validate --result review.json --packet packet.json --author-id author-1 --designer-id designer-1
python tools/ticket_flow.py review verify --mode full
python tools/ticket_flow.py review verify --mode affected --module tests.test_review_gate
python tools/ticket_flow.py review verify --command node --command=--test --command pass.test.mjs
```

## Gate rules

1. **Design review (Stage 3)**: Bind `binding.base_sha` and `binding.plan_digest` to the preflight plan. Changes to the plan require a fresh design review.
2. **First implementation review (Stage 5)**: Reviewer `id` and `context_id` must be independent of both author and designer. Bind `base_sha`, `candidate_digest`, `packet_digest`, and `checks_digest`.
3. **Fix & re-review (Stages 6–7)**: Use `--mode affected` for fast targeted re-runs, then `--mode full` before final approval. Re-review binds to the updated digests and may preserve `thread_id` for focused follow-up.
4. **Stall escalation**: If an open `blocker` or `major` finding fingerprint repeats across rounds without resolution, `evaluate_review_gate` returns `ESCALATE_STALLED_FINDING` so the owner can decide.
5. **Post-approval changes**: Any code or CI-fix commit after approval changes `candidate_digest` and invalidates prior approval until re-reviewed.

## Trust boundary of local records

Local review packet and result JSON files are unprivileged workspace artifacts. Integrity comes from binding digests (`base_sha`, `plan_digest`, `candidate_digest`, `packet_digest`, `checks_digest`), `read_only_verified`, and independent reviewer identity/context checks rather than file permissions.

## Repository prerequisites, fallback, and self-review

- **Repository prerequisites**: Protect the base branch, require trusted CI status checks, and keep owner approval authority and [ci-policy.schema.json](../../schemas/ci-policy.schema.json) baselines outside candidate-controlled files (see [examples/ci-integration](../../examples/ci-integration/README.md)).
- **Unavailable review infrastructure**: When an independent agent or human reviewer cannot run, record `reviewer_status: "reviewer_unavailable"` (or `BLOCKED`) and stop rather than treating a local digest regeneration as owner approval.
- **Self-review representation**: If the author checks their own work, represent it explicitly as `reviewer_kind: "self"` (`SELF_REVIEW_ONLY`, `unqualified_pass: false`). Self-review never grants an unqualified `PASS` for protected changes.
