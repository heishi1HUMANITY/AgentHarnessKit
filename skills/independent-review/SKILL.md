---
name: independent-review
description: Review a design, diff or verification receipt against agreed acceptance criteria and distinguish observed failures from untested risks.
---

# Independent review

Use a fresh read-only context if available and authorized. Otherwise report that the review is a self-review. Do not represent a second prompt in the same conversation as independent.

Build the review packet from the user requirement, baseline and candidate identifiers, expected outcomes, relevant file list including new files, actual diff, run evidence and gaps. Exclude the implementer's verdict from the initial assessment. Keep sensitive data local. Inspect the reviewed snapshot without modifying it.

1. Check evidence first. Match scope, platform, inputs, revision, exit codes, test discovery and skipped work. Compare changed checks, fixtures and specifications to the baseline. Identify who approved new behavior.
2. Read the diff and follow affected callers. Try a normal case, a realistic failure and a recovery path. Test the strongest alternative explanation before raising a defect.
3. For each material finding give the path and line, trigger, consequence, supporting observation and smallest useful regression test. Separate confirmed defects, unanswered questions and residual risk.
4. Return a disposition for the reviewed snapshot. If evidence is insufficient state what would change the decision. Re-review changed paths and any affected expectations after fixes. A changed snapshot does not inherit approval automatically.
