# Public benchmark: protocol (committed BEFORE the first run)

This file was committed before CloudDoctor was ever run on this set. The results file (`docs/PUBLIC_BENCHMARK.md`) comes later, and
this protocol is not edited after seeing results; any change goes in a dated note at the bottom.

## Source
`BishopFox/iam-vulnerable` (MIT licence), commit `0f298666f9b7cfa01488b86912afdb211773188a`. Files read: `modules/free-resources/**/*.tf`.
Nothing from that repository is copied into this one; the script clones the pinned commit and reads it.

## Unit and labels
Unit: one `aws_iam_policy` resource (its `policy` document). Labels come from the **repository's own naming**, not from me:
- **exploitable** (should be flagged): resource name starts with `privesc` or `fn` (the `fn*` files are the author's "false negative" tests: exploitable policies that tools often miss).
- **not exploitable** (should not be flagged): name starts with `fp` or is `deny-all` (the `fp*` files are the author's "false positive" tests).
- Policies with any other name are listed but not scored.
Role trust documents in the same files are reported separately and not scored.

## What counts
- **Detected** (exploitable policy): CloudDoctor gives at least one rule finding of severity Medium or higher, **or** an escalation-pattern note. Reported three ways: rules only, notes only, either.
- **Flagged** (not-exploitable policy): at least one rule finding of severity Medium or higher, or an escalation note.
- CloudDoctor judges each policy on its own, never the combination of policies attached to one principal. `fp2-allow-all` is half of an allow-plus-deny pair; alone it IS an allow-all, so flagging it is expected, and it is reported as such, not hidden.

## Predictions (written now, before the run)
- At least 60% and at most 85% of exploitable policies are detected by "either". The non-IAM paths (SageMaker, SSM, CodeBuild, Glue, Data Pipeline, EC2 Instance Connect) are the likely misses, because the 16 escalation patterns and the rules are IAM-centred.
- `fn2`, `fn3` and `fn4` (exploitable despite a resource or condition constraint, or via NotAction) are likely partly missed or flagged only as "unsupported/heuristic".
- Of the 5 non-exploitable policies, at least 1 is flagged (`fp2-allow-all`, by design) and at most 3.

## Limits stated in advance
- The labels are one author's judgement of exploitability in a lab setup; this is a public sample, not a measure of real-world accuracy.
- Small set; intervals are Wilson 95% and wide.
- Terraform values the file cannot resolve become placeholders; policies built that way are reported as such.
- The pinned commit may disappear or change upstream; the result file records the commit used.
