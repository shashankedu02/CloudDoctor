# Held-out check: protocol and predictions (written before the first run)

## Why this is held out
CloudDoctor's rules and 27 escalation patterns were written from public IAM research and tuned on BishopFox/iam-vulnerable and the handwritten cases. This check uses a **different corpus** and a **different oracle that CloudDoctor's code never saw**:

- **Corpus:** `SummitRoute/aws_managed_policies` at `c50715d260b1f9981e6e233cec20a1f145d46a54` (a March 2020 snapshot, 628 AWS managed policy documents). It is old: current AWS policies differ, so this says nothing about today's policy set.
- **Oracle:** the user-escalation method table in Pacu (`RhinoSecurityLabs/pacu` at `7dd34aa0856b2a964763a70be9dc9d78abc08a81`, `iam__privesc_scan`), extracted by `benchmark/heldout/extract_oracle.py` into `benchmark/heldout/oracle.json` (26 methods, only the permissions Pacu marks as required).
- **Oracle label:** a policy is `oracle-exploitable` for a method if every required permission is granted by an `Allow` statement's `Action` (wildcards matched). `Deny`, `Resource`, `Condition` are ignored. Policies with an `Allow`+`NotAction` are `undecidable` and excluded.
- **What the oracle is not:** proof that an attack works. It is another tool's list of "potential" methods, so agreement means "same reading of the actions", not "exploitable in an account".

## What is measured
1. **Policy recall:** of oracle-exploitable policies, the share where CloudDoctor gives at least one Medium+ finding or an escalation-path note.
2. **Method-pair recall:** over every (policy, oracle method) pair, the share where CloudDoctor emits the mapped pattern (mapping fixed in `benchmark/heldout/run.py` before the run). Pacu methods with no CloudDoctor pattern count as misses and are listed.
3. **Disagreement:** of oracle-negative policies, the share where CloudDoctor emits an escalation-path note (usually patterns Pacu does not have, such as SSM or SageMaker), and the share with a Medium+ finding.

## Predictions (fixed before running)
- Policy recall: **at least 95%** (most oracle-positive policies are wildcard grants).
- Method-pair recall: **between 55% and 90%**, because six Pacu methods (two CodeStar, one CodeStar passrole, Lambda cross-account, two Lambda+DynamoDB triggers) have no CloudDoctor pattern and wildcard policies match all of them.
- Oracle-negative policies with a CloudDoctor escalation note: **between 3% and 25%** (patterns Pacu lacks).
- No crash on any of the 628 documents.

## Rules
- The first run is recorded in `docs/HELDOUT_FIRST_RUN.md` and never edited.
- Anything fixed afterwards is labelled "tuned, not held-out" in `docs/HELDOUT.md`.
