# Held-out check: first run (frozen, never edited)

Run once, before any change, from the protocol in [HELDOUT_PROTOCOL.md](HELDOUT_PROTOCOL.md) (committed first). Corpus: SummitRoute/aws_managed_policies `c50715d` (March 2020 snapshot). Oracle: Pacu `7dd34aa` method table.

| Measure | Prediction | Result | Verdict |
|---|---|---|---|
| Documents read without crash | all 628 | 628 of 628 (1 undecidable, excluded from the oracle) | held |
| Policy recall (Medium+ finding or path note) | at least 95% | 52 of 52 = 100% | held |
| Method-pair recall | 55-90% | 113 of 138 = 81.9% | held |
| Oracle-negative policies with an escalation note | 3-25% | 15 of 575 = 2.6% | **missed** (just below the range) |

Not predicted, reported anyway: 182 of 575 oracle-negative policies (31.7%) have a Medium+ finding. Those come from the ordinary rules (wildcard resources and similar), not from escalation notes, and the oracle does not look at them, so this is not a false-alarm rate.

## What the misses were
- All 25 missed method pairs belong to six Pacu methods that CloudDoctor had no pattern for: CodeStarCreateProjectFromTemplate, CodeStarCreateProjectThenAssociateTeamMember, PassExistingRoleToNewCodeStarProject, PassExistingRoleToNewLambdaThenInvokeCrossAccount, PassExistingRoleToNewLambdaThenTriggerWithExistingDynamo and ...WithNewDynamo. For every method that had a pattern, the pattern fired.
- The 15 oracle-negative policies with a note are SSM, SageMaker, CloudFormation, Connect and similar; those patterns exist in CloudDoctor but not in Pacu's table (a disagreement of coverage, not a clear error).

## Limits
One oracle, one 2020 snapshot, same-policy reading only (no `Deny`, resources or conditions on either side). This tests whether CloudDoctor's action matching agrees with another tool's table and whether its table is missing methods. It does not show exploitability.
