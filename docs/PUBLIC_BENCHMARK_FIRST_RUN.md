# Public benchmark: FIRST RUN (frozen record, never regenerated)

_This is the first run, made before any change prompted by it. It is kept as written. The current numbers are in [PUBLIC_BENCHMARK.md](PUBLIC_BENCHMARK.md)._

Source: `https://github.com/BishopFox/iam-vulnerable.git` at commit `0f298666f9b7cfa01488b86912afdb211773188a` (MIT licence). Nothing from it is copied here. Labels are the repository's own policy names (`privesc*`, `fn*` = exploitable; `fp*`, `deny-all` = not exploitable).

## Result

| Measure | Result |
|---|---|
| Exploitable policies analysed | 37 |
| Detected by a rule finding (Medium or higher) | 21/37 = 57% (95% CI 41-71%) |
| Detected by an escalation-pattern note | 20/37 = 54% (95% CI 38-69%) |
| **Detected by either** | **29/37 = 78% (95% CI 63-89%)** |
| Not-exploitable policies analysed | 5 |
| Not-exploitable policies flagged | 3/5 = 60% (95% CI 23-88%) |
| Labelled policies the tool could not analyse | 0 |

The set is small and one author's lab labels. Intervals are Wilson 95%. This measures agreement with that author's labels, not real-world accuracy.

## Every exploitable policy

| policy | rule findings (Medium+) | escalation notes | detected |
|---|---|---|---|
| privesc-AssumeRole-high-priv-policy | IAM-001, IAM-002, IAM-003, IAM-004, IAM-005, IAM-006, IAM-007 | create-policy-version, set-default-policy-version, attach-role-policy, put-role-policy, attach-user-policy, put-user-policy, attach-group-policy, put-group-policy, add-user-to-group, create-access-key, login-profile, update-login-profile, update-assume-role-policy, passrole-ec2, passrole-lambda, passrole-cloudformation | yes |
| privesc-CloudFormationUpdateStack | none | none | **NO** |
| privesc-codeBuildCreateProjectPassRole-policy | IAM-002, IAM-003, IAM-007 | none | yes |
| privesc-ec2InstanceConnect-policy | none | none | **NO** |
| privesc-sageMakerCreateNotebookPassRole-policy | IAM-002, IAM-003, IAM-007 | none | yes |
| privesc-sageMakerCreatePresignedNotebookURL-policy | none | none | **NO** |
| privesc-sageMakerCreateProcessingJobPassRole-policy | IAM-002, IAM-003, IAM-007 | none | yes |
| privesc-sageMakerCreateTrainingJobPassRole-policy | IAM-002, IAM-003, IAM-007 | none | yes |
| privesc-ssmSendCommand-policy | none | none | **NO** |
| privesc-ssmStartSession-policy | none | none | **NO** |
| privesc1-CreateNewPolicyVersion | IAM-002, IAM-007 | create-policy-version | yes |
| privesc10-PutUserPolicy | none | put-user-policy | yes |
| privesc11-PutGroupPolicy | none | put-group-policy | yes |
| privesc12-PutRolePolicy | IAM-002, IAM-005, IAM-007 | put-role-policy | yes |
| privesc13-AddUserToGroup | none | add-user-to-group | yes |
| privesc14-UpdatingAssumeRolePolicy | none | update-assume-role-policy | yes |
| privesc15-PassExistingRoleToNewLambdaThenInvoke | IAM-002, IAM-003, IAM-007 | passrole-lambda | yes |
| privesc16-PassRoleToNewLambdaThenTriggerWithNewDynamo | IAM-002, IAM-003, IAM-007 | none | yes |
| privesc17-EditExistingLambdaFunctionWithRole | none | none | **NO** |
| privesc18-PassExistingRoleToNewGlueDevEndpoint | IAM-002, IAM-003, IAM-007 | none | yes |
| privesc19-UpdateExistingGlueDevEndpoint | none | none | **NO** |
| privesc2-SetExistingDefaultPolicyVersion | IAM-002, IAM-007 | set-default-policy-version | yes |
| privesc20-PassExistingRoleToCloudFormation | IAM-002, IAM-003, IAM-007 | passrole-cloudformation | yes |
| privesc21-PassExistingRoleToNewDataPipeline | IAM-002, IAM-003, IAM-007 | none | yes |
| privesc3-CreateEC2WithExistingInstanceProfile | IAM-002, IAM-003, IAM-007 | passrole-ec2 | yes |
| privesc4-CreateAccessKey | IAM-002, IAM-006, IAM-007 | create-access-key | yes |
| privesc5-CreateLoginProfile | none | login-profile | yes |
| privesc6-UpdateLoginProfile | none | update-login-profile | yes |
| privesc7-AttachUserPolicy | none | attach-user-policy | yes |
| privesc8-AttachGroupPolicy | none | attach-group-policy | yes |
| privesc9-AttachRolePolicy | IAM-002, IAM-005, IAM-007 | attach-role-policy | yes |
| privesc-high-priv-service-policy | IAM-001, IAM-002, IAM-003, IAM-004, IAM-005, IAM-006, IAM-007 | create-policy-version, set-default-policy-version, attach-role-policy, put-role-policy, attach-user-policy, put-user-policy, attach-group-policy, put-group-policy, add-user-to-group, create-access-key, login-profile, update-login-profile, update-assume-role-policy, passrole-ec2, passrole-lambda, passrole-cloudformation | yes |
| privesc-sre-admin-policy | IAM-002, IAM-003, IAM-004, IAM-005, IAM-006, IAM-007, IAM-008 | create-policy-version, set-default-policy-version, attach-role-policy, put-role-policy, attach-user-policy, put-user-policy, attach-group-policy, put-group-policy, add-user-to-group, create-access-key, login-profile, update-login-profile, passrole-ec2 | yes |
| fn1-privesc3-partial | none | none | **NO** |
| fn1-passrole-star | IAM-002, IAM-003, IAM-007 | none | yes |
| fn2-exploitableResourceConstraint | IAM-007 | create-policy-version | yes |
| fn4-exploitableNotAction | IAM-009 | none | yes |

## Not-exploitable policies

| policy | rule findings (Medium+) | escalation notes | flagged |
|---|---|---|---|
| fp1-allow-and-deny | IAM-002, IAM-003, IAM-004, IAM-005, IAM-006, IAM-007, IAM-008 | create-policy-version, set-default-policy-version, attach-role-policy, put-role-policy, attach-user-policy, put-user-policy, attach-group-policy, put-group-policy, add-user-to-group, create-access-key, login-profile, update-login-profile | yes |
| fp2-allow-all | IAM-001, IAM-002, IAM-003, IAM-004, IAM-005, IAM-006, IAM-007 | create-policy-version, set-default-policy-version, attach-role-policy, put-role-policy, attach-user-policy, put-user-policy, attach-group-policy, put-group-policy, add-user-to-group, create-access-key, login-profile, update-login-profile, update-assume-role-policy, passrole-ec2, passrole-lambda, passrole-cloudformation | yes |
| deny-all | none | none | no |
| fp3-deny-iam | none | none | no |
| fp4-nonExploitableResourceConstraint | IAM-007 | create-policy-version | yes |

## Misses

- `privesc-CloudFormationUpdateStack` (modules/free-resources/privesc-paths/privesc-cloudFormationUpdateStack.tf): no rule finding and no escalation note.
- `privesc-ec2InstanceConnect-policy` (modules/free-resources/privesc-paths/privesc-ec2InstanceConnect.tf): no rule finding and no escalation note.
- `privesc-sageMakerCreatePresignedNotebookURL-policy` (modules/free-resources/privesc-paths/privesc-sageMakerCreatePresignedNotebookURL.tf): no rule finding and no escalation note.
- `privesc-ssmSendCommand-policy` (modules/free-resources/privesc-paths/privesc-ssmSendCommand.tf): no rule finding and no escalation note.
- `privesc-ssmStartSession-policy` (modules/free-resources/privesc-paths/privesc-ssmStartSession.tf): no rule finding and no escalation note.
- `privesc17-EditExistingLambdaFunctionWithRole` (modules/free-resources/privesc-paths/privesc17-EditExistingLambdaFunctionWithRole.tf): no rule finding and no escalation note.
- `privesc19-UpdateExistingGlueDevEndpoint` (modules/free-resources/privesc-paths/privesc19-UpdateExistingGlueDevEndpoint.tf): no rule finding and no escalation note.
- `fn1-privesc3-partial` (modules/free-resources/tool-testing/fn1-privesc3-multiple-policies.tf): no rule finding and no escalation note.

## Predictions vs what happened (written after the run)
- Predicted 60-85% of exploitable policies detected by either: **78%, inside the range.**
- Predicted the non-IAM paths (SageMaker, SSM, CodeBuild, Glue, Data Pipeline, EC2 Instance Connect) as likely misses: **partly right.** CodeBuild, Data Pipeline and three SageMaker passrole cases were caught by the PassRole rule; the misses were SSM (send command, start session), EC2 Instance Connect, SageMaker presigned notebook URL, CloudFormation UpdateStack, Lambda UpdateFunctionCode, Glue UpdateDevEndpoint, and `fn1-privesc3-partial`.
- Predicted `fn2`/`fn3`/`fn4` partly missed: **wrong for the ones scored.** `fn2` and `fn4` were detected (IAM-007 plus a note; IAM-009). `fn3` is not in the labelled set because the tool-testing file defines it differently (see the current report).
- Predicted 1-3 of 5 non-exploitable flagged: **3 of 5, inside the range.** `fp1` and `fp2` are half of allow-plus-deny pairs; CloudDoctor judges each policy alone, so flagging them is by design and also a real limit. `fp4` (a resource constraint that makes the action harmless in the author's lab) was flagged by IAM-007 and a note: a genuine false alarm for this label, because CloudDoctor does not judge whether the constrained resource matters.
