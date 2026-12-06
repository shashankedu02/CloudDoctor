# False-positive review on AWS managed policies

Corpus: SummitRoute/aws_managed_policies `c50715d` (March 2020, 628 policies). 221 policies carry a High or Critical finding. A seeded sample of 30 of them (`random.seed(20261206)`) was read by hand. A sample of 30 is a look, not a rate.

## What the findings were
Across all 221: IAM-008 (service-wide wildcard, High) 207 findings, IAM-002 and IAM-003 (broad `iam:PassRole`, Critical) 62 each, IAM-006 3, IAM-004 2, IAM-005 2, IAM-001 1.

## Review of the sample
- **IAM-008 on service FullAccess policies** (EC2, RDS, Route 53, Athena and similar, about 24 of 30): the match is literal and correct. The policy does grant `service:*`. But those policies are *named* FullAccess on purpose, so the finding is true yet expected. **Calibration limit:** High for `route53:*` or `athena:*` is the same label as for services where a wildcard is more dangerous. Not changed, because severity bands feed the frozen benchmarks; recorded here instead.
- **Broad `iam:PassRole` (Critical), 7 of 30:** the statement matched correctly, but in AWS's own policies most such statements carry an `iam:PassedToService` condition. Reading the full corpus: of 60 PassRole-on-`*` statements, **44 have `iam:PassedToService`**, 14 have no condition and 2 use `iam:AssociatedResourceArn`. CloudDoctor's own remediation text recommends that condition, yet it kept the finding Critical when the condition was present. **That was a real mistake and is fixed:** with a positive `iam:PassedToService` match the severity drops one step (Critical to High) and the description says the condition limits the receiving service but not which roles can be passed. Negated operators (`StringNotEquals`), unrelated keys and `Null` do not lower it. Three tests cover it.
- **Service-role policies** (AmazonEC2SpotFleetRole, AmazonElasticMapReduceRole, AWSServiceRoleFor...): these are meant for AWS service roles, not people. CloudDoctor cannot tell the difference from the policy text alone, so they stay flagged. It is a limit of reading one document.

## What this does not show
No false-alarm rate. No claim that any of these policies is dangerous in an account. The snapshot is from 2020, and AWS has since changed many of these policies.
