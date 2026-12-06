# Policies inside CloudFormation and Terraform

```
cd backend
python -m app.cli scan template.yaml
python -m app.cli scan infra/ --format sarif -o clouddoctor.sarif
```

CloudDoctor **reads** these files. It does not run Terraform, call CloudFormation, resolve variables or modules, or contact
AWS. Findings point at the line in your file where the offending statement starts.

## What is read

| Format | Where policies are found |
|---|---|
| CloudFormation, YAML or JSON (`.yaml`, `.yml`, `.template`, `.json`) | `AWS::IAM::Policy`, `ManagedPolicy` (`PolicyDocument`); `AWS::IAM::Role` (`AssumeRolePolicyDocument` and each inline `Policies[].PolicyDocument`); `AWS::IAM::User` and `Group` inline policies; `AWS::S3::BucketPolicy`, `SQS::QueuePolicy`, `SNS::TopicPolicy`, `KMS::Key` (`KeyPolicy`), `SecretsManager::ResourcePolicy`, `ECR::Repository` (`RepositoryPolicyText`) |
| Terraform (`.tf`) | any `aws_*` resource attribute named `policy`, `assume_role_policy` or `key_policy`, including inside nested blocks such as `inline_policy`, written as `jsonencode({...})`, a heredoc of JSON, or a plain JSON string; and `data "aws_iam_policy_document"` blocks (statements, principals, conditions) |

CloudFormation short forms (`!Ref`, `!Sub`, `!GetAtt`, `!Join` and the rest) are understood. `!Sub` keeps its template text
(`arn:aws:s3:::${Bucket}/*`), a `!Join` of known text is joined, and other functions become a visible placeholder such as
`<Fn::GetAtt Bucket.Arn>`. Terraform references and function calls become `<expr ...>`. Each result reports how many values
were replaced, because a placeholder in `Resource` can hide a wildcard that the real value would not have.

## What is reported as NOT ANALYSED (never skipped silently)

- A CloudFormation policy document that is itself a function (`!Ref`, `Fn::Transform`) or not written inline.
- `ManagedPolicyArns` entries: the content of an AWS managed policy such as `AdministratorAccess` is not in the file, so it
  is listed, not judged.
- A Terraform `policy` that is `file("x.json")`, `templatefile(...)`, or a reference to a data block that is not in the same file.
- `aws_iam_policy_document` blocks that use `dynamic` blocks, `source_policy_documents` or `override_policy_documents`.
- Heredocs that use `%{ ... }` template directives, and documents that are not valid policies (the validation message is shown).

`--strict` turns any NOT ANALYSED entry into exit code 2, for pipelines that must not pass with unchecked policies.

## What this cannot do

- It does not follow modules, variables, `locals`, `for_each`/`count`, `file()` or remote state, so a policy built from them is
  at best partly seen.
- It does not evaluate `Fn::If`/conditions in CloudFormation or `merge()`/`concat()` in Terraform.
- Other resource types that carry policies (for example `AWS::Lambda::Permission`, `aws_lambda_permission`, SCPs, VPC endpoint
  policies in CloudFormation) are not read yet.
- Analysis is the same heuristic rule set as for plain policy files. It is not a simulation of IAM evaluation.
- Terraform parsing is a purpose-built reader for the constructs above, not a full HCL implementation. Unusual syntax gives an
  error naming the line (exit code 2) instead of a guess.
- YAML anchors and aliases are accepted; JSON files are read through the YAML parser (so a JSON key longer than 1024 characters
  is rejected).

## Safety limits

Files over 1 MB are refused, nesting deeper than 40 levels is refused, and a node budget (200,000) stops alias-expansion
bombs. YAML is loaded with a safe loader, so tags such as `!!python/object` cannot construct objects (tested). These limits
are in `app/iac.py` and each has a test in `tests/test_iac.py`.

## Tests

`tests/test_iac.py` covers each reader, line numbers, placeholders, every NOT ANALYSED case, malformed and hostile input,
the CLI (folder scans, `--strict`, JSON output) and SARIF (unique fingerprints per policy, notifications for unanalysed
policies). The sample files in `sample_policies/iac/` were written for the tests; none comes from a real account.
Nothing here has been run against a large body of real-world Terraform or CloudFormation, so coverage on real repositories
is unmeasured.
