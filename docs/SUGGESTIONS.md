# Least-privilege suggestions

```
cd backend
python -m app.cli scan policy.json --suggest
python -m app.cli scan infra/ --suggest --format json
```

For a risky statement, `--suggest` prints a **diff** of a narrower version. Nothing is written to your files.

## What it suggests

| Finding | Suggestion |
|---|---|
| IAM-002, 003, 005, 006 (sensitive IAM actions on `Resource: "*"`) | Move the exactly-named actions into their own statement scoped to an ARN placeholder (`arn:aws:iam::ACCOUNT_ID:role/ROLE_NAME`, `...:user/USER_NAME`, `...:policy/POLICY_NAME`). Other actions in the statement keep their original scope. For `iam:PassRole` it also adds an `iam:PassedToService` condition template. |
| IAM-011, 012 (public principal) | Two options: name your own account (`arn:aws:iam::ACCOUNT_ID:root`), or keep the principal and add an `aws:PrincipalOrgID` condition (`o-REPLACE_ME`). An existing condition is merged, never overwritten. |
| IAM-007 (sensitive actions, no restrictive condition) | Add an `IpAddress` / `aws:SourceIp` condition template (`CIDR_RANGE`). |
| IAM-001, 004, 008, 009 | **Advice text only**, no edit. |

## What it deliberately does not do

- **No replacement for `*` or `service:*` actions.** The list of actions a workload really needs cannot be read from a policy
  file, and guessing one would either break the workload or look safe without being so. The advice points to IAM Access Analyzer
  policy generation instead.
- No edit when a wildcard such as `iam:*` covers the sensitive actions: narrowing the Resource would break the other actions that
  wildcard grants.
- No suggestion for Deny statements or statements with no findings.

## How each claim is checked

Every edit is re-scanned with the same rules. The suggestion records `clears` (rule IDs that disappear) and `still_reported`
(rule IDs that remain), measured, not assumed. For example, scoping `iam:PassRole` clears IAM-002 and IAM-003 but IAM-007 is
still reported, because the `iam:PassedToService` condition is not one of the conditions that rule recognises.
`tests/test_suggest.py` runs a grid of 528 statement combinations (484 edit suggestions) and requires that every suggestion is a valid policy, adds no
new finding, and clears at least one finding it claims to address.

## Cautions

- Placeholders are ALL_CAPS and are not valid AWS values on purpose: an unreviewed suggestion fails loudly instead of quietly
  granting the wrong access. Replace each one with a real value.
- A narrower policy can break a workload that relied on the broader access. Review before use and check the effective policy,
  for example with IAM Access Analyzer.
- Replacing `Principal: "*"` changes who can reach a resource. If public access is intended (a public website bucket), the
  finding is a deliberate decision, not a defect, and the suggestion does not apply.
- Diffs show the statement as CloudDoctor read it (normalised: single values become lists), not your original formatting.
