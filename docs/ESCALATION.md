# Escalation-pattern notes

Beside the findings, each scan result has an `escalation_paths` list (JSON, API and the CLI text report). A note says: *these granted
actions line up with a recognised privilege-escalation pattern, and here is the statement that grants each one.*

## Rules the notes follow

1. **Evidence only.** A note exists only when **every** action the pattern needs is granted by an `Allow` statement in the same policy,
   matching wildcards the way IAM does (`iam:*`, `iam:Create*`, `*`, `iam:CreatePolicy?ersion`; case-insensitive). Each step names the
   statement index, the granting pattern and the resource scope that statement has (`all resources (*)` or `limited: <arns>`).
2. **No claim that it works.** The wording is "lines up with a recognised pattern". Whether it works depends on resources, other policies,
   permissions boundaries, SCPs and condition values, none of which are evaluated. Every note carries that caveat.
3. **What is not evaluated is said.** If a step sits under a `Condition`, the policy has `Deny` statements, or some `Allow` statements use
   `NotAction`, the note says so. `Deny` and `NotAction` statements never grant anything for these notes.
4. **Deterministic.** A fixed table of 27 patterns (`backend/app/analyzer/paths.py`), in a fixed order. No scoring, no guessing.

## The patterns

`create-policy-version`, `set-default-policy-version`, `attach-role-policy`, `put-role-policy`, `attach-user-policy`, `put-user-policy`,
`attach-group-policy`, `put-group-policy`, `add-user-to-group`, `create-access-key`, `login-profile`, `update-login-profile`,
`update-assume-role-policy` (+ `sts:AssumeRole`), `passrole-ec2` (`iam:PassRole` + `ec2:RunInstances`), `passrole-lambda`
(`iam:PassRole` + `lambda:CreateFunction` + `lambda:InvokeFunction`), `passrole-cloudformation` (`iam:PassRole` + `cloudformation:CreateStack`).

These are widely documented methods (public IAM-escalation research describes them). The list is short on purpose and **not complete**:
a policy with no note is not shown to be free of escalation routes.

## Text output

A full-wildcard `Action: "*"` covers every pattern, so the text report prints one summary line for it instead of 27 notes; the JSON lists
each one. Specific patterns print with the statement line and resource scope.

## Tests (`backend/tests/test_paths.py`)

- a note names the granting statement; combinations need every action (PassRole alone gives no EC2 note);
- wildcard matching positive and negative cases; `Deny` and `NotAction` never grant;
- the "not evaluated" notes appear when they apply;
- wording check: no "exploit", "proves" or "will escalate" in any title or meaning;
- a property test on 3,000 random policies with an **independent** re-implementation of the matching: every note's steps are backed by the
  statements they cite, and every pattern whose actions are all granted has a note (none missed, none invented).

## Limits

Single-policy view only: a pattern whose actions are split across two different policies is not seen. Resource scope is reported, not
reasoned about (for example, whether `user/ci-*` includes the caller). No pattern beyond the 27 is detected.
