"""Effective permissions across several policies, a permissions boundary and explicit Deny."""

from app.analyzer.effective import analyze_principal
from app.analyzer.engine import analyze_policy


def allow(*actions, resource="*", **extra):
    return {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": list(actions), "Resource": resource, **extra}]}


def deny(*actions, resource="*", **extra):
    return {"Version": "2012-10-17", "Statement": [{"Effect": "Deny", "Action": list(actions), "Resource": resource, **extra}]}


def ids(result):
    return {n["id"] for n in result["escalation_paths"]}


def test_a_pattern_split_across_two_policies_is_found_only_together():
    a, b = allow("iam:PassRole"), allow("lambda:CreateFunction", "lambda:InvokeFunction")
    assert "passrole-lambda" not in {n["id"] for n in analyze_policy(a)["escalation_paths"]}
    assert "passrole-lambda" not in {n["id"] for n in analyze_policy(b)["escalation_paths"]}
    together = analyze_principal([a, b])
    assert "passrole-lambda" in ids(together)
    step = next(n for n in together["escalation_paths"] if n["id"] == "passrole-lambda")["steps"]
    assert {s["policy_index"] for s in step} == {0, 1}  # each step names the policy that grants it


def test_explicit_deny_removes_the_pattern_and_says_why():
    result = analyze_principal([allow("iam:CreatePolicyVersion"), deny("iam:CreatePolicyVersion")])
    assert "create-policy-version" not in ids(result)
    assert result["blocked_patterns"] == [
        {"id": "create-policy-version", "title": "Replace a policy with a broader version", "blocked_by": "explicit Deny in the identity policy (policy 1, statement 0)"}
    ]


def test_deny_with_a_condition_or_limited_resource_only_marks_the_step():
    for d in (deny("iam:CreatePolicyVersion", Condition={"Bool": {"aws:MultiFactorAuthPresent": "false"}}), deny("iam:CreatePolicyVersion", resource="arn:aws:iam::1:policy/x")):
        result = analyze_principal([allow("iam:CreatePolicyVersion"), d])
        note = next(n for n in result["escalation_paths"] if n["id"] == "create-policy-version")
        assert note["partly_denied"] is True


def test_boundary_must_also_allow_the_action():
    identity = [allow("iam:PutRolePolicy", "ssm:SendCommand")]
    boundary = allow("ssm:*")
    result = analyze_principal(identity, boundary)
    assert "ssm-send-command" in ids(result) and "put-role-policy" not in ids(result)
    assert any(b["id"] == "put-role-policy" and "boundary" in b["blocked_by"] for b in result["blocked_patterns"])


def test_boundary_wildcard_and_deny_inside_the_boundary():
    assert "put-role-policy" in ids(analyze_principal([allow("iam:PutRolePolicy")], allow("iam:*")))
    assert "put-role-policy" not in ids(
        analyze_principal(
            [allow("iam:PutRolePolicy")],
            {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}, {"Effect": "Deny", "Action": "iam:PutRolePolicy", "Resource": "*"}]},
        )
    )


def test_full_admin_and_wildcard_deny_of_a_whole_service():
    assert analyze_principal([allow("*")])["full_admin"] is True
    result = analyze_principal([allow("*"), deny("iam:*")])
    assert result["full_admin"] is True  # a Deny does not remove "*"; it carves out actions
    assert not any(n["id"].startswith(("put-", "attach-", "create-policy")) for n in result["escalation_paths"])


def test_action_matching_is_case_insensitive_and_wildcard_aware():
    assert "attach-role-policy" in ids(analyze_principal([allow("IAM:attachrole*")]))
    assert "attach-role-policy" not in ids(analyze_principal([allow("iam:Attach?olePolicyX")]))


def test_no_policies_that_grant_anything_gives_nothing():
    result = analyze_principal([allow("s3:GetObject")])
    assert result["escalation_paths"] == [] and result["full_admin"] is False


def test_random_policy_sets_never_crash_and_a_deny_of_everything_removes_every_pattern():
    import random

    from app.analyzer.paths import PATTERNS

    rng = random.Random(20261206)
    actions = ["*", "iam:*", "iam:PassRole", "lambda:*", "lambda:CreateFunction", "s3:GetObject", "sts:AssumeRole", "ec2:RunInstances", "iam:Attach*", "x:y"]
    for _ in range(400):
        policies = []
        for _ in range(rng.randint(1, 4)):
            statements = [
                {"Effect": rng.choice(["Allow", "Allow", "Deny"]), "Action": rng.sample(actions, rng.randint(1, 4)), "Resource": rng.choice(["*", ["arn:aws:s3:::b/*"]])}
                for _ in range(rng.randint(1, 3))
            ]
            policies.append({"Version": "2012-10-17", "Statement": statements})
        boundary = rng.choice([None, allow(*rng.sample(actions, 3))])
        result = analyze_principal(policies, boundary)
        assert {n["id"] for n in result["escalation_paths"]} <= {p[0] for p in PATTERNS}
        policies.append(deny("*"))
        assert analyze_principal(policies, boundary)["escalation_paths"] == []  # an unconditional Deny of "*" on "*" beats every Allow


def test_ten_thousand_statements_finish_quickly():
    import time

    policy = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": [f"svc{i}:Do{j}" for j in range(5)], "Resource": "*"} for i in range(10000)]}
    start = time.perf_counter()
    analyze_principal([policy])
    assert time.perf_counter() - start < 20  # generous ceiling for a slow CI runner; the measured time is in docs/PERFORMANCE.md
