import pytest

from app.analyzer.engine import analyze_policy

BUCKET = "arn:aws:s3:::b/*"


def rules(statement):
    return analyze_policy({"Statement": statement})["rules_triggered"]


@pytest.mark.parametrize("principal", ["*", {"AWS": "*"}, {"AWS": ["arn:aws:iam::1:root", "*"]}])
def test_public_principal_flagged(principal):
    r = rules({"Effect": "Allow", "Principal": principal, "Action": "s3:GetObject", "Resource": BUCKET})
    assert r == ["IAM-011"]


@pytest.mark.parametrize("principal", [{"AWS": "arn:aws:iam::123456789012:root"}, {"Service": "lambda.amazonaws.com"}, {"Federated": "arn:aws:iam::1:oidc-provider/x"}])
def test_named_principal_not_flagged(principal):
    assert rules({"Effect": "Allow", "Principal": principal, "Action": "s3:GetObject", "Resource": BUCKET}) == []


def test_public_with_scoping_condition_not_flagged():
    st = {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": BUCKET, "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-abc"}}}
    assert rules(st) == []


def test_unrelated_condition_does_not_suppress():
    st = {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": BUCKET, "Condition": {"Bool": {"aws:SecureTransport": "true"}}}
    assert rules(st) == ["IAM-011"]


def test_deny_with_public_principal_is_fine():
    assert rules({"Effect": "Deny", "Principal": "*", "Action": "s3:*", "Resource": BUCKET}) == []


def test_open_trust_policy_is_critical():
    st = {"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"}
    result = analyze_policy({"Statement": st})
    assert result["rules_triggered"] == ["IAM-012"]
    assert result["findings"][0]["severity"] == "Critical"


def test_open_trust_with_external_id_not_flagged():
    st = {"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole", "Condition": {"StringEquals": {"sts:ExternalId": "abc"}}}
    assert rules(st) == []


def test_wildcard_action_with_public_principal_flags_both():
    r = rules({"Effect": "Allow", "Principal": "*", "Action": "*", "Resource": "*"})
    assert {"IAM-011", "IAM-012"} <= set(r)


def test_odd_principal_shape_is_unsupported_not_crash():
    assert "IAM-010" in rules({"Effect": "Allow", "Principal": {"Weird": "x"}, "Action": "s3:GetObject", "Resource": BUCKET})


def _public(action, condition=None, effect="Allow"):
    statement = {"Effect": effect, "Principal": "*", "Action": action, "Resource": "*"}
    if condition:
        statement["Condition"] = condition
    return analyze_policy({"Version": "2012-10-17", "Statement": [statement]})["rules_triggered"]


def test_iam013_public_principal_on_write_class_actions():
    assert "IAM-013" in _public("s3:PutObject")
    assert "IAM-013" in _public(["sqs:SendMessage", "s3:GetObject"])
    assert "IAM-013" in _public("kms:*")  # a service wildcard covers the listed actions
    assert "IAM-013" in _public("*")


def test_iam013_not_for_read_only_scoped_named_or_deny():
    assert "IAM-013" not in _public("s3:GetObject")
    assert "IAM-013" not in _public("s3:PutObject", {"StringEquals": {"aws:SourceVpce": "vpce-1"}})
    assert "IAM-013" not in _public("s3:PutObject", effect="Deny")
    named = analyze_policy({"Statement": [{"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::111122223333:root"}, "Action": "s3:PutObject", "Resource": "*"}]})
    assert "IAM-013" not in named["rules_triggered"]


def test_iam013_does_not_fire_on_trust_policy_only():
    assert "IAM-013" not in _public("sts:AssumeRole")
