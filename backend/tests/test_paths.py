"""Escalation-path notes: a note exists only when every needed action is granted by an Allow statement, and says which one."""

import random
import re

import pytest

from app.analyzer.engine import analyze_policy
from app.analyzer.paths import CAVEAT, PATTERNS, escalation_paths


def policy(*statements):
    return {"Version": "2012-10-17", "Statement": list(statements)}


def allow(actions, resource="*", **extra):
    return {"Effect": "Allow", "Action": actions, "Resource": resource, **extra}


def ids(result):
    return [p["id"] for p in result["escalation_paths"]]


def test_single_action_pattern_names_the_granting_statement():
    result = analyze_policy(policy(allow("s3:GetObject", "arn:aws:s3:::b/*"), allow("iam:CreatePolicyVersion")))
    assert ids(result) == ["create-policy-version"]
    step = result["escalation_paths"][0]["steps"][0]
    assert (step["action"], step["statement_index"], step["granted_by"]) == ("iam:CreatePolicyVersion", 1, "iam:CreatePolicyVersion")
    # related rules are exactly the rules the engine reported on that statement
    assert result["escalation_paths"][0]["related_rules"] == sorted({f["rule_id"] for f in result["findings"] if f["statement_index"] == 1})


def test_combination_needs_every_action():
    only_passrole = analyze_policy(policy(allow("iam:PassRole")))
    assert "passrole-ec2" not in ids(only_passrole)
    both = analyze_policy(policy(allow("iam:PassRole"), allow("ec2:RunInstances")))
    assert ids(both) == ["passrole-ec2"]
    assert [s["statement_index"] for s in both["escalation_paths"][0]["steps"]] == [0, 1]
    three = analyze_policy(policy(allow(["iam:PassRole", "lambda:CreateFunction"])))
    assert "passrole-lambda" not in ids(three)
    full = analyze_policy(policy(allow(["iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"])))
    assert "passrole-lambda" in ids(full)


def test_wildcards_are_matched_the_way_iam_matches_them():
    for grant in ["iam:*", "*", "iam:Create*", "iam:createpolicyversion", "IAM:CREATEPOLICYVERSION", "iam:CreatePolicy?ersion"]:
        assert "create-policy-version" in ids(analyze_policy(policy(allow(grant)))), grant
    for grant in ["iam:Create", "iam:CreatePolicy", "s3:*", "iam:Get*", "iam:CreatePolicyVersions"]:
        assert "create-policy-version" not in ids(analyze_policy(policy(allow(grant)))), grant


def test_deny_and_notaction_statements_never_grant():
    deny = {"Effect": "Deny", "Action": "iam:CreatePolicyVersion", "Resource": "*"}
    result = analyze_policy(policy(allow("s3:GetObject"), deny))
    assert ids(result) == []
    notaction = {"Effect": "Allow", "NotAction": "s3:*", "Resource": "*"}
    assert ids(analyze_policy(policy(notaction))) == []


def test_notes_say_what_is_not_evaluated():
    deny = {"Effect": "Deny", "Action": "iam:DeleteUser", "Resource": "*"}
    cond = allow("iam:CreateAccessKey", Condition={"StringEquals": {"aws:RequestedRegion": "ap-south-1"}})
    notaction = {"Effect": "Allow", "NotAction": "s3:*", "Resource": "*"}
    path = analyze_policy(policy(cond, deny, notaction))["escalation_paths"][0]
    text = " ".join(path["notes"])
    assert CAVEAT in path["notes"]
    assert "Condition" in text and "1 Deny" in text and "NotAction" in text


def test_resource_scope_is_reported_not_assumed():
    broad = analyze_policy(policy(allow("iam:AttachUserPolicy")))["escalation_paths"][0]
    limited = analyze_policy(policy(allow("iam:AttachUserPolicy", "arn:aws:iam::123456789012:user/ci-*")))["escalation_paths"][0]
    assert broad["resource_scope"] == "broad" and limited["resource_scope"] == "limited"
    assert limited["steps"][0]["resource_scope"] == "limited: arn:aws:iam::123456789012:user/ci-*"


def test_safe_policy_has_no_notes():
    result = analyze_policy(policy(allow(["s3:GetObject", "s3:ListBucket"], "arn:aws:s3:::b/*")))
    assert result["escalation_paths"] == []


def test_wording_never_claims_the_pattern_works():
    banned = re.compile(r"\b(exploit(ed|able)?|will (be )?(escalate|gain|become)|is vulnerable|proves?)\b", re.I)
    for _, title, _, meaning in PATTERNS:
        assert not banned.search(title) and not banned.search(meaning), title
    assert "does not show that the pattern works" in CAVEAT


def test_pattern_table_is_well_formed():
    seen = set()
    for pid, title, needed, meaning in PATTERNS:
        assert pid not in seen and re.fullmatch(r"[a-z0-9-]+", pid)
        seen.add(pid)
        assert title and meaning and needed and len(set(needed)) == len(needed)
        assert all(re.fullmatch(r"[a-z0-9-]+:[A-Za-z]+", a) for a in needed)


def covers(grant: str, action: str) -> bool:
    rx = "^" + re.escape(grant.lower()).replace(r"\*", ".*").replace(r"\?", ".") + "$"
    return re.match(rx, action.lower()) is not None


def test_property_every_note_is_backed_by_the_statements_it_names_and_no_note_is_missed():
    """Independent re-check on 3,000 random policies: each step's action is covered by the statement it cites, and every pattern whose
    actions are all covered by some Allow statement has a note."""
    rng = random.Random(20261210)
    pool = [a for _, _, needed, _ in PATTERNS for a in needed]
    grants = pool + ["iam:*", "*", "ec2:*", "lambda:*", "sts:*", "iam:Create*", "iam:Put*", "iam:Attach*", "s3:*", "s3:GetObject", "ec2:Describe*"]
    for _ in range(3000):
        statements = []
        for _ in range(rng.randint(1, 5)):
            effect = rng.choice(["Allow", "Allow", "Allow", "Deny"])
            statement = {"Effect": effect, "Resource": rng.choice(["*", "arn:aws:iam::123456789012:role/x"])}
            statement[rng.choice(["Action", "Action", "Action", "NotAction"])] = rng.sample(grants, rng.randint(1, 4))
            statements.append(statement)
        notes = escalation_paths(statements, [])
        by_id = {n["id"]: n for n in notes}
        for pid, _, needed, _ in PATTERNS:
            expected = all(any(s["Effect"] == "Allow" and "Action" in s and any(covers(g, a) for g in s["Action"]) for s in statements) for a in needed)
            assert (pid in by_id) == expected, (pid, statements)
        for note in notes:
            for step in note["steps"]:
                s = statements[step["statement_index"]]
                assert s["Effect"] == "Allow" and step["granted_by"] in s["Action"] and covers(step["granted_by"], step["action"])


@pytest.mark.parametrize("name", ["critical_admin.json", "moderate_risk.json", "safer_read_only.json"])
def test_sample_policies(name):
    import json
    from pathlib import Path

    text = (Path(__file__).resolve().parent.parent.parent / "sample_policies" / name).read_text()
    result = analyze_policy(json.loads(text))
    if name == "safer_read_only.json":
        assert result["escalation_paths"] == []
    else:
        assert result["escalation_paths"], name


def test_cli_text_collapses_full_wildcard_and_lists_specific_patterns(tmp_path):
    import io
    import json

    from app import cli

    admin = tmp_path / "admin.json"
    admin.write_text(json.dumps(policy(allow("*"))))
    specific = tmp_path / "specific.json"
    specific.write_text(json.dumps(policy(allow("iam:CreateAccessKey", "arn:aws:iam::123456789012:user/ci-*"))))
    out = io.StringIO()
    cli.run(["scan", str(admin), str(specific)], stdout=out)
    text = out.getvalue()
    assert f"covers all {len(PATTERNS)} recognised escalation patterns" in text
    assert "pattern: Create credentials for another user [create-access-key]" in text
    assert text.count("pattern: ") == 1  # the wildcard file adds one summary line, not 16 notes
    assert CAVEAT in text


NEW_IDS = [
    "update-lambda-code", "update-glue-dev-endpoint", "update-cloudformation-stack", "passrole-glue", "passrole-datapipeline",
    "passrole-codebuild", "passrole-sagemaker-notebook", "sagemaker-presigned-notebook-url", "ssm-send-command", "ssm-start-session", "ec2-instance-connect",
    "passrole-codestar", "codestar-create-from-template", "codestar-associate-team-member", "passrole-lambda-cross-account",
    "passrole-lambda-dynamodb-trigger", "passrole-lambda-new-dynamodb-trigger",
]  # fmt: skip


@pytest.mark.parametrize("pid", NEW_IDS)
def test_added_patterns_need_every_action_and_name_their_statement(pid):
    needed = next(n for i, _, n, _ in PATTERNS if i == pid)

    def notes(actions):
        policy = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": list(actions), "Resource": "*"}]}
        return [n["id"] for n in analyze_policy(policy)["escalation_paths"]]

    assert pid in notes(needed)
    if len(needed) > 1:
        assert pid not in notes(needed[:-1])  # one missing action: no note
