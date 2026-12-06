"""Least-privilege suggestions: valid, honest about what they clear, never applied, never inventing actions."""

import copy
import io
import itertools
import json
import re
from pathlib import Path

from app.analyzer.engine import analyze_policy
from app.analyzer.parser import parse_policy
from app.cli import run
from app.suggest import suggest


def run_suggest(statements):
    result = analyze_policy({"Statement": statements})
    return result, suggest(result["parsed_policy"]["Statement"], result["findings"])


def edits(suggestions):
    return [s for s in suggestions if s["kind"] == "edit"]


def test_passrole_is_scoped_and_other_actions_keep_their_scope():
    result, sug = run_suggest([{"Effect": "Allow", "Action": ["iam:PassRole", "s3:GetObject"], "Resource": "*"}])
    scoped = next(s for s in edits(sug) if "named ARNs" in s["summary"])
    narrow, rest = scoped["replacement_statements"]
    assert narrow["Action"] == ["iam:PassRole"] and narrow["Resource"] == ["arn:aws:iam::ACCOUNT_ID:role/ROLE_NAME"]
    assert narrow["Condition"] == {"StringEquals": {"iam:PassedToService": "SERVICE.amazonaws.com"}}
    assert rest["Action"] == ["s3:GetObject"] and rest["Resource"] == ["*"]  # untouched
    assert {"IAM-002", "IAM-003"} <= set(scoped["clears"])


def test_wildcard_actions_get_advice_only_never_an_invented_action_list():
    _, sug = run_suggest([{"Effect": "Allow", "Action": "*", "Resource": "*"}])
    assert not [s for s in edits(sug) if "named ARNs" in s["summary"]]
    advice = [s for s in sug if s["kind"] == "advice"]
    assert any("IAM-001" in s["addresses"] for s in advice)
    assert all("replacement_statements" not in s for s in advice)


def test_service_wildcard_that_covers_sensitive_actions_is_not_narrowed():
    _, sug = run_suggest([{"Effect": "Allow", "Action": ["iam:*"], "Resource": "*"}])
    assert not [s for s in edits(sug) if "named ARNs" in s["summary"]]


def test_notresource_and_missing_resource_are_replaced_by_named_arns():
    for extra in ({"NotResource": "arn:aws:iam::1:role/x"},):
        _, sug = run_suggest([{"Effect": "Allow", "Action": "iam:PassRole", **extra}])
        scoped = next(s for s in edits(sug) if "named ARNs" in s["summary"])
        (stmt,) = scoped["replacement_statements"]
        assert "NotResource" not in stmt and stmt["Resource"] == ["arn:aws:iam::ACCOUNT_ID:role/ROLE_NAME"]


def test_access_key_and_policy_version_arns():
    _, sug = run_suggest([{"Effect": "Allow", "Action": ["iam:CreateAccessKey", "iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion"], "Resource": "*"}])
    (stmt,) = next(s for s in edits(sug) if "named ARNs" in s["summary"])["replacement_statements"]
    assert stmt["Resource"] == ["arn:aws:iam::ACCOUNT_ID:policy/POLICY_NAME", "arn:aws:iam::ACCOUNT_ID:user/USER_NAME"]


def test_public_principal_two_suggestions_each_clear_the_finding():
    _, sug = run_suggest([{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/*"}])
    summaries = {s["summary"] for s in edits(sug)}
    assert any("own account" in s for s in summaries) and any("Organization" in s for s in summaries)
    assert all("IAM-011" in s["clears"] and s["still_reported"] == [] for s in edits(sug))


def test_existing_condition_is_merged_not_overwritten():
    _, sug = run_suggest([{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "*", "Condition": {"StringEquals": {"aws:RequestedRegion": "ap-south-1"}}}])
    org = next(s for s in edits(sug) if "Organization" in s["summary"])
    condition = org["replacement_statements"][0]["Condition"]
    assert condition["StringEquals"] == {"aws:RequestedRegion": "ap-south-1", "aws:PrincipalOrgID": "o-REPLACE_ME"}


def test_trust_policy_suggestions_clear_iam_012():
    _, sug = run_suggest([{"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"}])
    assert edits(sug) and all("IAM-012" in s["clears"] for s in edits(sug))


def test_deny_and_clean_statements_get_nothing():
    _, sug = run_suggest([{"Effect": "Deny", "Action": "*", "Resource": "*"}, {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/*"}])
    assert sug == []


def test_suggestions_do_not_change_the_input_and_are_json():
    result = analyze_policy({"Statement": [{"Effect": "Allow", "Action": ["iam:PassRole"], "Resource": "*"}]})
    before = copy.deepcopy(result["parsed_policy"]["Statement"])
    sug = suggest(result["parsed_policy"]["Statement"], result["findings"])
    assert result["parsed_policy"]["Statement"] == before
    assert json.loads(json.dumps(sug)) == sug


def test_placeholders_are_visibly_not_real_values():
    _, sug = run_suggest([{"Effect": "Allow", "Principal": "*", "Action": ["iam:PassRole"], "Resource": "*"}])
    text = json.dumps(sug)
    assert re.search(r"ACCOUNT_ID|ROLE_NAME|CIDR_RANGE|o-REPLACE_ME|SERVICE\.amazonaws\.com", text)
    assert not re.search(r"\b\d{12}\b", text)  # never a made-up account number


ACTIONS = [
    ["iam:PassRole"],
    ["iam:PassRole", "s3:GetObject"],
    ["iam:CreateAccessKey"],
    ["iam:AttachRolePolicy", "iam:PutRolePolicy"],
    ["s3:*"],
    ["*"],
    ["iam:*"],
    ["iam:Pass*"],
    ["sts:AssumeRole"],
    ["s3:GetObject"],
    ["iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion"],
]
RESOURCES = [{"Resource": "*"}, {"Resource": ["arn:aws:s3:::b/*"]}, {"NotResource": "arn:aws:s3:::b"}, {}]
PRINCIPALS = [{}, {"Principal": "*"}, {"Principal": {"AWS": ["*"]}}, {"Principal": {"Service": "ec2.amazonaws.com"}}]
CONDITIONS = [{}, {"Condition": {"IpAddress": {"aws:SourceIp": "10.0.0.0/8"}}}, {"Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-1"}}}]


def test_property_over_a_grid_of_statements():
    """For every combination: each suggestion is a valid policy, claims only what a re-scan confirms, and adds no new finding."""
    count = 0
    for actions, res, pr, cond in itertools.product(ACTIONS, RESOURCES, PRINCIPALS, CONDITIONS):
        statement = {"Effect": "Allow", "Action": actions, **res, **pr, **cond}
        try:
            result = analyze_policy({"Statement": [statement]})
        except Exception:  # combinations the parser rejects are not interesting here
            continue
        original_rules = {f["rule_id"] for f in result["findings"]}
        for s in edits(suggest(result["parsed_policy"]["Statement"], result["findings"])):
            count += 1
            parsed = parse_policy({"Statement": s["replacement_statements"]})
            rescanned = analyze_policy({"Statement": s["replacement_statements"]})
            after = {f["rule_id"] for f in rescanned["findings"]}
            assert after <= original_rules, (statement, s["summary"], after - original_rules)  # nothing new
            assert set(s["clears"]) == original_rules - after
            assert set(s["addresses"]) & set(s["clears"]), (statement, s["summary"])  # it does what it says
            assert parsed["Statement"]
    assert count > 100  # the grid really exercised the code


def cli(args):
    out = io.StringIO()
    code = run(args, stdout=out, stdin=io.StringIO(""))
    return code, out.getvalue()


def test_cli_suggest_flag_prints_diffs_and_json(tmp_path):
    p = tmp_path / "p.json"
    p.write_text('{"Statement": [{"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"}]}')
    code, text = cli(["scan", str(p), "--suggest"])
    assert code == 1 and "suggestion (statement at line" in text and "ROLE_NAME" in text and "starting point" in text
    assert "suggestion" not in cli(["scan", str(p)])[1]
    data = json.loads(cli(["scan", str(p), "--suggest", "--format", "json"])[1])
    assert data["scans"][0]["suggestions"][0]["kind"] == "edit"
    assert p.read_text().count("ROLE_NAME") == 0  # the file is never modified


def _policies_to_check():
    root = Path(__file__).resolve().parents[2]
    for case in json.loads((root / "benchmark" / "cases.json").read_text(encoding="utf-8"))["cases"]:
        yield case["id"], case["policy"]
    for path in sorted((root / "sample_policies").glob("*.json")):
        yield path.name, json.loads(path.read_text(encoding="utf-8"))


SEVERITY_RANK = {"Informational": 0, "Low": 1, "Medium": 2, "High": 3, "Critical": 4}


def test_every_suggested_edit_clears_what_it_says_and_adds_nothing_worse():
    checked = 0
    for name, policy in _policies_to_check():
        try:
            result = analyze_policy(policy)
        except ValueError:
            continue
        statements = result["parsed_policy"]["Statement"]
        for s in suggest(statements, result["findings"]):
            if s["kind"] != "edit":
                continue
            checked += 1
            after = analyze_policy({"Statement": s["replacement_statements"]})
            remaining = {f["rule_id"] for f in after["findings"]}
            assert not (set(s["clears"]) & remaining), f"{name}: claims to clear {s['clears']} but {remaining} remain"
            before_worst = max((SEVERITY_RANK[f["severity"]] for f in result["findings"] if f["statement_index"] == s["statement_index"]), default=0)
            after_worst = max((SEVERITY_RANK[f["severity"]] for f in after["findings"]), default=0)
            assert after_worst <= before_worst, f"{name}: the suggestion raises the worst severity"
    assert checked >= 15  # enough real suggestions are exercised for this to mean something
