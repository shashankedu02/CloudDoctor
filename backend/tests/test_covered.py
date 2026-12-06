import io

from app.analyzer.engine import COVERED_BY_FULL_WILDCARD, analyze_policy
from app.cli import run


def policy(*statements):
    return {"Version": "2012-10-17", "Statement": list(statements)}


ADMIN = {"Effect": "Allow", "Action": "*", "Resource": "*"}
PASSROLE = {"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"}
PREFIX = {"Effect": "Allow", "Action": "iam:*", "Resource": "*"}


def test_action_rules_on_a_full_wildcard_statement_are_tagged_not_removed():
    result = analyze_policy(policy(ADMIN))
    covered = [f for f in result["findings"] if f.get("covered_by")]
    assert {f["rule_id"] for f in covered} <= COVERED_BY_FULL_WILDCARD and covered
    assert all(f["covered_by"] == "IAM-001" and f["statement_index"] == 0 for f in covered)
    assert any(f["rule_id"] == "IAM-001" and "covered_by" not in f for f in result["findings"])
    assert result["summary"]["total_findings"] == len(result["findings"])  # nothing was dropped


def test_other_statements_and_prefix_wildcards_are_not_tagged():
    result = analyze_policy(policy(ADMIN, PASSROLE, PREFIX))
    for f in result["findings"]:
        if f["statement_index"] != 0:
            assert "covered_by" not in f


def test_tagging_does_not_change_the_score():
    with_tag = analyze_policy(policy(ADMIN))
    for f in with_tag["findings"]:
        f.pop("covered_by", None)
    from app.analyzer.scoring import score_findings

    assert score_findings(with_tag["findings"])[0] == analyze_policy(policy(ADMIN))["risk_score"]


def test_text_report_shows_one_line_for_the_covered_findings(tmp_path):
    import json

    p = tmp_path / "a.json"
    p.write_text(json.dumps(policy(ADMIN)))
    out = io.StringIO()
    run(["scan", str(p)], stdout=out, stdin=io.StringIO(""))
    text = out.getvalue()
    assert text.count("IAM-001") >= 1 and "also triggers IAM-002" in text
    assert text.count("      fix:") == 1  # only IAM-001 gets a full block
