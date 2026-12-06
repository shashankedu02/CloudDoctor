"""Checks SARIF output against the required shape from the SARIF 2.1.0 specification, written out by hand.

This is NOT validation against the official JSON schema (not available offline here). It checks the properties
GitHub code scanning needs, so a regression in them fails a test; see docs/CLI.md for the limit.
"""

import io
import json
import re

import pytest

from app.cli import run
from app.sarif import LEVELS

POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {"Sid": "A", "Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"},
        {"Effect": "Allow", "Action": "s3:*", "Resource": "*"},
        {"Effect": "Allow", "NotAction": "s3:GetObject", "Resource": "arn:aws:s3:::b/*"},
    ],
}


@pytest.fixture
def sarif(tmp_path):
    p = tmp_path / "p.json"
    p.write_text(json.dumps(POLICY))
    out = io.StringIO()
    run(["scan", str(p), "--format", "sarif"], stdout=out, stdin=io.StringIO(""))
    return json.loads(out.getvalue())


def test_top_level(sarif):
    assert sarif["version"] == "2.1.0"
    assert sarif["$schema"].endswith("sarif-2.1.0.json")
    assert isinstance(sarif["runs"], list) and len(sarif["runs"]) == 1


def test_driver_and_rules(sarif):
    driver = sarif["runs"][0]["tool"]["driver"]
    assert driver["name"] and re.fullmatch(r"\d+\.\d+\.\d+", driver["version"])
    ids = [r["id"] for r in driver["rules"]]
    assert len(ids) == len(set(ids)) > 0
    for rule in driver["rules"]:
        assert rule["shortDescription"]["text"]
        assert rule["defaultConfiguration"]["level"] in {"error", "warning", "note", "none"}
        assert 0.0 <= float(rule["properties"]["security-severity"]) <= 10.0


def test_results(sarif):
    run = sarif["runs"][0]
    ids = [r["id"] for r in run["tool"]["driver"]["rules"]]
    assert run["results"], "the sample policy must produce findings"
    for result in run["results"]:
        assert ids[result["ruleIndex"]] == result["ruleId"]
        assert result["level"] in set(LEVELS.values())
        assert result["message"]["text"]
        loc = result["locations"][0]["physicalLocation"]
        assert loc["artifactLocation"]["uri"] and loc["region"]["startLine"] >= 1
        assert re.fullmatch(r"[0-9a-f]{64}", result["partialFingerprints"]["clouddoctor/v1"])


def test_levels_are_valid_sarif_enums():
    assert set(LEVELS.values()) <= {"error", "warning", "note", "none"}
