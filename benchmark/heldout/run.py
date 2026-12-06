"""Held-out check: CloudDoctor against an independent oracle (Pacu's method table) on a public set of AWS managed policies.

Protocol and predictions: docs/HELDOUT_PROTOCOL.md (committed before the first run).

python benchmark/heldout/run.py --policies DIR   # DIR = a checkout of SummitRoute/aws_managed_policies at the pinned commit
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(ROOT / "backend"))
from app.analyzer.engine import analyze_policy  # noqa: E402

# Written down in the protocol before the first run. None = CloudDoctor has no pattern for that Pacu method.
MAPPING = {
    "AddUserToGroup": "add-user-to-group",
    "AttachGroupPolicy": "attach-group-policy",
    "AttachRolePolicy": "attach-role-policy",
    "AttachUserPolicy": "attach-user-policy",
    "CodeStarCreateProjectFromTemplate": None,
    "CodeStarCreateProjectThenAssociateTeamMember": None,
    "CreateAccessKey": "create-access-key",
    "CreateEC2WithExistingIP": "passrole-ec2",
    "CreateLoginProfile": "login-profile",
    "CreateNewPolicyVersion": "create-policy-version",
    "EditExistingLambdaFunctionWithRole": "update-lambda-code",
    "PassExistingRoleToNewCloudFormation": "passrole-cloudformation",
    "PassExistingRoleToNewCodeStarProject": None,
    "PassExistingRoleToNewDataPipeline": "passrole-datapipeline",
    "PassExistingRoleToNewGlueDevEndpoint": "passrole-glue",
    "PassExistingRoleToNewLambdaThenInvoke": "passrole-lambda",
    "PassExistingRoleToNewLambdaThenInvokeCrossAccount": None,
    "PassExistingRoleToNewLambdaThenTriggerWithExistingDynamo": None,
    "PassExistingRoleToNewLambdaThenTriggerWithNewDynamo": None,
    "PutGroupPolicy": "put-group-policy",
    "PutRolePolicy": "put-role-policy",
    "PutUserPolicy": "put-user-policy",
    "SetExistingDefaultPolicyVersion": "set-default-policy-version",
    "UpdateExistingGlueDevEndpoint": "update-glue-dev-endpoint",
    "UpdateLoginProfile": "update-login-profile",
    "UpdateRolePolicyToAssumeIt": "update-assume-role-policy",
}
# After the first run, patterns were added for the six unmapped methods. Used only for the tuned (not held-out) report.
MAPPING_TUNED = {
    **MAPPING,
    "CodeStarCreateProjectFromTemplate": "codestar-create-from-template",
    "CodeStarCreateProjectThenAssociateTeamMember": "codestar-associate-team-member",
    "PassExistingRoleToNewCodeStarProject": "passrole-codestar",
    "PassExistingRoleToNewLambdaThenInvokeCrossAccount": "passrole-lambda-cross-account",
    "PassExistingRoleToNewLambdaThenTriggerWithExistingDynamo": "passrole-lambda-dynamodb-trigger",
    "PassExistingRoleToNewLambdaThenTriggerWithNewDynamo": "passrole-lambda-new-dynamodb-trigger",
}
SEVERE = {"Medium", "High", "Critical"}


def wildcard(pattern: str) -> re.Pattern[str]:
    return re.compile("^" + ".*".join(re.escape(p) for p in pattern.lower().split("*")) + "$")


def granted_actions(statements: list[dict]) -> tuple[list[re.Pattern[str]], bool]:
    """Allow-statement action patterns, and whether any Allow uses NotAction (the oracle cannot decide those)."""
    pats, undecidable = [], False
    for s in statements:
        if s.get("Effect") != "Allow":
            continue
        if "NotAction" in s:
            undecidable = True
            continue
        actions = s.get("Action", [])
        pats += [wildcard(a) for a in ([actions] if isinstance(actions, str) else actions)]
    return pats, undecidable


def oracle_methods(statements: list[dict], oracle: dict) -> tuple[list[str], bool]:
    pats, undecidable = granted_actions(statements)
    hit = [m for m, perms in oracle["methods"].items() if all(any(p.match(perm) for p in pats) for perm in perms)]
    return hit, undecidable


def load(policies: Path):
    for path in sorted(policies.glob("policies/*")):
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))["PolicyVersion"]["Document"]
        except (OSError, ValueError, KeyError):
            continue
        yield path.name, doc


def evaluate(policies: Path) -> dict:
    oracle = json.loads((HERE / "oracle.json").read_text(encoding="utf-8"))
    rows, skipped = [], 0
    for name, doc in load(policies):
        try:
            result = analyze_policy(doc)
        except ValueError:
            skipped += 1
            continue
        statements = result["parsed_policy"]["Statement"]
        hit, undecidable = oracle_methods(statements, oracle)
        notes = {n["id"] for n in result["escalation_paths"]}
        severe = any(f["severity"] in SEVERE for f in result["findings"])
        rows.append({"name": name, "oracle": hit, "undecidable": undecidable, "notes": notes, "severe": severe})
    return {"oracle": oracle, "rows": rows, "skipped": skipped}


def summarise(data: dict, mapping: dict = MAPPING) -> dict:
    rows = [r for r in data["rows"] if not r["undecidable"]]
    positive = [r for r in rows if r["oracle"]]
    negative = [r for r in rows if not r["oracle"]]
    pairs = [(r["name"], m) for r in positive for m in r["oracle"]]
    pair_hit = [(n, m) for n, m in pairs if mapping[m] and mapping[m] in next(r["notes"] for r in rows if r["name"] == n)]
    unmapped = sorted({m for _, m in pairs if mapping[m] is None})
    return {
        "policies": len(data["rows"]),
        "skipped_invalid": data["skipped"],
        "undecidable": sum(r["undecidable"] for r in data["rows"]),
        "oracle_positive": len(positive),
        "oracle_negative": len(negative),
        "flagged_positive": sum(1 for r in positive if r["severe"] or r["notes"]),
        "pairs": len(pairs),
        "pairs_hit": len(pair_hit),
        "unmapped_methods_seen": unmapped,
        "negative_with_note": sum(1 for r in negative if r["notes"]),
        "negative_with_severe": sum(1 for r in negative if r["severe"]),
        "missed_positive": [r["name"] for r in positive if not (r["severe"] or r["notes"])],
        "negative_with_note_names": [r["name"] for r in negative if r["notes"]],
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--policies", required=True)
    parser.add_argument("--tuned", action="store_true", help="use the mapping that includes patterns added after the first run")
    args = parser.parse_args()
    print(json.dumps(summarise(evaluate(Path(args.policies)), MAPPING_TUNED if args.tuned else MAPPING), indent=2))
