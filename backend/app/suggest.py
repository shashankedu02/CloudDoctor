"""Deterministic least-privilege suggestions for risky statements.

Every suggestion is a starting point shown as a diff. Nothing is applied to a file. A suggestion only exists when the
change can be made without guessing: it narrows a Resource for exactly-named sensitive IAM actions, replaces a public
Principal with a placeholder account, or adds a condition template. Each one is re-scanned by the same rules, and the
rules it clears are recorded in `clears`, so the claim "this removes IAM-003" is measured, not assumed.

What is NOT suggested: replacements for `*` or `service:*` actions. Doing that needs a list of the actions your workload
really uses, which a policy file cannot tell us. The advice for those findings is text only (see `ADVICE`).

Placeholders are ALL_CAPS words (ACCOUNT_ID, ROLE_NAME, CIDR_RANGE, o-REPLACE_ME). They are deliberately not valid
values, so an unreviewed suggestion fails loudly in AWS instead of quietly granting the wrong access.
"""

from __future__ import annotations

import copy
import difflib
import json
from typing import Any

from .analyzer.parser import parse_policy
from .analyzer.rules import _broad_resources, _covering, evaluate

CAUTION = "A starting point to review, not a drop-in fix. Replace every placeholder, and check that the narrower statement still covers what your workload needs."

ROLE_ARN = "arn:aws:iam::ACCOUNT_ID:role/ROLE_NAME"
USER_ARN = "arn:aws:iam::ACCOUNT_ID:user/USER_NAME"
POLICY_ARN = "arn:aws:iam::ACCOUNT_ID:policy/POLICY_NAME"
ARN_FOR = {
    "iam:passrole": ROLE_ARN,
    "iam:attachrolepolicy": ROLE_ARN,
    "iam:putrolepolicy": ROLE_ARN,
    "iam:createaccesskey": USER_ARN,
    "iam:createpolicyversion": POLICY_ARN,
    "iam:setdefaultpolicyversion": POLICY_ARN,
}
RESOURCE_RULES = {"IAM-002", "IAM-003", "IAM-005", "IAM-006"}

ADVICE = {
    "IAM-001": "Replace * with the actions the workload calls. IAM Access Analyzer can generate a policy from CloudTrail activity; CloudDoctor cannot know the list from the file.",
    "IAM-008": "Replace the service wildcard with the actions the workload calls, for example from IAM Access Analyzer policy generation.",
    "IAM-004": "Give CreatePolicyVersion and SetDefaultPolicyVersion to different roles, and limit each to named policy ARNs.",
    "IAM-009": "Prefer explicit Action and Resource lists; CloudDoctor has no way to guess them.",
}


def _clean(statement: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in statement.items() if not k.startswith("_")}


def _merge_condition(statement: dict[str, Any], operator: str, key: str, value: Any) -> None:
    condition = statement.setdefault("Condition", {})
    condition.setdefault(operator, {})[key] = value


def _exact(actions: list[str]) -> bool:
    return all("*" not in a and "?" not in a for a in actions)


def _resource_split(statement: dict[str, Any]) -> list[dict[str, Any]] | None:
    """Move exactly-named sensitive IAM actions into their own statement with ARN placeholders."""
    actions = statement.get("Action", [])
    sensitive = [a for a in actions if a.lower() in ARN_FOR]
    if not sensitive or not _exact(sensitive) or not _broad_resources(statement):
        return None
    if any("*" in a or "?" in a for a in actions if _covering([a], set(ARN_FOR))):
        return None  # a wildcard covers sensitive actions: narrowing the Resource would break the other actions it grants
    narrow = _clean(copy.deepcopy(statement))
    narrow.pop("NotResource", None)
    narrow["Action"] = sensitive
    narrow["Resource"] = sorted({ARN_FOR[a.lower()] for a in sensitive})
    if any(a.lower() == "iam:passrole" for a in sensitive):
        _merge_condition(narrow, "StringEquals", "iam:PassedToService", "SERVICE.amazonaws.com")
    if "Sid" in narrow:
        narrow["Sid"] = f"{narrow['Sid']}Scoped"
    rest = [a for a in actions if a not in sensitive]
    out = [narrow]
    if rest:
        remainder = _clean(copy.deepcopy(statement))
        remainder["Action"] = rest
        out.append(remainder)
    return out


def _principal_replacement(statement: dict[str, Any]) -> dict[str, Any]:
    patched = _clean(copy.deepcopy(statement))
    patched["Principal"] = {"AWS": "arn:aws:iam::ACCOUNT_ID:root"}
    return patched


def _org_condition(statement: dict[str, Any]) -> dict[str, Any]:
    patched = _clean(copy.deepcopy(statement))
    _merge_condition(patched, "StringEquals", "aws:PrincipalOrgID", "o-REPLACE_ME")
    return patched


def _network_condition(statement: dict[str, Any]) -> dict[str, Any]:
    patched = _clean(copy.deepcopy(statement))
    _merge_condition(patched, "IpAddress", "aws:SourceIp", ["CIDR_RANGE"])
    return patched


def _diff(before: dict[str, Any], after: list[dict[str, Any]]) -> str:
    a = json.dumps(_clean(before), indent=2).splitlines()
    b = json.dumps(after if len(after) != 1 else after[0], indent=2).splitlines()
    return "\n".join(difflib.unified_diff(a, b, "statement (as read)", "suggested", lineterm="", n=2))


def _entry(index: int, finding_rules: list[str], summary: str, before: dict[str, Any], after: list[dict[str, Any]], original_rules: set[str]) -> dict[str, Any]:
    rescanned = evaluate(parse_policy({"Statement": after})["Statement"])
    remaining = {f["rule_id"] for f in rescanned}
    return {
        "statement_index": index,
        "addresses": finding_rules,
        "kind": "edit",
        "summary": summary,
        "replacement_statements": after,
        "diff": _diff(before, after),
        "clears": sorted(original_rules - remaining),
        "still_reported": sorted(original_rules & remaining),
        "caution": CAUTION,
    }


def suggest(statements: list[dict[str, Any]], findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Return suggestions for the given normalised statements and the findings produced for them."""
    by_index: dict[int, list[dict[str, Any]]] = {}
    for f in findings:
        by_index.setdefault(f["statement_index"], []).append(f)
    out: list[dict[str, Any]] = []
    for index, group in sorted(by_index.items()):
        statement = statements[index]
        rules = {f["rule_id"] for f in group}
        if rules & RESOURCE_RULES:
            split = _resource_split(statement)
            if split:
                out.append(
                    _entry(
                        index,
                        sorted(rules & RESOURCE_RULES),
                        "Scope the sensitive IAM actions to named ARNs (moved into their own statement)" + ("; other actions keep their original scope" if len(split) > 1 else ""),
                        statement,
                        split,
                        rules,
                    )
                )
        if rules & {"IAM-011", "IAM-012", "IAM-013"}:
            hit = sorted(rules & {"IAM-011", "IAM-012", "IAM-013"})
            out.append(_entry(index, hit, 'Name your own account instead of Principal "*"', statement, [_principal_replacement(statement)], rules))
            out.append(_entry(index, hit, "Keep the principal but limit it to your AWS Organization", statement, [_org_condition(statement)], rules))
        if "IAM-007" in rules:
            out.append(_entry(index, ["IAM-007"], "Add a network restriction (condition template)", statement, [_network_condition(statement)], rules))
        for rule_id in sorted(rules & ADVICE.keys()):
            out.append({"statement_index": index, "addresses": [rule_id], "kind": "advice", "summary": ADVICE[rule_id], "caution": CAUTION})
    return out


__all__ = ["ADVICE", "CAUTION", "suggest"]
