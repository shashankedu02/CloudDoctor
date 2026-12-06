"""Explainable, statement-scoped IAM policy checks; this is not an IAM evaluator."""

from __future__ import annotations

import fnmatch
import re
from functools import lru_cache
from typing import Any

SENSITIVE = {"iam:attachrolepolicy", "iam:putrolepolicy", "iam:createpolicyversion", "iam:setdefaultpolicyversion", "iam:createaccesskey", "iam:passrole"}
RESTRICTIVE_CONDITION_KEYS = {"aws:sourcevpce", "aws:sourceip", "aws:principalarn", "aws:userid", "aws:principalorgid", "aws:requestedregion"}

RULES = [
    ("IAM-001", "Full wildcard Action permission", "Critical"),
    ("IAM-002", "Sensitive IAM actions with broad resource scope", "High"),
    ("IAM-003", "Broad iam:PassRole permission", "Critical"),
    ("IAM-004", "Dangerous policy version management", "Critical"),
    ("IAM-005", "Broad role policy modification", "High"),
    ("IAM-006", "Broad access key creation", "High"),
    ("IAM-007", "Sensitive actions without restrictive conditions", "Medium"),
    ("IAM-008", "Wildcard action prefix", "High"),
    ("IAM-009", "Allow statement uses NotAction or NotResource", "Medium"),
    ("IAM-010", "Unsupported policy construct", "Informational"),
    ("IAM-011", "Public principal on an allow statement", "High"),
    ("IAM-012", "Role trust policy open to any principal", "Critical"),
    ("IAM-013", "Public principal on write, delete or decrypt-class actions", "Critical"),
]

# Actions that let an outsider change data, remove it, or read secrets, when granted to Principal "*" on a resource policy.
# Chosen from the services CloudDoctor reads resource policies for (S3, SQS, SNS, KMS, Secrets Manager, ECR). A list, not a measure of harm.
PUBLIC_DANGEROUS = {
    "s3:putobject", "s3:deleteobject", "s3:deleteobjectversion", "s3:putobjectacl", "s3:putbucketacl", "s3:putbucketpolicy", "s3:deletebucket",
    "s3:deletebucketpolicy", "sqs:sendmessage", "sqs:receivemessage", "sqs:deletemessage", "sqs:purgequeue", "sns:publish", "sns:subscribe",
    "kms:decrypt", "kms:encrypt", "kms:generatedatakey", "kms:creategrant", "secretsmanager:getsecretvalue", "ecr:putimage",
    "ecr:batchdeleteimage", "ecr:setrepositorypolicy",
}  # fmt: skip

ASSUME_ACTIONS = {"sts:assumerole", "sts:assumerolewithwebidentity", "sts:assumerolewithsaml"}
# Conditions that narrow who can use a statement that names Principal "*". Heuristic: presence is enough to suppress
# IAM-011/IAM-012; CloudDoctor does not check that the condition value is actually restrictive.
PUBLIC_SCOPING_KEYS = {
    "aws:sourcearn", "aws:sourceaccount", "aws:sourceowner", "aws:sourceorgid", "aws:sourcevpce", "aws:sourcevpc", "aws:sourceip",
    "aws:principalarn", "aws:principalaccount", "aws:principalorgid", "aws:principalorgpaths", "aws:userid", "sts:externalid",
}  # fmt: skip


def _principal_is_public(statement: dict[str, Any]) -> bool:
    """True for `"Principal": "*"` or `{"AWS": "*"}` / `{"AWS": ["*", ...]}`. Other shapes return False."""
    principal = statement.get("Principal")
    if principal == "*":
        return True
    if isinstance(principal, dict):
        aws = principal.get("AWS")
        values = [aws] if isinstance(aws, str) else aws if isinstance(aws, list) else []
        return "*" in values
    return False


def _principal_understood(statement: dict[str, Any]) -> bool:
    principal = statement.get("Principal")
    if principal is None:
        return True
    if principal == "*":
        return True
    return isinstance(principal, dict) and set(principal) <= {"AWS", "Service", "Federated", "CanonicalUser"}


def _public_scoped(statement: dict[str, Any]) -> bool:
    condition = statement.get("Condition", {})
    return any(key.lower() in PUBLIC_SCOPING_KEYS for values in condition.values() if isinstance(values, dict) for key in values)


def _broad_resources(statement: dict[str, Any]) -> bool:
    return "NotResource" in statement or "Resource" not in statement or any(resource == "*" for resource in statement.get("Resource", []))


def _restrictive_condition(statement: dict[str, Any]) -> bool:
    condition = statement.get("Condition", {})
    return any(key.lower() in RESTRICTIVE_CONDITION_KEYS for values in condition.values() if isinstance(values, dict) for key in values)


NARROWING_OPERATORS = {"stringequals", "stringlike", "stringequalsignorecase"}


def _passed_to_service(statement: dict[str, Any]) -> bool:
    """True if a Condition limits which services may receive the role (iam:PassedToService with a positive string match).
    It narrows the receiving service, not which roles can be passed, so it lowers the severity by one step instead of removing the finding."""
    for operator, keys in (statement.get("Condition") or {}).items():
        base = operator.split(":")[-1].lower().removesuffix("ifexists")
        if base in NARROWING_OPERATORS and isinstance(keys, dict) and any(k.lower() == "iam:passedtoservice" for k in keys):
            return True
    return False


def finding(rule_id: str, title: str, severity: str, index: int, statement: dict[str, Any], matched: list[str], description: str, remediation: str, heuristic: bool = False) -> dict[str, Any]:
    return {
        "rule_id": rule_id,
        "title": title,
        "severity": severity,
        "description": description,
        "explanation": description,
        "evidence": {"actions": matched, "resources": statement.get("Resource", statement.get("NotResource", ["Implicit or NotResource"])), "condition": statement.get("Condition")},
        "statement_index": index,
        "statement_sid": statement.get("Sid"),
        "matched_actions": matched,
        "affected_resources": statement.get("Resource", statement.get("NotResource", ["Implicit or NotResource"])),
        "recommendation": remediation,
        "confidence": "Heuristic" if heuristic else "Exact match",
        "heuristic": heuristic,
    }


@lru_cache(maxsize=131072)  # many distinct wildcards in a big policy would otherwise recompile the same regexes thousands of times
def _pattern(action: str) -> re.Pattern[str]:
    """Compile an IAM action pattern: case-insensitive, `*` = any run of characters, `?` = one character.

    fnmatch.translate makes every `*` atomic, so patterns like `iam:*?*?*?*?Z` cannot backtrack for minutes (they took 17 s for 1.6 KB
    with a plain `.*` translation). IAM has no `[...]` classes, so `[` is escaped to keep it literal.
    """
    return re.compile(fnmatch.translate(action.lower().replace("[", "[[]")))


def _covering(actions: list[str], targets: set[str]) -> list[str]:
    """Return the granted action patterns that grant at least one of the target actions.

    `iam:Pass*`, `iam:*`, `*` and `iam:passrole` all cover `iam:PassRole`, matching how IAM evaluates
    wildcards in the Action element.
    """
    return [action for action in actions if any(_pattern(action).match(target) for target in targets)]


def _is_full_wildcard(action: str) -> bool:
    return action.strip() in {"*", "*:*"}


def evaluate(statements: list[dict[str, Any]]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for index, statement in enumerate(statements):
        if statement["Effect"] != "Allow":
            continue
        actions = statement.get("Action", [])
        broad = _broad_resources(statement)
        full = [a for a in actions if _is_full_wildcard(a)]
        if full:
            findings.append(
                finding(
                    "IAM-001",
                    "Full wildcard Action permission",
                    "Critical",
                    index,
                    statement,
                    full,
                    "This allow statement permits every AWS action within its effective resource scope.",
                    "Replace * with the minimum required actions and scope resources to specific ARNs.",
                )
            )
        prefixes = [a for a in actions if a.endswith(":*") and not _is_full_wildcard(a)]
        if prefixes:
            findings.append(
                finding(
                    "IAM-008",
                    "Wildcard action prefix",
                    "High",
                    index,
                    statement,
                    prefixes,
                    "Service-wide wildcard actions grant all current and future actions for a service.",
                    "List only required actions; constrain resources and add suitable conditions.",
                    True,
                )
            )
        sensitive = _covering(actions, SENSITIVE)
        passrole = _covering(actions, {"iam:passrole"})
        if sensitive and broad:
            severity = "Critical" if passrole and not _passed_to_service(statement) else "High"
            findings.append(
                finding(
                    "IAM-002",
                    "Sensitive IAM actions with broad resource scope",
                    severity,
                    index,
                    statement,
                    sensitive,
                    "Sensitive IAM permission(s) are allowed with an unrestricted or negated resource scope.",
                    "Restrict IAM actions to exact role, user, or policy ARNs and apply contextual conditions.",
                    True,
                )
            )
        if passrole and broad:
            findings.append(
                finding(
                    "IAM-003",
                    "Broad iam:PassRole permission",
                    "High" if _passed_to_service(statement) else "Critical",
                    index,
                    statement,
                    passrole,
                    "Broad role passing can enable privilege escalation when a caller can pass a more privileged role to a service."
                    + (" An iam:PassedToService condition limits which services can receive the role, but not which roles can be passed." if _passed_to_service(statement) else ""),
                    "Allow PassRole only for named roles and use iam:PassedToService conditions.",
                )
            )
        create_version = _covering(actions, {"iam:createpolicyversion"})
        set_default = _covering(actions, {"iam:setdefaultpolicyversion"})
        if create_version and set_default:
            matched = list(dict.fromkeys(create_version + set_default))
            findings.append(
                finding(
                    "IAM-004",
                    "Dangerous policy version management",
                    "Critical",
                    index,
                    statement,
                    matched,
                    "Creating and selecting a policy version can make newly created permissions effective; impact depends on policy scope.",
                    "Separate version management duties and restrict policy ARNs.",
                    True,
                )
            )
        modifications = _covering(actions, {"iam:attachrolepolicy", "iam:putrolepolicy"})
        if modifications and broad:
            findings.append(
                finding(
                    "IAM-005",
                    "Broad role policy modification",
                    "High",
                    index,
                    statement,
                    modifications,
                    "This statement can modify role policies broadly, which can change role privileges.",
                    "Limit modifications to approved role/policy ARNs and separate administrative duties.",
                    True,
                )
            )
        keys = _covering(actions, {"iam:createaccesskey"})
        if keys and broad:
            findings.append(
                finding(
                    "IAM-006",
                    "Broad access key creation",
                    "High",
                    index,
                    statement,
                    keys,
                    "This statement can create long-lived access keys for broadly scoped principals.",
                    "Restrict to named users where unavoidable; prefer temporary credentials.",
                    True,
                )
            )
        if sensitive and not _restrictive_condition(statement):
            findings.append(
                finding(
                    "IAM-007",
                    "Sensitive actions without restrictive conditions",
                    "Medium",
                    index,
                    statement,
                    sensitive,
                    "Sensitive IAM actions have no recognised network, principal, organisation, or region restriction. This is a heuristic, not a full condition evaluation.",
                    "Add applicable least-privilege conditions and validate the effective policy in AWS IAM Access Analyzer.",
                    True,
                )
            )
        if "NotAction" in statement or "NotResource" in statement:
            findings.append(
                finding(
                    "IAM-009",
                    "Allow statement uses NotAction or NotResource",
                    "Medium",
                    index,
                    statement,
                    statement.get("NotAction", []) + statement.get("NotResource", []),
                    "Negated allow constructs can create unintuitive effective permissions and are not fully evaluated by this tool.",
                    "Prefer explicit Action and Resource lists where practical.",
                    True,
                )
            )
        if _principal_is_public(statement) and not _public_scoped(statement):
            assume = [a for a in actions if a.strip().lower() in ASSUME_ACTIONS]
            other = [a for a in actions if a.strip().lower() not in ASSUME_ACTIONS]
            wildcard_assume = _covering(other, ASSUME_ACTIONS)  # e.g. "*" or "sts:*" also grants AssumeRole
            if assume or wildcard_assume:
                findings.append(
                    finding(
                        "IAM-012",
                        "Role trust policy open to any principal",
                        "Critical",
                        index,
                        statement,
                        assume + wildcard_assume,
                        'Any AWS principal can be allowed to assume this role because the trust statement names Principal "*" with no scoping condition.',
                        "Name the exact account or role ARNs in Principal, or add a condition such as aws:PrincipalOrgID, aws:PrincipalArn or sts:ExternalId.",
                    )
                )
            risky = _covering(other, PUBLIC_DANGEROUS) + [a for a in other if a.strip().lower() in PUBLIC_DANGEROUS]
            if risky:
                findings.append(
                    finding(
                        "IAM-013",
                        "Public principal on write, delete or decrypt-class actions",
                        "Critical",
                        index,
                        statement,
                        sorted(set(risky)),
                        'The statement lets Principal "*" with no scoping condition change or delete data, send messages, or decrypt or read secrets. Whether the resource is actually reachable also depends on other policies and account settings (for example S3 Block Public Access), which CloudDoctor does not evaluate.',
                        "Name specific principals, or add a scoping condition such as aws:PrincipalOrgID, aws:SourceArn or aws:SourceVpce, and grant only the actions needed.",
                        True,
                    )
                )
            if other:
                findings.append(
                    finding(
                        "IAM-011",
                        "Public principal on an allow statement",
                        "High",
                        index,
                        statement,
                        other,
                        'The statement allows Principal "*" with no scoping condition, so access is not limited to your own accounts. Whether the resource is actually reachable also depends on other policies and account settings, which CloudDoctor does not evaluate.',
                        "Name specific principals, or add a scoping condition such as aws:PrincipalOrgID, aws:SourceArn or aws:SourceVpce.",
                        True,
                    )
                )
        unsupported = statement.get("_unsupported_keys", [])
        if unsupported or "NotPrincipal" in statement or not _principal_understood(statement):
            items = unsupported + [key for key in ("Principal", "NotPrincipal") if key in statement and (key == "NotPrincipal" or not _principal_understood(statement))]
            findings.append(
                finding(
                    "IAM-010",
                    "Unsupported policy construct",
                    "Informational",
                    index,
                    statement,
                    items,
                    f"CloudDoctor cannot confidently evaluate: {', '.join(items)}.",
                    "Review this construct manually with AWS IAM policy simulation tools.",
                    True,
                )
            )
    return findings
