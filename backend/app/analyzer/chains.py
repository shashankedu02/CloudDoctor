"""Multi-hop role-assumption paths inside one set of principals you provide.

Input is a JSON file listing principals (users and roles) with their policies, an optional permissions boundary, and for roles a trust policy:

  {"principals": [{"arn": "arn:aws:iam::111122223333:user/alice", "policies": [ ... ]},
                  {"arn": "arn:aws:iam::111122223333:role/deploy", "policies": [ ... ], "boundary": { ... }, "trust": { ... }}]}

An edge A -> B exists when BOTH hold: A's effective permissions allow sts:AssumeRole on B's ARN (wildcards matched), and B's trust policy allows A
(A's ARN, A's account root, or "*") with an Allow for sts:AssumeRole. A principal is "full admin" when its effective permissions include Action "*" on "*".
The report gives, for each principal, the shortest chain to a full-admin principal (at most MAX_HOPS hops) and quotes the statement behind every hop.

Not modelled: trust-policy Conditions (ExternalId, MFA, source IP), session tags, chained-role session limits, service control policies, the AWS
service principals, and anything outside the file. Roles that cannot be reached because the file lacks the principal are simply absent.
"""

from __future__ import annotations

import re
from collections import deque
from typing import Any

from .effective import _parse_all, action_status
from .parser import parse_policy

MAX_HOPS = 5


class ChainInputError(ValueError):
    pass


def _glob(pattern: str) -> re.Pattern[str]:
    return re.compile("^" + ".*".join(re.escape(p) for p in pattern.split("*")) + "$")


def _account(arn: str) -> str:
    parts = arn.split(":")
    return parts[4] if len(parts) > 4 else ""


def load(data: dict[str, Any]) -> list[dict[str, Any]]:
    principals = data.get("principals") if isinstance(data, dict) else None
    if not isinstance(principals, list) or not principals:
        raise ChainInputError("Expected an object with a non-empty 'principals' list.")
    seen = set()
    for i, p in enumerate(principals):
        if not isinstance(p, dict) or not isinstance(p.get("arn"), str) or not p["arn"].startswith("arn:"):
            raise ChainInputError(f"principal {i}: 'arn' must be an ARN string.")
        if p["arn"] in seen:
            raise ChainInputError(f"principal {i}: duplicate ARN {p['arn']}.")
        seen.add(p["arn"])
        if not isinstance(p.get("policies", []), list):
            raise ChainInputError(f"principal {i}: 'policies' must be a list.")
    return principals


def _trust_allows(trust: dict[str, Any] | None, caller_arn: str) -> dict[str, Any] | None:
    if trust is None:
        return None
    root = f"arn:aws:iam::{_account(caller_arn)}:root"
    for index, statement in enumerate(parse_policy(trust)["Statement"]):
        if statement["Effect"] != "Allow" or "Action" not in statement:
            continue
        if not any(re.match(r"^(sts:assumerole|sts:\*|\*)$", a.lower()) for a in statement["Action"]):
            continue
        principal = statement.get("Principal")
        aws = principal if principal == "*" else (principal or {}).get("AWS") if isinstance(principal, dict) else None
        listed = ["*"] if aws == "*" else ([aws] if isinstance(aws, str) else (aws or []))
        if any(item in {"*", caller_arn, root} for item in listed):
            return {"trust_statement_index": index, "has_condition": bool(statement.get("Condition"))}
    return None


def _can_assume(identity: list, boundary: list | None, target_arn: str) -> dict[str, Any] | None:
    status = action_status("sts:AssumeRole", identity, boundary)
    if not status["effective"]:
        return None
    # the granting statement may name specific roles: check every Allow that covers the action and has a Resource covering the target
    for p_index, s_index, statement in identity:
        if statement["Effect"] == "Allow" and any(re.match(r"^(sts:assumerole|sts:\*|\*)$", a.lower()) for a in statement.get("Action", [])):
            if "NotResource" in statement:
                continue
            if any(_glob(r).match(target_arn) for r in statement.get("Resource", ["*"])):
                return {"policy_index": p_index, "statement_index": s_index, "resource": statement.get("Resource"), "has_condition": bool(statement.get("Condition"))}
    return None


def analyze(data: dict[str, Any]) -> dict[str, Any]:
    principals = load(data)
    info = {}
    for p in principals:
        identity = _parse_all(p.get("policies", []))
        boundary = _parse_all([p["boundary"]]) if p.get("boundary") else None
        admin = action_status("*", identity, boundary)
        info[p["arn"]] = {
            "identity": identity,
            "boundary": boundary,
            "admin": bool(admin["effective"] and admin["grant"] and admin["grant"]["granted_by"].strip() == "*" and admin["grant"]["resource_scope"].startswith("all")),
        }
    edges: dict[str, list[dict[str, Any]]] = {p["arn"]: [] for p in principals}
    for a in principals:
        for b in principals:
            if a["arn"] == b["arn"] or ":role/" not in b["arn"]:
                continue
            allow = _can_assume(info[a["arn"]]["identity"], info[a["arn"]]["boundary"], b["arn"])
            trust = _trust_allows(b.get("trust"), a["arn"]) if allow else None
            if allow and trust:
                edges[a["arn"]].append({"to": b["arn"], "identity_grant": allow, "trust": trust})
    admins = {arn for arn, i in info.items() if i["admin"]}
    paths = []
    for start in info:
        if start in admins:
            continue
        queue = deque([(start, [])])
        seen = {start}
        while queue:
            node, hops = queue.popleft()
            if len(hops) >= MAX_HOPS:
                continue
            for edge in edges[node]:
                if edge["to"] in seen:
                    continue
                seen.add(edge["to"])
                chain = hops + [{"from": node, **edge}]
                if edge["to"] in admins:
                    paths.append({"start": start, "reaches_full_admin": edge["to"], "hops": chain, "caveat": "Trust-policy conditions, SCPs and anything outside the file are not evaluated."})
                    queue.clear()
                    break
                queue.append((edge["to"], chain))
    return {
        "principals": len(principals),
        "full_admin_principals": sorted(admins),
        "edges": [{"from": a, **e} for a, es in edges.items() for e in es],
        "paths_to_full_admin": paths,
        "max_hops": MAX_HOPS,
    }
