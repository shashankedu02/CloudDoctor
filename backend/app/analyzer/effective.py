"""What one principal can do once several policies, a permissions boundary and explicit Deny are put together.

`paths.escalation_paths` reads ONE policy. A real principal has several (inline, attached, group) and sometimes a permissions boundary, and
a Deny anywhere overrides an Allow. This module answers the same question over the whole set, using the documented IAM evaluation order for
the part it models:

  allowed  = some identity-policy Allow covers the action
             AND (no boundary given, OR the boundary has an Allow that covers it)
  denied   = some Deny in the identity policies or the boundary covers the action, with no Condition and a Resource of "*"
  result   = allowed AND NOT denied

Not modelled (the output says so): Condition values, resource-level matching beyond "*" (a Deny on specific resources only marks the step
"partly denied"), NotAction/NotPrincipal, service control policies, session policies and resource-based policies.
"""

from __future__ import annotations

from typing import Any

from .parser import parse_policy
from .paths import CAVEAT, PATTERNS, _is_broad
from .rules import _pattern

NOT_MODELLED = (
    "Condition values, resource-level matching (a Deny on specific resources is reported as 'partly denied'), NotAction, service control "
    "policies, session policies and resource-based policies are not evaluated."
)


def _covers(statement: dict[str, Any], action: str) -> str | None:
    if "Action" not in statement:
        return None
    for granted in statement["Action"]:
        if _pattern(granted).match(action.lower()):
            return granted
    return None


def _parse_all(policies: list[dict[str, Any]]) -> list[tuple[int, int, dict[str, Any]]]:
    out = []
    for p_index, policy in enumerate(policies):
        for s_index, statement in enumerate(parse_policy(policy)["Statement"]):
            out.append((p_index, s_index, statement))
    return out


def _fully_denies(statement: dict[str, Any]) -> bool:
    return not statement.get("Condition") and "NotResource" not in statement and "*" in statement.get("Resource", ["*"])


def action_status(action: str, identity: list[tuple[int, int, dict]], boundary: list[tuple[int, int, dict]] | None) -> dict[str, Any]:
    """{'effective': bool, 'grant': {...} or None, 'blocked_by': str|None, 'partly_denied': bool}"""
    grant = None
    for p_index, s_index, statement in identity:
        if statement["Effect"] == "Allow" and (granted := _covers(statement, action)):
            grant = {
                "policy_index": p_index,
                "statement_index": s_index,
                "granted_by": granted,
                "resource_scope": "all resources (*)" if _is_broad(statement) else "limited: " + ", ".join(statement["Resource"]),
                "has_condition": bool(statement.get("Condition")),
            }
            break
    if grant is None:
        return {"effective": False, "grant": None, "blocked_by": "not allowed", "partly_denied": False}
    if boundary is not None and not any(s["Effect"] == "Allow" and _covers(s, action) for _, _, s in boundary):
        return {"effective": False, "grant": grant, "blocked_by": "permissions boundary does not allow it", "partly_denied": False}
    partly = False
    for source, group in (("identity policy", identity), ("permissions boundary", boundary or [])):
        for p_index, s_index, statement in group:
            if statement["Effect"] == "Deny" and _covers(statement, action):
                if _fully_denies(statement):
                    return {"effective": False, "grant": grant, "blocked_by": f"explicit Deny in the {source} (policy {p_index}, statement {s_index})", "partly_denied": False}
                partly = True
    return {"effective": True, "grant": grant, "blocked_by": None, "partly_denied": partly}


def analyze_principal(policies: list[dict[str, Any]], boundary: dict[str, Any] | None = None) -> dict[str, Any]:
    """Escalation-pattern notes over all `policies` of one principal, with an optional permissions boundary."""
    identity = _parse_all(policies)
    bounds = _parse_all([boundary]) if boundary is not None else None
    notes = []
    blocked = []
    for pattern_id, title, needed, meaning in PATTERNS:
        statuses = [action_status(a, identity, bounds) for a in needed]
        if all(s["effective"] for s in statuses):
            steps = [{"action": a, **s["grant"]} for a, s in zip(needed, statuses)]
            extra = [CAVEAT, NOT_MODELLED]
            if any(s["partly_denied"] for s in statuses):
                extra.append("A Deny that does not cover every resource also matches an action here; the step is kept and marked.")
            if any(s["has_condition"] for s in steps):
                extra.append("At least one step is granted under a Condition; the condition values are not evaluated.")
            notes.append({"id": pattern_id, "title": title, "steps": steps, "meaning": meaning, "partly_denied": any(s["partly_denied"] for s in statuses), "notes": extra})
        elif all(s["grant"] for s in statuses):  # allowed by the identity policies but stopped by a boundary or a Deny
            why = next(s["blocked_by"] for s in statuses if not s["effective"])
            blocked.append({"id": pattern_id, "title": title, "blocked_by": why})
    admin = action_status("*", identity, bounds)
    return {
        "escalation_paths": notes,
        "blocked_patterns": blocked,
        "full_admin": bool(admin["effective"] and admin["grant"] and admin["grant"]["granted_by"].strip() == "*" and admin["grant"]["resource_scope"].startswith("all")),
        "policy_count": len(policies),
        "boundary_applied": boundary is not None,
        "not_modelled": NOT_MODELLED,
    }
