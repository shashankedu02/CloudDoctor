from collections import Counter

from .parser import parse_policy
from .paths import escalation_paths
from .rules import evaluate
from .scoring import score_findings

COVERED_BY_FULL_WILDCARD = {"IAM-002", "IAM-003", "IAM-004", "IAM-005", "IAM-006", "IAM-007", "IAM-008"}


def mark_covered(findings: list[dict]) -> None:
    """A statement that grants every action (IAM-001) also fires the action-specific rules. They stay in the list, so counts and
    scores are unchanged, but each is tagged `covered_by` so reports can show them as one note instead of several blocks."""
    full = {f["statement_index"] for f in findings if f["rule_id"] == "IAM-001"}
    for f in findings:
        if f["rule_id"] in COVERED_BY_FULL_WILDCARD and f["statement_index"] in full:
            f["covered_by"] = "IAM-001"


def analyze_policy(policy: dict | str) -> dict:
    parsed = parse_policy(policy)
    findings = evaluate(parsed["Statement"])
    mark_covered(findings)
    score, level = score_findings(findings)
    counts = dict(Counter(f["severity"] for f in findings))
    return {
        "parsed_policy": parsed,
        "risk_score": score,
        "risk_level": level,
        "summary": {
            "total_findings": len(findings),
            "severity_counts": counts,
            "risk_explanation": "Deterministic heuristic priority score; it is not AWS-certified and does not prove exploitability.",
        },
        "findings": findings,
        "escalation_paths": escalation_paths(parsed["Statement"], findings),
        "analysed_statement_count": len(parsed["Statement"]),
        "rules_triggered": sorted({f["rule_id"] for f in findings}),
    }
