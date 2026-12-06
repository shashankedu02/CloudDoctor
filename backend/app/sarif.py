"""SARIF 2.1.0 output, so findings show up in GitHub code scanning and other SARIF viewers.

Severity mapping (documented in docs/CLI.md): Critical and High are "error", Medium is "warning", Low and
Informational are "note". GitHub also reads `security-severity` (a 0 to 10 number) to sort alerts; the values below are
CloudDoctor's own ordering of its severities, not CVSS scores.
"""

from __future__ import annotations

import hashlib
from typing import Any

from .analyzer.rules import RULES

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
LEVELS = {"Critical": "error", "High": "error", "Medium": "warning", "Low": "note", "Informational": "note"}
SECURITY_SEVERITY = {"Critical": "9.0", "High": "7.5", "Medium": "5.0", "Low": "3.0", "Informational": "0.0"}
HELP_URI = "https://github.com/shashankedu02/CloudDoctor#detection-rules"


def _fingerprint(path: str, finding: dict[str, Any], origin: str | None = None) -> str:
    """Stable across runs: the same rule on the same statement of the same file keeps the same identity."""
    sid = finding.get("statement_sid") or f"#{finding['statement_index']}"
    parts = [path, finding["rule_id"], str(sid), ",".join(sorted(finding["matched_actions"]))]
    if origin:  # several policies can sit in one file; the origin keeps their findings apart
        parts.insert(1, origin)
    raw = "\x1f".join(parts)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def build_sarif(scans: list[dict[str, Any]], version: str, not_analysed: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """`scans` is a list of {"path": str, "lines": list[int], "result": analyze_policy(...)} items."""
    rules = [
        {
            "id": rule_id,
            "name": rule_id.replace("-", ""),
            "shortDescription": {"text": title},
            "defaultConfiguration": {"level": LEVELS[severity]},
            "helpUri": HELP_URI,
            "properties": {"security-severity": SECURITY_SEVERITY[severity], "tags": ["security", "iam", "aws"]},
        }
        for rule_id, title, severity in RULES
    ]
    index = {rule["id"]: i for i, rule in enumerate(rules)}
    results = []
    for scan in scans:
        for f in scan["result"]["findings"]:
            lines = scan.get("lines") or []
            line = lines[f["statement_index"]] if f["statement_index"] < len(lines) else scan.get("line", 1)
            origin = scan.get("origin")
            results.append(
                {
                    "ruleId": f["rule_id"],
                    "ruleIndex": index[f["rule_id"]],
                    "level": LEVELS[f["severity"]],
                    "message": {
                        "text": (f"[{origin}] " if origin else "") + f"{f['title']}: {f['description']} Matched: {', '.join(f['matched_actions'])}. "
                        f"Fix: {f['recommendation']}" + ("" if not f["heuristic"] else " (Heuristic: this is a pattern match, not a full policy evaluation.)")
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": scan["path"]},
                                "region": {"startLine": line},
                            }
                        }
                    ],
                    "partialFingerprints": {"clouddoctor/v1": _fingerprint(scan["path"], f, origin)},
                    "properties": {"severity": f["severity"], "confidence": f["confidence"], "matchedActions": f["matched_actions"], **({"coveredBy": f["covered_by"]} if f.get("covered_by") else {})},
                }
            )
    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "CloudDoctor",
                        "version": version,
                        "informationUri": "https://github.com/shashankedu02/CloudDoctor",
                        "rules": rules,
                    }
                },
                "results": results,
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "toolExecutionNotifications": [
                            {
                                "level": "note",
                                "message": {"text": f"Not analysed [{n['origin']}]: {n['reason']}"},
                                "locations": [{"physicalLocation": {"artifactLocation": {"uri": n["path"]}, "region": {"startLine": n["line"]}}}],
                            }
                            for n in (not_analysed or [])
                        ],
                    }
                ],
            }
        ],
    }
