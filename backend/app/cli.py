"""Command line: scan IAM policy files offline and report findings as text, JSON or SARIF.

    python -m app.cli scan policy.json                  # readable report
    python -m app.cli scan policies/ --format sarif     # for GitHub code scanning
    cat policy.json | python -m app.cli scan -          # from standard input

Exit codes: 0 nothing at or above --fail-on, 1 at least one finding at or above it, 2 a file could not be read or
is not a valid policy. Nothing is sent anywhere: the policy is parsed and checked locally and never executed.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, TextIO

from .analyzer.engine import analyze_policy
from .analyzer.locate import statement_lines
from .analyzer.parser import PolicyValidationError
from .sarif import build_sarif

__version__ = "0.2.0"
ORDER = {"Informational": 0, "Low": 1, "Medium": 2, "High": 3, "Critical": 4}
FAIL_ON = {"never": 99, "informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def _collect(paths: list[str]) -> list[str]:
    files: list[str] = []
    for raw in paths:
        if raw == "-":
            files.append("-")
            continue
        p = Path(raw)
        if p.is_dir():
            files.extend(str(f) for f in sorted(p.rglob("*.json")))
        else:
            files.append(raw)
    return files


def _scan_one(path: str, stdin: TextIO) -> tuple[dict[str, Any] | None, str | None, list[int]]:
    """Return (result, error, statement_lines)."""
    try:
        text = stdin.read() if path == "-" else Path(path).read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError) as exc:
        return None, f"cannot read: {exc.__class__.__name__}", []
    try:
        return analyze_policy(text), None, statement_lines(text)
    except PolicyValidationError as exc:
        return None, str(exc), []


def _text_report(scans: list[dict[str, Any]], errors: list[tuple[str, str]], out: TextIO) -> None:
    for scan in scans:
        result = scan["result"]
        out.write(f"{scan['path']}: risk {result['risk_score']}/100 ({result['risk_level']}), {result['summary']['total_findings']} finding(s)\n")
        lines = scan["lines"]
        for f in result["findings"]:
            line = lines[f["statement_index"]] if f["statement_index"] < len(lines) else 1
            tag = " (heuristic)" if f["heuristic"] else ""
            out.write(f"  {scan['path']}:{line}: {f['severity'].upper()} {f['rule_id']} {f['title']}{tag}\n")
            out.write(f"      matched: {', '.join(f['matched_actions'])}\n      fix: {f['recommendation']}\n")
    for path, message in errors:
        out.write(f"{path}: not scanned: {message}\n")
    out.write("Scores are a deterministic heuristic, not AWS-certified, and do not prove exploitability.\n")


def run(argv: list[str], stdout: TextIO = sys.stdout, stdin: TextIO = sys.stdin) -> int:
    parser = argparse.ArgumentParser(prog="clouddoctor", description="Offline AWS IAM policy analyser.")
    parser.add_argument("--version", action="version", version=f"clouddoctor {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan", help="scan policy files or folders (use - for standard input)")
    scan.add_argument("paths", nargs="+")
    scan.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    scan.add_argument("--fail-on", choices=sorted(FAIL_ON, key=FAIL_ON.get), default="high", help="lowest severity that gives exit code 1 (default: high)")
    scan.add_argument("--output", "-o", help="write the report to this file instead of standard output")
    args = parser.parse_args(argv)

    files = _collect(args.paths)
    if not files:
        stdout.write("No .json files found.\n")
        return 2
    scans: list[dict[str, Any]] = []
    errors: list[tuple[str, str]] = []
    for path in files:
        result, error, lines = _scan_one(path, stdin)
        label = "<stdin>" if path == "-" else Path(path).as_posix()
        if error:
            errors.append((label, error))
        else:
            scans.append({"path": label, "lines": lines, "result": result})

    sink: TextIO = open(args.output, "w", encoding="utf-8") if args.output else stdout  # noqa: SIM115
    try:
        if args.format == "sarif":
            json.dump(build_sarif(scans, __version__), sink, indent=2)
            sink.write("\n")
        elif args.format == "json":
            json.dump(
                {"scans": [{"path": s["path"], **{k: v for k, v in s["result"].items() if k != "parsed_policy"}} for s in scans], "errors": [{"path": p, "error": e} for p, e in errors]},
                sink,
                indent=2,
            )
            sink.write("\n")
        else:
            _text_report(scans, errors, sink)
    finally:
        if args.output:
            sink.close()
    if errors:
        return 2
    threshold = FAIL_ON[args.fail_on]
    worst = max((ORDER[f["severity"]] for s in scans for f in s["result"]["findings"]), default=-1)
    return 1 if worst >= threshold else 0


def main() -> None:
    sys.exit(run(sys.argv[1:]))


if __name__ == "__main__":
    main()
