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

from . import iac
from .analyzer.engine import analyze_policy
from .analyzer.locate import statement_lines
from .analyzer.parser import PolicyValidationError
from .sarif import build_sarif
from .suggest import suggest

__version__ = "0.4.0"
ORDER = {"Informational": 0, "Low": 1, "Medium": 2, "High": 3, "Critical": 4}
FAIL_ON = {"never": 99, "informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


SCAN_SUFFIXES = (".json", ".yaml", ".yml", ".template", ".tf")


def _collect(paths: list[str]) -> list[tuple[str, bool]]:
    """Return (path, from_folder). Files found by walking a folder may be unrelated to AWS and are skipped quietly."""
    files: list[tuple[str, bool]] = []
    for raw in paths:
        if raw == "-":
            files.append(("-", False))
            continue
        p = Path(raw)
        if p.is_dir():
            files.extend((str(f), True) for f in sorted(p.rglob("*")) if f.is_file() and f.suffix.lower() in SCAN_SUFFIXES)
        else:
            files.append((raw, False))
    return files


def _scan_file(path: str, from_folder: bool, stdin: TextIO) -> dict[str, Any]:
    """Read one file. Returns scans, not_analysed notes, an error message, and whether it was skipped quietly."""
    label = "<stdin>" if path == "-" else Path(path).as_posix()
    out: dict[str, Any] = {"path": label, "scans": [], "not_analysed": [], "error": None, "skipped": False, "kind": "policy"}
    try:
        text = stdin.read() if path == "-" else Path(path).read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError) as exc:
        out["error"] = f"cannot read: {exc.__class__.__name__}"
        return out
    try:
        extraction = iac.extract(path, text) if path != "-" else None
    except iac.IacError as exc:
        out["error"] = str(exc)
        return out
    if extraction is None and path.lower().endswith((".yaml", ".yml", ".template")):
        if from_folder:
            out["skipped"] = True  # an ordinary YAML file in a folder, such as a CI workflow
        else:
            out["error"] = "not a CloudFormation template (no Resources with AWS:: types)"
        return out
    if extraction is not None:
        out["kind"] = extraction.kind
        for found in extraction.found:
            out["scans"].append({"path": label, "origin": found.origin, "line": found.line, "lines": found.lines, "unresolved": found.unresolved, "result": analyze_policy(found.document)})
        out["not_analysed"] = [{"path": label, "origin": n.origin, "line": n.line, "reason": n.reason} for n in extraction.not_analysed]
        return out
    try:
        out["scans"].append({"path": label, "origin": None, "line": 1, "lines": statement_lines(text), "unresolved": 0, "result": analyze_policy(text)})
    except PolicyValidationError as exc:
        out["error"] = str(exc)
    return out


def _text_report(files: list[dict[str, Any]], out: TextIO) -> None:
    for entry in files:
        if entry["error"]:
            out.write(f"{entry['path']}: not scanned: {entry['error']}\n")
            continue
        if entry["kind"] != "policy" and not entry["scans"] and not entry["not_analysed"]:
            out.write(f"{entry['path']}: {entry['kind']} file, no embedded IAM policies found\n")
        for scan in entry["scans"]:
            result = scan["result"]
            where = f" [{scan['origin']}]" if scan["origin"] else ""
            out.write(f"{scan['path']}{where}: risk {result['risk_score']}/100 ({result['risk_level']}), {result['summary']['total_findings']} finding(s)\n")
            if scan["unresolved"]:
                out.write(f"  note: {scan['unresolved']} value(s) were not resolved and are shown as <...> placeholders\n")
            lines = scan["lines"]
            covered: dict[int, list[str]] = {}
            for f in result["findings"]:
                line = lines[f["statement_index"]] if f["statement_index"] < len(lines) else scan["line"]
                if f.get("covered_by"):
                    covered.setdefault(f["statement_index"], []).append(f["rule_id"])
                    continue
                tag = " (heuristic)" if f["heuristic"] else ""
                out.write(f"  {scan['path']}:{line}: {f['severity'].upper()} {f['rule_id']} {f['title']}{tag}\n")
                out.write(f"      matched: {', '.join(f['matched_actions'])}\n      fix: {f['recommendation']}\n")
            for index, ids in covered.items():
                at = lines[index] if index < len(lines) else scan["line"]
                out.write(f"  {scan['path']}:{at}: the full-wildcard Action above also triggers {', '.join(ids)} (still counted in the score; see --format json)\n")
            via_star = [n for n in result.get("escalation_paths", []) if all(st["granted_by"].strip() in {"*", "*:*"} for st in n["steps"])]
            if via_star:
                out.write(f"  patterns: a full-wildcard Action covers all {len(via_star)} recognised escalation patterns this tool checks (see --format json for each)\n")
            for note in result.get("escalation_paths", []):
                if note in via_star:
                    continue
                where_steps = "; ".join(
                    f"{st['action']} (statement at line {lines[st['statement_index']] if st['statement_index'] < len(lines) else scan['line']}, {st['resource_scope']})" for st in note["steps"]
                )
                out.write(f"  pattern: {note['title']} [{note['id']}]: {where_steps}\n      {note['meaning']}\n      {note['notes'][0]}\n")
            for sug in scan.get("suggestions", []):
                at = lines[sug["statement_index"]] if sug["statement_index"] < len(lines) else scan["line"]
                if sug["kind"] == "advice":
                    out.write(f"  suggestion (statement at line {at}, {', '.join(sug['addresses'])}): {sug['summary']}\n")
                    continue
                clears = ", ".join(sug["clears"]) or "nothing"
                out.write(f"  suggestion (statement at line {at}): {sug['summary']}\n      re-scan clears: {clears}; still reported: {', '.join(sug['still_reported']) or 'none'}\n")
                out.write("".join(f"      | {line}\n" for line in sug["diff"].splitlines()))
                out.write(f"      {sug['caution']}\n")
        for note in entry["not_analysed"]:
            out.write(f"{note['path']}:{note['line']}: NOT ANALYSED [{note['origin']}] {note['reason']}\n")
    skipped = sum(1 for e in files if e["skipped"])
    if skipped:
        out.write(f"{skipped} file(s) in the folder were skipped because they are not CloudFormation templates.\n")
    out.write("Scores are a deterministic heuristic, not AWS-certified, and do not prove exploitability.\n")


def _load_json(path: str, stdin: TextIO) -> Any:
    return json.loads(stdin.read() if path == "-" else Path(path).read_text(encoding="utf-8-sig"))


def _principal_command(args: argparse.Namespace, stdout: TextIO, stdin: TextIO) -> int:
    from .analyzer.effective import analyze_principal

    try:
        policies = [_load_json(p, stdin) for p in args.policies]
        boundary = _load_json(args.boundary, stdin) if args.boundary else None
        result = analyze_principal(policies, boundary)
    except (OSError, ValueError) as exc:  # unreadable file, bad JSON and PolicyValidationError are all ValueError or OSError
        stdout.write(f"not analysed: {exc}\n")
        return 2
    if args.format == "json":
        json.dump(result, stdout, indent=2)
        stdout.write("\n")
    else:
        stdout.write(f"{result['policy_count']} policy(ies){' with a permissions boundary' if result['boundary_applied'] else ''}: full admin: {'yes' if result['full_admin'] else 'no'}\n")
        for n in result["escalation_paths"]:
            steps = "; ".join(f"{st['action']} (policy {st['policy_index']}, statement {st['statement_index']}, {st['resource_scope']})" for st in n["steps"])
            mark = " [partly denied]" if n["partly_denied"] else ""
            stdout.write(f"  pattern: {n['title']} [{n['id']}]{mark}: {steps}\n")
        for b in result["blocked_patterns"]:
            stdout.write(f"  blocked: {b['title']} [{b['id']}]: {b['blocked_by']}\n")
        stdout.write(f"{result['not_modelled']}\n")
    return 1 if result["escalation_paths"] else 0


def _chains_command(args: argparse.Namespace, stdout: TextIO, stdin: TextIO) -> int:
    from .analyzer.chains import ChainInputError, analyze

    try:
        result = analyze(_load_json(args.file, stdin))
    except (OSError, ValueError, ChainInputError) as exc:
        stdout.write(f"not analysed: {exc}\n")
        return 2
    if args.format == "json":
        json.dump(result, stdout, indent=2)
        stdout.write("\n")
    else:
        stdout.write(f"{result['principals']} principal(s); full admin: {', '.join(result['full_admin_principals']) or 'none'}\n")
        for p in result["paths_to_full_admin"]:
            chain = " -> ".join([p["hops"][0]["from"]] + [h["to"] for h in p["hops"]])
            stdout.write(f"  path ({len(p['hops'])} hop(s)): {chain}\n")
        if not result["paths_to_full_admin"]:
            stdout.write(f"  no chain of up to {result['max_hops']} assumptions reaches a full-admin principal in this file\n")
        stdout.write("Trust-policy conditions, SCPs and anything outside the file are not evaluated.\n")
    return 1 if result["paths_to_full_admin"] else 0


def run(argv: list[str], stdout: TextIO = sys.stdout, stdin: TextIO = sys.stdin) -> int:
    parser = argparse.ArgumentParser(prog="clouddoctor", description="Offline AWS IAM policy analyser.")
    parser.add_argument("--version", action="version", version=f"clouddoctor {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan", help="scan IAM policy JSON, CloudFormation or Terraform files or folders (use - for standard input)")
    scan.add_argument("paths", nargs="+")
    scan.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    scan.add_argument("--fail-on", choices=sorted(FAIL_ON, key=FAIL_ON.get), default="high", help="lowest severity that gives exit code 1 (default: high)")
    scan.add_argument("--output", "-o", help="write the report to this file instead of standard output")
    scan.add_argument("--suggest", action="store_true", help="also print deterministic least-privilege suggestions as diffs (never applied to your files)")
    scan.add_argument("--strict", action="store_true", help="exit 2 if any policy could not be analysed (default: report it and carry on)")
    principal = sub.add_parser("principal", help="escalation patterns across several policies of one principal, with an optional permissions boundary")
    principal.add_argument("policies", nargs="+")
    principal.add_argument("--boundary", help="permissions boundary policy file")
    principal.add_argument("--format", choices=["text", "json"], default="text")
    chains = sub.add_parser("chains", help="multi-hop role-assumption paths to a full-admin principal, from a JSON file of principals")
    chains.add_argument("file")
    chains.add_argument("--format", choices=["text", "json"], default="text")
    args = parser.parse_args(argv)
    if args.command == "principal":
        return _principal_command(args, stdout, stdin)
    if args.command == "chains":
        return _chains_command(args, stdout, stdin)

    collected = _collect(args.paths)
    if not collected:
        stdout.write("No policy, CloudFormation or Terraform files found.\n")
        return 2
    files = [_scan_file(path, from_folder, stdin) for path, from_folder in collected]
    if args.suggest:
        for f in files:
            for scan_ in f["scans"]:
                r = scan_["result"]
                scan_["suggestions"] = suggest(r["parsed_policy"]["Statement"], r["findings"])
    scans = [scan for f in files for scan in f["scans"]]
    not_analysed = [n for f in files for n in f["not_analysed"]]
    errors = [(f["path"], f["error"]) for f in files if f["error"]]

    sink: TextIO = open(args.output, "w", encoding="utf-8") if args.output else stdout  # noqa: SIM115
    try:
        if args.format == "sarif":
            json.dump(build_sarif(scans, __version__, not_analysed), sink, indent=2)
            sink.write("\n")
        elif args.format == "json":
            json.dump(
                {
                    "scans": [
                        {
                            "path": s["path"],
                            "origin": s["origin"],
                            "unresolved_values": s["unresolved"],
                            **({"suggestions": s["suggestions"]} if "suggestions" in s else {}),
                            **{k: v for k, v in s["result"].items() if k != "parsed_policy"},
                        }
                        for s in scans
                    ],
                    "not_analysed": not_analysed,
                    "errors": [{"path": p, "error": e} for p, e in errors],
                },
                sink,
                indent=2,
            )
            sink.write("\n")
        else:
            _text_report(files, sink)
    finally:
        if args.output:
            sink.close()
    if errors or (args.strict and not_analysed):
        return 2
    threshold = FAIL_ON[args.fail_on]
    worst = max((ORDER[f["severity"]] for s in scans for f in s["result"]["findings"]), default=-1)
    return 1 if worst >= threshold else 0


def main() -> None:
    sys.exit(run(sys.argv[1:]))


if __name__ == "__main__":
    main()
