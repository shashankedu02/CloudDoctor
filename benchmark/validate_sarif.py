"""Validate CloudDoctor's SARIF output against the official SARIF 2.1.0 JSON schema (OASIS sarif-spec).

CI runs this with network access. Without network it exits 2 and says nothing was validated, so an offline run cannot pass by accident.
    python benchmark/validate_sarif.py [folder ...]    default: sample_policies and backend/tests fixtures
"""

from __future__ import annotations

import io
import json
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "backend"))
from app.cli import run  # noqa: E402

SCHEMA_URL = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json"


def main(argv: list[str]) -> int:
    try:
        import jsonschema
    except ImportError:
        print("jsonschema is not installed: pip install jsonschema")
        return 2
    try:
        with urllib.request.urlopen(SCHEMA_URL, timeout=30) as response:
            schema = json.load(response)
    except Exception as exc:
        print(f"could not download the official SARIF schema ({type(exc).__name__}); NOTHING WAS VALIDATED")
        return 2
    folders = argv or [str(ROOT / "sample_policies")]
    out = io.StringIO()
    run(["scan", *folders, "--format", "sarif", "--fail-on", "never"], stdout=out, stdin=io.StringIO(""))
    document = json.loads(out.getvalue())
    jsonschema.Draft7Validator.check_schema(schema)
    errors = sorted(jsonschema.Draft7Validator(schema).iter_errors(document), key=lambda e: list(e.path))
    results = sum(len(r["results"]) for r in document["runs"])
    if errors:
        for e in errors[:10]:
            print(f"INVALID at {'/'.join(map(str, e.path))}: {e.message[:200]}")
        return 1
    print(f"valid SARIF 2.1.0: {results} result(s) from {', '.join(folders)} checked against {SCHEMA_URL}")
    return 0 if results else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
