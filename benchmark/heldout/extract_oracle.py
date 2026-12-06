"""Freeze the independent oracle: the required permissions of each user escalation method in Pacu's iam__privesc_scan module.

python benchmark/heldout/extract_oracle.py PACU_CHECKOUT   # writes benchmark/heldout/oracle.json

Only entries marked True in Pacu's table are required; False entries are listing helpers and are ignored. Nothing here uses CloudDoctor.
"""

from __future__ import annotations

import ast
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def main(pacu: Path) -> None:
    source = (pacu / "pacu" / "modules" / "iam__privesc_scan" / "main.py").read_text(encoding="utf-8")
    table = None
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Assign) and any(getattr(t, "id", "") == "user_escalation_methods" for t in node.targets):
            table = ast.literal_eval(node.value)
    if table is None:
        sys.exit("user_escalation_methods not found")
    methods = {name: sorted(p for p, required in perms.items() if required) for name, perms in sorted(table.items())}
    commit = subprocess.run(["git", "-C", str(pacu), "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
    out = {"source": "https://github.com/RhinoSecurityLabs/pacu", "commit": commit, "table": "user_escalation_methods", "methods": methods}
    (HERE / "oracle.json").write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    print(f"{len(methods)} methods from {commit[:7]}")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
