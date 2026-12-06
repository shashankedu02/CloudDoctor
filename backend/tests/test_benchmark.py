"""The benchmark report in docs/BENCHMARK.md must match a fresh run (so its numbers cannot go stale or be edited by hand)."""

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent


def test_benchmark_report_is_current():
    done = subprocess.run([sys.executable, str(ROOT / "benchmark" / "run.py"), "--check"], capture_output=True, text=True)
    assert done.returncode == 0, done.stdout + done.stderr
