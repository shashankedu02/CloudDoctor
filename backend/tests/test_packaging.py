"""The command-line entry point is declared correctly and the version has one source of truth."""

import re
import tomllib
from pathlib import Path

from app import cli

ROOT = Path(__file__).resolve().parents[1]


def _project():
    return tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]


def test_entry_point_resolves_to_main():
    target = _project()["scripts"]["clouddoctor"]
    module, _, name = target.partition(":")
    assert module == "app.cli" and getattr(cli, name) is cli.main


def test_pyproject_version_matches_cli_version():
    assert _project()["version"] == cli.__version__


def test_core_install_needs_only_pyyaml():
    """The CLI must not pull in the web stack; FastAPI stays an optional extra."""
    assert [re.split(r"[<>=!~\[ ]", d)[0].lower() for d in _project()["dependencies"]] == ["pyyaml"]
    assert "fastapi" in " ".join(_project()["optional-dependencies"]["api"]).lower()


def test_cli_modules_do_not_import_the_web_stack():
    for name in ("cli.py", "iac.py", "sarif.py", "suggest.py"):
        text = (ROOT / "app" / name).read_text(encoding="utf-8")
        assert not re.search(r"^\s*(import|from)\s+(fastapi|uvicorn|pydantic|starlette)\b", text, re.M), name
