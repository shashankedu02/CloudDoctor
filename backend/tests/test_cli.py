import io
import json

from app.analyzer.locate import statement_lines
from app.cli import run

RISKY = '{\n  "Version": "2012-10-17",\n  "Statement": [\n    {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/*"},\n    {\n      "Sid": "Admin",\n      "Effect": "Allow",\n      "Action": "*",\n      "Resource": "*"\n    }\n  ]\n}\n'
SAFE = '{"Statement": {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/*"}}'


def cli(args, stdin=""):
    out = io.StringIO()
    code = run(args, stdout=out, stdin=io.StringIO(stdin))
    return code, out.getvalue()


def test_statement_lines_array_and_object():
    assert statement_lines(RISKY) == [4, 5]
    assert statement_lines(SAFE) == [1]
    assert statement_lines("not json") == []


def test_statement_lines_ignores_braces_inside_strings():
    text = '{"Statement": [\n{"Sid": "a}{[", "Effect": "Allow", "Action": "x:y", "Resource": "*"},\n{"Effect": "Allow", "Action": "x:y", "Resource": "*"}]}'
    assert statement_lines(text) == [2, 3]


def test_exit_codes(tmp_path):
    risky, safe, bad = tmp_path / "risky.json", tmp_path / "safe.json", tmp_path / "bad.json"
    risky.write_text(RISKY)
    safe.write_text(SAFE)
    bad.write_text("{nope")
    assert cli(["scan", str(safe)])[0] == 0
    assert cli(["scan", str(risky)])[0] == 1
    assert cli(["scan", str(risky), "--fail-on", "never"])[0] == 0
    assert cli(["scan", str(bad)])[0] == 2
    assert cli(["scan", str(tmp_path / "missing.json")])[0] == 2


def test_folder_scan_and_stdin(tmp_path):
    (tmp_path / "a.json").write_text(SAFE)
    (tmp_path / "b.json").write_text(RISKY)
    code, text = cli(["scan", str(tmp_path)])
    assert code == 1 and "a.json" in text and "b.json" in text
    code, text = cli(["scan", "-"], stdin=RISKY)
    assert code == 1 and "<stdin>" in text


def test_text_report_points_at_statement_line(tmp_path):
    p = tmp_path / "p.json"
    p.write_text(RISKY)
    _, text = cli(["scan", str(p)])
    assert f"{p.as_posix()}:5: CRITICAL IAM-001" in text


def test_sarif_structure(tmp_path):
    p = tmp_path / "p.json"
    p.write_text(RISKY)
    _, text = cli(["scan", str(p), "--format", "sarif"])
    doc = json.loads(text)
    assert doc["version"] == "2.1.0"
    run0 = doc["runs"][0]
    ids = [r["id"] for r in run0["tool"]["driver"]["rules"]]
    assert ids == sorted(set(ids)) and len(ids) == 13
    assert run0["results"], "expected findings"
    for res in run0["results"]:
        assert ids[res["ruleIndex"]] == res["ruleId"]
        assert res["level"] in {"error", "warning", "note"}
        assert res["locations"][0]["physicalLocation"]["region"]["startLine"] >= 1
        assert len(res["partialFingerprints"]["clouddoctor/v1"]) == 64
    assert {r["locations"][0]["physicalLocation"]["region"]["startLine"] for r in run0["results"]} == {5}


def test_sarif_fingerprints_are_stable_and_distinct(tmp_path):
    p = tmp_path / "p.json"
    p.write_text(RISKY)
    first = json.loads(cli(["scan", str(p), "--format", "sarif"])[1])["runs"][0]["results"]
    second = json.loads(cli(["scan", str(p), "--format", "sarif"])[1])["runs"][0]["results"]
    fps = [r["partialFingerprints"]["clouddoctor/v1"] for r in first]
    assert fps == [r["partialFingerprints"]["clouddoctor/v1"] for r in second]
    assert len(fps) > 1


def test_output_file_and_json_format(tmp_path):
    p, out = tmp_path / "p.json", tmp_path / "r.json"
    p.write_text(RISKY)
    code, text = cli(["scan", str(p), "--format", "json", "-o", str(out)])
    assert code == 1 and text == ""
    data = json.loads(out.read_text())
    assert data["scans"][0]["risk_level"] in {"High", "Critical"} and data["errors"] == []
