"""CLI and SARIF behaviour for infrastructure files (CloudFormation and Terraform)."""

import io
import json
import textwrap
from pathlib import Path

from app.cli import run

SAMPLES = Path(__file__).resolve().parent.parent.parent / "sample_policies" / "iac"


def cli(args):
    out = io.StringIO()
    code = run(args, stdout=out, stdin=io.StringIO(""))
    return code, out.getvalue()


def test_s3_bucket_policy_with_public_principal_is_found():
    text = textwrap.dedent(
        """
        Resources:
          BP:
            Type: AWS::S3::BucketPolicy
            Properties:
              PolicyDocument:
                Statement:
                  - Effect: Allow
                    Principal: "*"
                    Action: s3:GetObject
                    Resource: arn:aws:s3:::b/*
        """
    )
    code, text_out = cli_text(text, ".yaml")
    assert code == 1 and "IAM-011" in text_out


def cli_text(content, suffix, tmp=None):
    import tempfile

    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / f"t{suffix}"
        p.write_text(content)
        return cli(["scan", str(p)])


def test_cli_scans_a_folder_with_mixed_files(tmp_path):
    (tmp_path / "ci.yml").write_text("name: ci\non: push\njobs: {}\n")
    (tmp_path / "main.tf").write_text((SAMPLES / "terraform_risky.tf").read_text())
    code, out = cli(["scan", str(tmp_path)])
    assert code == 1
    assert "main.tf:14: CRITICAL IAM-001" in out
    assert "NOT ANALYSED" in out
    assert "1 file(s) in the folder were skipped" in out


def test_named_yaml_that_is_not_a_template_is_an_error(tmp_path):
    p = tmp_path / "ci.yml"
    p.write_text("name: ci\n")
    code, out = cli(["scan", str(p)])
    assert code == 2 and "not a CloudFormation template" in out


def test_strict_turns_unanalysed_policies_into_exit_2(tmp_path):
    p = tmp_path / "t.tf"
    p.write_text('resource "aws_sqs_queue_policy" "q" {\n  policy = file("x.json")\n}\n')
    assert cli(["scan", str(p)])[0] == 0
    assert cli(["scan", str(p), "--strict"])[0] == 2


def test_template_with_no_policies_says_so(tmp_path):
    p = tmp_path / "t.yaml"
    p.write_text("Resources:\n  B:\n    Type: AWS::S3::Bucket\n")
    code, out = cli(["scan", str(p)])
    assert code == 0 and "no embedded IAM policies found" in out


def test_json_output_lists_origins_and_not_analysed():
    code, out = cli(["scan", str(SAMPLES / "terraform_risky.tf"), "--format", "json"])
    data = json.loads(out)
    assert {s["origin"] for s in data["scans"]} >= {"aws_iam_role.app assume_role_policy"}
    assert data["not_analysed"][0]["origin"] == "aws_sqs_queue_policy.jobs policy"


def test_sarif_has_locations_unique_fingerprints_and_notifications():
    code, out = cli(["scan", str(SAMPLES / "cloudformation_risky.yaml"), str(SAMPLES / "terraform_risky.tf"), "--format", "sarif"])
    sarif = json.loads(out)
    run_ = sarif["runs"][0]
    prints = [r["partialFingerprints"]["clouddoctor/v1"] for r in run_["results"]]
    assert len(prints) == len(set(prints))
    assert all(r["locations"][0]["physicalLocation"]["region"]["startLine"] >= 1 for r in run_["results"])
    assert any(r["message"]["text"].startswith("[aws_iam_role.app assume_role_policy]") for r in run_["results"])
    notes = run_["invocations"][0]["toolExecutionNotifications"]
    assert len(notes) == 3 and all(n["level"] == "note" for n in notes)


def test_two_policies_in_one_file_do_not_share_a_fingerprint(tmp_path):
    p = tmp_path / "t.tf"
    p.write_text(
        'resource "aws_iam_policy" "a" {\n  policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }] })\n}\n'
        'resource "aws_iam_policy" "b" {\n  policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }] })\n}\n'
    )
    sarif = json.loads(cli(["scan", str(p), "--format", "sarif"])[1])
    prints = [r["partialFingerprints"]["clouddoctor/v1"] for r in sarif["runs"][0]["results"]]
    assert len(prints) == len(set(prints)) > 2


def test_plain_policy_json_still_works_and_cloudformation_json_is_detected(tmp_path):
    plain = tmp_path / "plain.json"
    plain.write_text('{"Statement": {"Effect": "Allow", "Action": "*", "Resource": "*"}}')
    assert cli(["scan", str(plain)])[0] == 1
    cfn = tmp_path / "cfn.json"
    cfn.write_text(
        json.dumps({"Resources": {"P": {"Type": "AWS::IAM::Policy", "Properties": {"PolicyDocument": {"Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/*"}]}}}}})
    )
    code, out = cli(["scan", str(cfn)])
    assert code == 0 and "Resources.P.Properties.PolicyDocument" in out
