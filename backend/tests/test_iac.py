"""Infrastructure-as-code extraction: CloudFormation (JSON and YAML) and Terraform.

The fixtures are written for these tests. They are not taken from real accounts. Each test states what it protects."""

import json
import textwrap
from pathlib import Path

import pytest

from app import iac

SAMPLES = Path(__file__).resolve().parent.parent.parent / "sample_policies" / "iac"


# ---------------------------------------------------------------- CloudFormation


def test_yaml_template_finds_every_policy_with_lines_and_origins():
    ex = iac.extract_cloudformation((SAMPLES / "cloudformation_risky.yaml").read_text())
    origins = [f.origin for f in ex.found]
    assert origins == ["Resources.AppRole.Properties.AssumeRolePolicyDocument", "Resources.AppRole.Properties.Policies[0].PolicyDocument"]
    trust, inline = ex.found
    assert trust.lines == [12]  # the "- Effect" line of the trust statement
    assert inline.lines == [21, 24]
    assert inline.document["Statement"][0]["Resource"] == "arn:aws:s3:::${DataBucket}/*"  # !Sub keeps its template text
    assert inline.unresolved == 1


def test_nothing_is_skipped_silently_in_a_template():
    ex = iac.extract_cloudformation((SAMPLES / "cloudformation_risky.yaml").read_text())
    reasons = {n.origin: n.reason for n in ex.not_analysed}
    assert "AdministratorAccess" in reasons["Resources.AppRole.Properties.ManagedPolicyArns"]
    assert "Ref" in reasons["Resources.DataBucketPolicy.Properties.PolicyDocument"]


def test_json_template_with_tab_indentation_and_functions():
    template = {
        "Resources": {
            "P": {
                "Type": "AWS::IAM::Policy",
                "Properties": {
                    "PolicyDocument": {
                        "Statement": [{"Effect": "Allow", "Action": "*", "Resource": {"Fn::Join": ["", ["arn:aws:s3:::", {"Ref": "B"}, "/*"]]}}],
                    }
                },
            }
        }
    }
    ex = iac.extract_cloudformation(json.dumps(template, indent="\t"))
    (found,) = ex.found
    assert found.document["Statement"][0]["Resource"] == "arn:aws:s3:::<Ref B>/*"
    assert found.unresolved == 1
    assert found.lines == [8]


def test_getatt_short_form_and_unresolved_count():
    text = textwrap.dedent(
        """
        Resources:
          P:
            Type: AWS::IAM::ManagedPolicy
            Properties:
              PolicyDocument:
                Statement:
                  - Effect: Allow
                    Action: s3:*
                    Resource: !GetAtt Bucket.Arn
        """
    )
    (found,) = iac.extract_cloudformation(text).found
    assert found.document["Statement"][0]["Resource"] == "<Fn::GetAtt Bucket.Arn>"
    assert found.unresolved == 1


def test_not_a_template_returns_none():
    assert iac.extract_cloudformation("name: ci\non: push\njobs: {}\n") is None
    assert iac.extract_cloudformation("") is None
    assert iac.extract_cloudformation("- a\n- b\n") is None


def test_invalid_policy_in_template_is_reported_not_crashed():
    text = "Resources:\n  P:\n    Type: AWS::IAM::Policy\n    Properties:\n      PolicyDocument:\n        Statement:\n          - Effect: Maybe\n            Action: x:y\n"
    ex = iac.extract_cloudformation(text)
    assert ex.found == []
    assert "not a valid policy" in ex.not_analysed[0].reason


# ---------------------------------------------------------------- Terraform


def test_terraform_sample_finds_jsonencode_heredoc_and_data_block():
    ex = iac.extract_terraform((SAMPLES / "terraform_risky.tf").read_text())
    by_origin = {f.origin: f for f in ex.found}
    assert set(by_origin) == {"aws_iam_role_policy.app policy", "aws_iam_role.app assume_role_policy", "data.aws_iam_policy_document.public_read"}
    assert by_origin["aws_iam_role_policy.app policy"].lines == [9, 14]
    assert by_origin["aws_iam_role.app assume_role_policy"].lines == [26]  # the heredoc body line
    assert by_origin["data.aws_iam_policy_document.public_read"].lines == [31]
    assert by_origin["data.aws_iam_policy_document.public_read"].document["Statement"][0]["Principal"] == "*"
    assert [n.origin for n in ex.not_analysed] == ["aws_sqs_queue_policy.jobs policy"]
    assert "file(" in ex.not_analysed[0].reason


def test_terraform_reference_to_data_block_in_same_file_is_not_double_reported():
    ex = iac.extract_terraform((SAMPLES / "terraform_risky.tf").read_text())
    assert all("aws_s3_bucket_policy.data" not in n.origin for n in ex.not_analysed)


def test_terraform_reference_to_a_missing_data_block_is_reported():
    text = 'resource "aws_s3_bucket_policy" "b" {\n  policy = data.aws_iam_policy_document.gone.json\n}\n'
    ex = iac.extract_terraform(text)
    assert ex.found == [] and "not resolved" in ex.not_analysed[0].reason


def test_terraform_plain_json_string_and_interpolation():
    text = 'resource "aws_iam_policy" "p" {\n  policy = "{\\"Statement\\":[{\\"Effect\\":\\"Allow\\",\\"Action\\":\\"*\\",\\"Resource\\":\\"arn:aws:s3:::${var.name}/*\\"}]}"\n}\n'
    (found,) = iac.extract_terraform(text).found
    assert found.document["Statement"][0]["Resource"] == "arn:aws:s3:::${var.name}/*"
    assert found.unresolved >= 1


def test_terraform_heredoc_with_template_directive_is_not_analysed():
    text = 'resource "aws_iam_policy" "p" {\n  policy = <<EOF\n%{ if x }\n{}\n%{ endif }\nEOF\n}\n'
    ex = iac.extract_terraform(text)
    assert ex.found == [] and "template directives" in ex.not_analysed[0].reason


def test_terraform_inline_policy_block_inside_role():
    text = 'resource "aws_iam_role" "r" {\n  inline_policy {\n    name = "x"\n    policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }] })\n  }\n}\n'
    (found,) = iac.extract_terraform(text).found
    assert found.origin == "aws_iam_role.r policy"


def test_data_block_with_conditions_and_not_principals():
    text = textwrap.dedent(
        """
        data "aws_iam_policy_document" "d" {
          statement {
            sid       = "Pub"
            actions   = ["s3:GetObject"]
            resources = ["*"]
            principals {
              type        = "AWS"
              identifiers = ["*"]
            }
            condition {
              test     = "StringEquals"
              variable = "aws:SourceVpce"
              values   = ["vpce-1"]
            }
          }
        }
        """
    )
    (found,) = iac.extract_terraform(text).found
    stmt = found.document["Statement"][0]
    assert stmt["Effect"] == "Allow"  # Terraform's default
    assert stmt["Principal"] == {"AWS": ["*"]}
    assert stmt["Condition"] == {"StringEquals": {"aws:SourceVpce": ["vpce-1"]}}


def test_data_block_with_dynamic_or_merge_is_not_analysed():
    dyn = 'data "aws_iam_policy_document" "d" {\n  dynamic "statement" {\n    for_each = var.x\n    content {}\n  }\n}\n'
    assert "dynamic" in iac.extract_terraform(dyn).not_analysed[0].reason
    merged = 'data "aws_iam_policy_document" "d" {\n  source_policy_documents = [data.aws_iam_policy_document.a.json]\n}\n'
    assert "merged" in iac.extract_terraform(merged).not_analysed[0].reason


def test_comments_and_odd_syntax_are_handled():
    text = '# a comment\n// another\n/* block\ncomment */\nresource "aws_iam_policy" "p" {\n  policy = jsonencode({\n    "Statement" : [ { "Effect" : "Allow", "Action" : ["s3:Get*"], "Resource" : "*" } ] # trailing\n  })\n}\n'
    (found,) = iac.extract_terraform(text).found
    assert found.document["Statement"][0]["Action"] == ["s3:Get*"]


@pytest.mark.parametrize(
    "text",
    [
        'resource "aws_iam_policy" "p" {\n  policy = jsonencode({\n',  # unterminated
        'resource "aws_iam_policy" "p" {\n  policy = "unterminated\n}\n',
        'resource "aws_iam_policy" "p" {\n  policy = <<EOF\nnever closed\n',
        "}\n",
        "x = [1, 2\n",
    ],
)
def test_malformed_terraform_is_an_error_not_a_crash(text):
    with pytest.raises(iac.IacError):
        iac.extract_terraform(text)


# ---------------------------------------------------------------- hostile input


def test_oversized_file_is_refused():
    with pytest.raises(iac.IacError):
        iac.extract_terraform("# " + "x" * iac.MAX_BYTES)
    with pytest.raises(iac.IacError):
        iac.extract_cloudformation("a: " + "x" * iac.MAX_BYTES)


def test_deeply_nested_terraform_is_refused():
    text = 'resource "aws_iam_policy" "p" {\n  policy = ' + "[" * 500 + "]" * 500 + "\n}\n"
    with pytest.raises(iac.IacError):
        iac.extract_terraform(text)


def test_yaml_alias_bomb_is_stopped_by_the_node_budget():
    # Each level refers to the previous one ten times: about 10**9 nodes if expanded naively.
    lines = ["Resources:", "  P:", "    Type: AWS::IAM::Policy", "    Properties:", "      PolicyDocument:", "        Statement: &a0 [x]"]
    for i in range(1, 10):
        lines.append(f"        S{i}: &a{i} [{', '.join(f'*a{i - 1}' for _ in range(10))}]")
    with pytest.raises(iac.IacError):
        iac.extract_cloudformation("\n".join(lines))


def test_yaml_cannot_construct_python_objects():
    text = "Resources:\n  P:\n    Type: AWS::IAM::Policy\n    Properties:\n      PolicyDocument: !!python/object/apply:os.system ['echo hi']\n"
    with pytest.raises(iac.IacError):
        iac.extract_cloudformation(text)


def test_broken_yaml_is_an_error():
    with pytest.raises(iac.IacError):
        iac.extract_cloudformation("Resources: [unclosed\n")
