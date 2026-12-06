"""Hardening: hostile and mutated input must produce a result or a documented error, never a crash or a hang.

Inputs come from a fixed seed so a failure can be reproduced. Two kinds: (1) the sample templates with random byte-level damage
(deleted, duplicated, swapped and inserted characters, truncation), and (2) random policy-shaped JSON with wrong types in wrong places.
This shows the code survives that input; it does not prove no input can break it.
"""

import json
import random
import time
from pathlib import Path

import pytest

from app import iac
from app.analyzer.engine import analyze_policy
from app.analyzer.parser import PolicyValidationError

SAMPLES = Path(__file__).resolve().parent.parent.parent / "sample_policies"
FILES = sorted(p for p in SAMPLES.rglob("*") if p.is_file() and p.suffix in {".json", ".yaml", ".yml", ".tf"})
JUNK = ['"', "'", "{", "}", "[", "]", ":", "-", "!", "!Sub ", "${", "}", "<<EOF\n", "EOF\n", "\t", "\\", "\n", "#", "*", "\x00", "​", "&a ", "*a", "? ", "|", ">"]


def damage(rng: random.Random, text: str) -> str:
    chars = list(text)
    for _ in range(rng.randint(1, 8)):
        if not chars:
            break
        i = rng.randrange(len(chars))
        op = rng.choice(["delete", "dup", "swap", "insert", "truncate", "chunk"])
        if op == "delete":
            del chars[i]
        elif op == "dup":
            chars.insert(i, chars[i])
        elif op == "swap" and i + 1 < len(chars):
            chars[i], chars[i + 1] = chars[i + 1], chars[i]
        elif op == "insert":
            chars.insert(i, rng.choice(JUNK))
        elif op == "truncate":
            chars = chars[: max(1, i)]
        elif op == "chunk":
            j = min(len(chars), i + rng.randint(1, 60))
            del chars[i:j]
    return "".join(chars)


def survive(path: str, text: str):
    """Run the reader and analyser. Only the documented errors are allowed."""
    try:
        extraction = iac.extract(path, text)
    except iac.IacError:
        return None
    if extraction is None:
        return None
    for found in extraction.found:
        try:
            analyze_policy(found.document)
        except PolicyValidationError:
            pass
    return extraction


def test_sample_files_exist():
    assert len(FILES) >= 4


def test_mutated_templates_never_crash():
    rng = random.Random(20261207)
    seen_ok = seen_err = 0
    for _ in range(2500):
        src = rng.choice(FILES)
        text = damage(rng, src.read_text(encoding="utf-8"))
        if survive(src.name, text) is None:
            seen_err += 1
        else:
            seen_ok += 1
    assert seen_ok > 100, (seen_ok, seen_err)


def test_mutated_templates_are_fast():
    rng = random.Random(11)
    slowest = 0.0
    for _ in range(800):
        src = rng.choice(FILES)
        text = damage(rng, src.read_text(encoding="utf-8"))
        start = time.perf_counter()
        survive(src.name, text)
        slowest = max(slowest, time.perf_counter() - start)
    assert slowest < 0.5, f"slowest {slowest:.3f}s"


def random_value(rng: random.Random, depth: int = 0):
    kinds = ["str", "int", "none", "bool", "list", "dict", "star", "arn"]
    kind = rng.choice(kinds if depth < 3 else kinds[:4] + ["star", "arn"])
    if kind == "str":
        return rng.choice(["Allow", "Deny", "s3:GetObject", "iam:*", "", "x" * 300, "​", "Statement"])
    if kind == "int":
        return rng.choice([0, 1, -1, 2**70])
    if kind == "none":
        return None
    if kind == "bool":
        return rng.random() < 0.5
    if kind == "star":
        return "*"
    if kind == "arn":
        return "arn:aws:s3:::bucket/*"
    if kind == "list":
        return [random_value(rng, depth + 1) for _ in range(rng.randint(0, 4))]
    return {rng.choice(["Effect", "Action", "NotAction", "Resource", "NotResource", "Principal", "Condition", "Sid", "x"]): random_value(rng, depth + 1) for _ in range(rng.randint(0, 5))}


def random_statement(rng: random.Random):
    """Mostly well-formed statements with one or two fields replaced by wrong-typed values, so the analyser's rules are reached."""
    statement = {
        "Effect": rng.choice(["Allow", "Deny"]),
        rng.choice(["Action", "NotAction"]): rng.choice(["*", "s3:*", "iam:PassRole", ["s3:GetObject", "iam:*"], "ec2:Describe*"]),
        "Resource": rng.choice(["*", "arn:aws:s3:::b/*", ["*"], ["arn:aws:s3:::b", "arn:aws:s3:::b/*"]]),
    }
    if rng.random() < 0.4:
        statement["Principal"] = rng.choice(["*", {"AWS": "*"}, {"AWS": ["arn:aws:iam::123456789012:root"]}, {"Service": "ec2.amazonaws.com"}])
    if rng.random() < 0.3:
        statement["Condition"] = rng.choice([{"IpAddress": {"aws:SourceIp": "10.0.0.0/8"}}, {"Bool": {"aws:SecureTransport": "true"}}, {}])
    for _ in range(rng.choice([0, 0, 1, 2])):
        statement[rng.choice(["Effect", "Action", "Resource", "Principal", "Condition", "Sid", "x"])] = random_value(rng)
    return statement


def random_policy(rng: random.Random):
    shape = rng.choice(["list", "list", "list", "single", "wrong", "version"])
    statements = [random_statement(rng) for _ in range(rng.randint(1, 4))]
    if shape == "list":
        return {"Version": "2012-10-17", "Statement": statements}
    if shape == "single":
        return {"Version": "2012-10-17", "Statement": statements[0]}
    if shape == "wrong":
        return random_value(rng)
    return {"Version": random_value(rng), "Statement": random_value(rng)}


def test_random_policies_give_a_result_or_a_validation_error():
    rng = random.Random(20261208)
    ok = rejected = 0
    for _ in range(4000):
        policy = random_policy(rng)
        try:
            result = analyze_policy(policy)
        except PolicyValidationError:
            rejected += 1
            continue
        ok += 1
        json.dumps(result)  # the result must be serialisable
        assert isinstance(result["findings"], list)
    assert ok > 200 and rejected > 200, (ok, rejected)


PATHOLOGICAL = {
    "deep json": ("[" * 3000 + "]" * 3000, "x.json"),
    "deep yaml flow": ("Resources: " + "[" * 3000 + "]" * 3000, "x.yaml"),
    "deep yaml block": ("\n".join("  " * i + "a:" for i in range(500)), "x.yaml"),
    "alias bomb": (
        "a: &a [x,x,x,x,x,x,x,x,x]\nb: &b [*a,*a,*a,*a,*a,*a,*a,*a,*a]\nc: &c [*b,*b,*b,*b,*b,*b,*b,*b,*b]\nd: &d [*c,*c,*c,*c,*c,*c,*c,*c,*c]\ne: [*d,*d,*d,*d,*d,*d,*d,*d,*d]\nResources: {}\n",
        "x.yaml",
    ),
    "python object tag": ("Resources:\n  A: !!python/object/apply:os.system ['echo hi']\n", "x.yaml"),
    "hcl brace flood": ('resource "aws_iam_policy" "p" ' + "{" * 3000, "x.tf"),
    "hcl quote flood": ('resource "aws_iam_policy" "p" { policy = "' + '\\"' * 4000, "x.tf"),
    "hcl heredoc unterminated": ('resource "aws_iam_policy" "p" {\n policy = <<EOF\n{"Version":"2012-10-17"', "x.tf"),
    "hcl interpolation flood": ('resource "aws_iam_policy" "p" { policy = "' + "${" * 2000 + '" }', "x.tf"),
    "hcl dynamic": ('resource "aws_iam_policy" "p" {\n dynamic "x" { for_each = [] content {} }\n}\n', "x.tf"),
    "huge file": ("a" * 1_200_000, "x.tf"),
    "huge json": ('{"Resources":' + "[" * 10 + "0" * 1_200_000 + "]" * 10 + "}", "x.json"),
    "many statements": (json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": f"s3:Get{i}", "Resource": "*"} for i in range(5000)]}), "x.json"),
    "null bytes": ("\x00" * 5000, "x.tf"),
}


@pytest.mark.parametrize("name", sorted(PATHOLOGICAL))
def test_pathological_inputs_finish_quickly_and_safely(name):
    text, path = PATHOLOGICAL[name]
    start = time.perf_counter()
    survive(path, text)
    assert time.perf_counter() - start < 5.0, name


# Regressions for the three real crashes this fuzzing found (each one used to raise an unhandled exception).


def test_effect_that_is_a_list_is_a_validation_error_not_a_type_error():
    with pytest.raises(PolicyValidationError):
        analyze_policy({"Version": "2012-10-17", "Statement": [{"Effect": ["Allow"], "Action": "s3:*", "Resource": "*"}]})


def test_control_character_in_a_yaml_template_is_a_documented_error():
    with pytest.raises(iac.IacError):
        iac.extract("t.yaml", "Resources:\n  A:\n    Type: AWS::\x00S3::Bucket\n")


@pytest.mark.parametrize("text", ["Resources: " + "[" * 3000 + "]" * 3000, "\n".join("  " * i + "a:" for i in range(500))])
def test_deeply_nested_yaml_is_a_documented_error(text):
    with pytest.raises(iac.IacError):
        iac.extract("t.yaml", text)


def _passrole(condition=None):
    statement = {"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"}
    if condition:
        statement["Condition"] = condition
    return analyze_policy({"Version": "2012-10-17", "Statement": [statement]})["findings"]


def test_passed_to_service_condition_lowers_severity_one_step_but_keeps_the_finding():
    plain = {f["rule_id"]: f["severity"] for f in _passrole()}
    limited = {f["rule_id"]: f["severity"] for f in _passrole({"StringEquals": {"iam:PassedToService": "lambda.amazonaws.com"}})}
    assert plain["IAM-003"] == "Critical" and limited["IAM-003"] == "High"
    assert plain["IAM-002"] == "Critical" and limited["IAM-002"] == "High"


def test_negated_or_unrelated_conditions_do_not_lower_severity():
    for condition in (
        {"StringNotEquals": {"iam:PassedToService": "lambda.amazonaws.com"}},
        {"StringEquals": {"aws:RequestedRegion": "us-east-1"}},
        {"Null": {"iam:PassedToService": "false"}},
    ):
        assert {f["rule_id"]: f["severity"] for f in _passrole(condition)}["IAM-003"] == "Critical"
