"""Regression tests for the security audit of 6 Dec 2026."""

import time

import pytest
from fastapi.testclient import TestClient

from app import database, guard
from app.analyzer.engine import analyze_policy
from app.analyzer.rules import _pattern
from app.main import app

client = TestClient(app)
POLICY = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}]}


def test_wildcard_patterns_cannot_backtrack():
    """1.6 KB of `*?*?...` patterns took 17 s with the old regex translation; now it is instant."""
    actions = ["iam:" + "*?" * 14 + "Z" + str(i) for i in range(40)]
    policy = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": actions, "Resource": "*"}]}
    started = time.perf_counter()
    analyze_policy(policy)
    assert time.perf_counter() - started < 2.0


@pytest.mark.parametrize(
    ("pattern", "target", "matches"),
    [("iam:pass*", "iam:passrole", True), ("IAM:PassRole", "iam:passrole", True), ("iam:?assrole", "iam:xxassrole", False), ("a[b]c", "abc", False), ("a[b]c", "a[b]c", True), ("*", "x:y", True)],
)
def test_pattern_semantics_unchanged(pattern, target, matches):
    assert bool(_pattern(pattern).match(target)) is matches


def test_unknown_host_is_refused():
    """DNS rebinding: a hostile page reaches 127.0.0.1 but sends its own host name."""
    response = client.get("/api/scans", headers={"host": "evil.example.com"})
    assert response.status_code == 400
    assert client.get("/api/scans", headers={"host": "localhost:8000"}).status_code == 200
    assert client.get("/api/scans", headers={"host": "[::1]:8000"}).status_code == 200


def test_host_name_parsing():
    assert guard.host_name("LocalHost:8000") == "localhost"
    assert guard.host_name("[::1]:8000") == "[::1]"
    assert guard.host_name("evil.com:80") == "evil.com"
    assert guard.host_name("") == ""


def test_chunked_and_oversized_writes_are_refused():
    assert client.post("/api/analyze", content=b"{}", headers={"transfer-encoding": "chunked", "content-type": "application/json"}).status_code == 411
    big = b'{"policy": "' + b"a" * 400_000 + b'"}'
    assert client.post("/api/analyze", content=big, headers={"content-type": "application/json"}).status_code == 413
    assert client.post("/api/analyze", json={"policy": POLICY}).status_code == 201


def test_only_the_newest_scans_are_kept(monkeypatch):
    monkeypatch.setenv("CLOUDDOCTOR_MAX_SCANS", "3")
    for i in range(6):
        client.post("/api/analyze", json={"policy": POLICY, "policy_name": f"p{i}"})
    names = [row["policy_name"] for row in database.list_scans()]
    assert names == ["p5", "p4", "p3"]


def test_absurdly_nested_json_is_a_validation_error_not_a_crash():
    from app.analyzer.parser import PolicyValidationError, parse_policy

    with pytest.raises(PolicyValidationError):
        parse_policy("[" * 100_000)
    response = client.post("/api/analyze", json={"policy": "[" * 100_000})
    assert response.status_code == 422
