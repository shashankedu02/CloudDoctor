"""Multi-hop role assumption: positive and negative cases with the expected path."""

import pytest

from app.analyzer.chains import ChainInputError, analyze

ACC = "111122223333"
U = f"arn:aws:iam::{ACC}:user/alice"
R1, R2, R3 = (f"arn:aws:iam::{ACC}:role/{n}" for n in ("build", "deploy", "admin"))


def allow(action, resource="*"):
    return {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": action, "Resource": resource}]}


def trust(principal):
    return {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"AWS": principal}, "Action": "sts:AssumeRole"}]}


def principals(*items):
    return {"principals": list(items)}


def path_of(result, start):
    hit = [p for p in result["paths_to_full_admin"] if p["start"] == start]
    return [h["from"] for h in hit[0]["hops"]] + [hit[0]["reaches_full_admin"]] if hit else None


def test_three_hop_chain_to_admin():
    r = analyze(
        principals(
            {"arn": U, "policies": [allow("sts:AssumeRole", R1)]},
            {"arn": R1, "policies": [allow("sts:AssumeRole", R2)], "trust": trust(U)},
            {"arn": R2, "policies": [allow("sts:AssumeRole", R3)], "trust": trust(R1)},
            {"arn": R3, "policies": [allow("*")], "trust": trust(R2)},
        )
    )
    assert path_of(r, U) == [U, R1, R2, R3]
    assert path_of(r, R1) == [R1, R2, R3]
    assert r["full_admin_principals"] == [R3]


def test_trust_must_agree_with_the_identity_policy():
    r = analyze(
        principals(
            {"arn": U, "policies": [allow("sts:AssumeRole", "*")]},
            {"arn": R3, "policies": [allow("*")], "trust": trust(R1)},  # trusts someone else
        )
    )
    assert path_of(r, U) is None


def test_identity_policy_must_agree_with_the_trust():
    r = analyze(
        principals(
            {"arn": U, "policies": [allow("s3:GetObject")]},
            {"arn": R3, "policies": [allow("*")], "trust": trust(U)},
        )
    )
    assert path_of(r, U) is None


def test_account_root_in_trust_allows_any_principal_of_that_account_who_may_assume():
    r = analyze(
        principals(
            {"arn": U, "policies": [allow("sts:AssumeRole")]},
            {"arn": R3, "policies": [allow("*")], "trust": trust(f"arn:aws:iam::{ACC}:root")},
        )
    )
    assert path_of(r, U) == [U, R3]


def test_assume_resource_that_names_a_different_role_does_not_reach():
    r = analyze(
        principals(
            {"arn": U, "policies": [allow("sts:AssumeRole", R1)]},
            {"arn": R3, "policies": [allow("*")], "trust": trust(U)},
        )
    )
    assert path_of(r, U) is None


def test_wildcard_resource_glob_matches_role_names():
    r = analyze(
        principals(
            {"arn": U, "policies": [allow("sts:AssumeRole", f"arn:aws:iam::{ACC}:role/ad*")]},
            {"arn": R3, "policies": [allow("*")], "trust": trust(U)},
        )
    )
    assert path_of(r, U) == [U, R3]


def test_explicit_deny_and_boundary_break_the_chain():
    denied = [allow("sts:AssumeRole"), {"Version": "2012-10-17", "Statement": [{"Effect": "Deny", "Action": "sts:AssumeRole", "Resource": "*"}]}]
    assert path_of(analyze(principals({"arn": U, "policies": denied}, {"arn": R3, "policies": [allow("*")], "trust": trust(U)})), U) is None
    bounded = {"arn": U, "policies": [allow("sts:AssumeRole")], "boundary": allow("s3:*")}
    assert path_of(analyze(principals(bounded, {"arn": R3, "policies": [allow("*")], "trust": trust(U)})), U) is None


def test_a_boundary_on_the_role_removes_its_admin_status():
    r = analyze(
        principals(
            {"arn": U, "policies": [allow("sts:AssumeRole")]},
            {"arn": R3, "policies": [allow("*")], "boundary": allow("s3:*"), "trust": trust(U)},
        )
    )
    assert r["full_admin_principals"] == [] and path_of(r, U) is None


def test_cycles_terminate_and_hop_limit_is_enforced():
    roles = [f"arn:aws:iam::{ACC}:role/r{i}" for i in range(8)]
    items = [{"arn": U, "policies": [allow("sts:AssumeRole", roles[0])]}]
    for i, arn in enumerate(roles):
        nxt = roles[(i + 1) % len(roles)] if i < len(roles) - 1 else roles[0]  # last role loops back
        prev = U if i == 0 else roles[i - 1]
        items.append({"arn": arn, "policies": [allow("sts:AssumeRole", nxt)] if i < len(roles) - 1 else [allow("*")], "trust": trust(prev)})
    r = analyze(principals(*items))
    assert path_of(r, U) is None  # admin is 8 hops away, the limit is 5
    assert r["max_hops"] == 5


def test_bad_input_is_a_clear_error():
    for bad in ({}, {"principals": []}, {"principals": [{"arn": "nope"}]}, {"principals": [{"arn": U}, {"arn": U}]}):
        with pytest.raises(ChainInputError):
            analyze(bad)
