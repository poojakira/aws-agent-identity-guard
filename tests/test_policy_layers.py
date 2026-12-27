"""Exercise real decisions, unsupported syntax and policy-layer intersections."""

import json

import pytest

from aws_agent_identity_guard.policy_layers import evaluate_supplied_layers

RESOURCE = "arn:aws:s3:::example-bucket/object"
ACTION = "s3:GetObject"


def doc(*statements):
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


def statement(effect="Allow", action="s3:*", resource="*", **extra):
    return {"Effect": effect, "Action": action, "Resource": resource, **extra}


def evaluate(identity, **kwargs):
    return evaluate_supplied_layers(action=ACTION, resource=RESOURCE, identity=identity, **kwargs)


def test_grants_are_not_effective_permissions():
    result = evaluate([doc(statement())])
    assert result["decision"] == "GRANTED_BY_SUPPLIED_LAYERS"
    assert result["effective_permissions"] == "UNKNOWN"
    assert result["layers"]["boundary"] == "NOT_SUPPLIED"


def test_explicit_deny_wins_across_documents():
    assert evaluate([doc(statement()), doc(statement("Deny"))])["decision"] == "EXPLICIT_DENY"


def test_intersection_boundary_and_session():
    identity = [doc(statement())]
    assert (
        evaluate(identity, boundary=[doc(statement(action="ec2:*"))])["decision"]
        == "NO_MATCHING_GRANT"
    )
    assert evaluate(identity, session=[doc(statement("Deny"))])["decision"] == "EXPLICIT_DENY"


def test_action_case_insensitive_resource_case_sensitive():
    assert (
        evaluate([doc(statement(action="S3:GETOBJECT"))])["decision"]
        == "GRANTED_BY_SUPPLIED_LAYERS"
    )
    assert (
        evaluate([doc(statement(resource=RESOURCE.replace("object", "OBJECT")))])["decision"]
        == "NO_MATCHING_GRANT"
    )


@pytest.mark.parametrize(
    "raw",
    [
        doc(statement(Condition={"Bool": {"aws:SecureTransport": "true"}})),
        doc(statement(resource="arn:aws:s3:::*/*")),
        doc(statement(resource="arn:aws:s3:::bucket/\u0024{aws:username}")),
        doc({"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}),
        '{"Statement":{"Effect":"Allow","Effect":"Deny","Action":"*","Resource":"*"}}',
        '{"Statement":[]}',
        "{",
    ],
)
def test_unsupported_or_ambiguous_is_unknown(raw):
    assert evaluate([doc(statement()), raw])["decision"] == "UNKNOWN"


def test_explicit_deny_remains_decisive_with_unsupported_statement():
    assert (
        evaluate([doc(statement("Deny"), statement(Condition={"Unsupported": {}}))])["decision"]
        == "EXPLICIT_DENY"
    )


def test_invalid_request_does_not_grant():
    result = evaluate_supplied_layers(action="s3:*", resource=RESOURCE, identity=[doc(statement())])
    assert result["decision"] == "UNKNOWN"


@pytest.mark.parametrize(
    "unsupported",
    [
        {"NotResource": "*"},
        {"Principal": "*"},
        {"NotPrincipal": {"AWS": "*"}},
        {"Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-example"}}},
        {"Action": [ACTION, "invalid"]},
        {"Action": [ACTION, "s3: GetObject"]},
        {"Resource": [RESOURCE, "not an ARN"]},
        {"Resource": [RESOURCE, "arn:aws:s3:::bucket/\u0024{aws:username}"]},
    ],
)
def test_incomplete_or_unsupported_statement_cannot_expand_access(unsupported):
    policy = doc(statement(), {**statement(), **unsupported})
    assert evaluate([policy])["decision"] == "UNKNOWN"


def test_unresolved_resource_is_never_authorized_by_wildcard():
    result = evaluate_supplied_layers(
        action=ACTION, resource="invalid request", identity=[doc(statement())]
    )
    assert result["decision"] == "UNKNOWN"


def test_static_risk_and_subset_deny_are_both_visible():
    from aws_agent_identity_guard import scan_policy_document

    raw = doc(
        statement(action="iam:PassRole", resource="arn:aws:iam::111122223333:role/agent-*"),
        statement("Deny", action="iam:*"),
    )
    assert {"AIG004", "AIG005"} <= {f.rule_id for f in scan_policy_document(json.loads(raw))}
    result = evaluate_supplied_layers(
        action="iam:PassRole", resource="arn:aws:iam::111122223333:role/agent-a", identity=[raw]
    )
    assert result["decision"] == "EXPLICIT_DENY"
    assert result["effective_permissions"] == "UNKNOWN"
