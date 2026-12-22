"""Policy rendering and missing-context regressions."""

import json

import pytest

from aws_agent_identity_guard.remediate import generate_remediations, remediate_to_json
from aws_agent_identity_guard.scanner import Finding

ROLE = "Example-Agent.Role"
ROLE_ARN = "arn:aws:iam::123456789012:role/path/" + ROLE
TARGET = "arn:aws:iam::123456789012:role/path/Example-Execution"


def findings(*rules):
    return [
        Finding(rule_id=rule, severity="high", message="fixture", remediation="review", statement_index=0)
        for rule in rules
    ]


@pytest.mark.parametrize("rule", ["AIG004", "AIG015", "AIG006", "AIG016", "AIG017", "AIG005"])
def test_no_guessed_policy(rule):
    result = generate_remediations(findings(rule))[0]
    assert result.fixed_policy_json == {}
    assert "Manual review" in result.terraform_hcl
    assert json.loads(remediate_to_json([result]))[0]["findings_fixed"] == []


@pytest.mark.parametrize(
    ("rule", "context", "expected"),
    [
        ("AIG004", {"passrole_arn": TARGET, "target_service": "bedrock.amazonaws.com"}, TARGET),
        (
            "AIG015",
            {"model_arn": "arn:aws:bedrock:us-east-1::foundation-model/example.model-v1:0"},
            "arn:aws:bedrock:us-east-1::foundation-model/example.model-v1:0",
        ),
        (
            "AIG006",
            {
                "function_arn": "arn:aws:lambda:us-east-1:123456789012:function:example",
                "owner_tag": "example-team",
            },
            "arn:aws:lambda:us-east-1:123456789012:function:example",
        ),
    ],
)
def test_exact_policy_parity(rule, context, expected):
    item = generate_remediations(findings(rule), ROLE, ROLE_ARN, context)[0]
    policy = item.fixed_policy_json
    assert policy["Statement"][0]["Resource"] == expected
    props = next(iter(json.loads(item.cloudformation_yaml)["Resources"].values()))["Properties"]
    assert props["Roles"] == [ROLE]
    assert props["PolicyDocument"] == policy
    assignment = next(line for line in item.terraform_hcl.splitlines() if "policy = " in line)
    assert json.loads(json.loads(assignment.split("=", 1)[1].strip())) == policy
    assert f'role   = "{ROLE}"' in item.terraform_hcl


@pytest.mark.parametrize("target", [TARGET.replace("123456789012", "999999999999"), TARGET + "*"])
def test_passrole_invalid_targets(target):
    result = generate_remediations(
        findings("AIG004"),
        ROLE,
        ROLE_ARN,
        {"passrole_arn": target, "target_service": "bedrock.amazonaws.com"},
    )[0]
    assert result.fixed_policy_json == {}


def test_role_mismatch_refuses_policy():
    result = generate_remediations(
        findings("AIG004"),
        "OtherRole",
        ROLE_ARN,
        {"passrole_arn": TARGET, "target_service": "bedrock.amazonaws.com"},
    )[0]
    assert result.fixed_policy_json == {}


def test_group_does_not_claim_absent_rule():
    item = generate_remediations(findings("AIG006"))[0]
    assert item.findings_addressed == ["AIG006"]
