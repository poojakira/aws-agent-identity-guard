"""Deterministic, review-only IAM remediation proposals.

One policy object is the source of all rendered formats. Proposals never
establish effective permissions or claim that a finding has been fixed.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .scanner import Finding


@dataclass
class Remediation:
    """A review candidate, not an applied infrastructure change."""

    resource_name: str
    resource_arn: str | None
    findings_addressed: list[str]
    terraform_hcl: str
    cloudformation_yaml: str
    fixed_policy_json: dict[str, Any]
    explanation: str


_ROLE_NAME = re.compile(r"[A-Za-z0-9_+=,.@-]{1,64}")
_ROLE_ARN = re.compile(r"arn:aws(?:-cn|-us-gov)?:iam::[0-9]{12}:role/[A-Za-z0-9_+=,.@/-]+")
_MODEL_ARN = re.compile(
    r"arn:aws(?:-cn|-us-gov)?:bedrock:[a-z0-9-]+::foundation-model/[A-Za-z0-9_.:-]+"
)
_FUNCTION_ARN = re.compile(
    r"arn:aws(?:-cn|-us-gov)?:lambda:[a-z0-9-]+:[0-9]{12}:function:[A-Za-z0-9_-]+"
    r"(?::[A-Za-z0-9_-]+)?"
)
_SERVICE = re.compile(r"[a-z0-9.-]+\.amazonaws\.com(?:\.cn)?")
_TAG = re.compile(r"[A-Za-z0-9_.:/=+@-]{1,256}")
_BOUNDARY_RULES = {"AIG005", "AIG008", "AIG009", "AIG010", "AIG011"}


def _matches(pattern: re.Pattern[str], value: str | None) -> bool:
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _hcl_string(value: str) -> str:
    # Quoting JSON alone is insufficient for HCL template syntax.
    return json.dumps(value.replace("${", "$${").replace("%{", "%%{"), ensure_ascii=True)


def _render_policy(
    role: str, rule: str, policy: dict[str, Any]
) -> tuple[str, str]:
    """Render equivalent inline policies; no existing role is created."""
    suffix = hashlib.sha256(f"{role}:{rule}".encode()).hexdigest()[:16]
    label = f"candidate_{suffix}"
    policy_name = f"aig-review-{suffix}"
    encoded = json.dumps(policy, sort_keys=True, separators=(",", ":"))
    hcl = "\n".join(
        [
            "# REVIEW ONLY: reconcile existing grants before applying.",
            f'resource "aws_iam_role_policy" "{label}" {{',
            f"  name   = {_hcl_string(policy_name)}",
            f"  role   = {_hcl_string(role)}",
            f"  policy = {_hcl_string(encoded)}",
            "}",
        ]
    )
    # JSON is valid YAML 1.2 and retains every nested condition/value.
    cfn = json.dumps(
        {
            "Resources": {
                f"Candidate{suffix}": {
                    "Type": "AWS::IAM::Policy",
                    "Properties": {
                        "PolicyName": policy_name,
                        "Roles": [role],
                        "PolicyDocument": policy,
                    },
                }
            }
        },
        indent=2,
        sort_keys=True,
    )
    return hcl, cfn


def generate_remediations(
    findings: list[Finding],
    resource_name: str = "agent-role",
    resource_arn: str | None = None,
    context: dict[str, str] | None = None,
) -> list[Remediation]:
    """Return review candidates using explicitly supplied deployment context.

    A confirmed role ARN plus exact target resources are required to render
    policy code. No defaults are inferred from a role name, filename or model.
    Session tagging and permission boundaries require multi-policy review.
    """
    ctx = context or {}
    rules = {f.rule_id for f in findings}
    role_confirmed = (
        _matches(_ROLE_NAME, resource_name)
        and _matches(_ROLE_ARN, resource_arn)
        and resource_arn is not None
        and resource_arn.rsplit("/", 1)[-1] == resource_name
    )
    remediations: list[Remediation] = []

    def add(
        ids: list[str], explanation: str, statement: dict[str, Any] | None = None
    ) -> None:
        if statement is not None and role_confirmed:
            policy: dict[str, Any] = {"Version": "2012-10-17", "Statement": [statement]}
            hcl, cfn = _render_policy(resource_name, ids[0], policy)
        else:
            policy = {}
            hcl = "# Manual review required; no deployable policy generated."
            cfn = hcl
            if statement is not None:
                explanation += " Supply the verified source role name and exact role ARN."
        remediations.append(
            Remediation(
                resource_name=resource_name,
                resource_arn=resource_arn,
                findings_addressed=ids,
                terraform_hcl=hcl,
                cloudformation_yaml=cfn,
                fixed_policy_json=policy,
                explanation=(
                    explanation
                    + " Review all existing identity, trust, resource and boundary policies. "
                    "Validate required and denied actions before deployment; no finding is "
                    "considered fixed by this proposal."
                ),
            )
        )

    if "AIG004" in rules:
        target, service = ctx.get("passrole_arn"), ctx.get("target_service")
        # PassRole is scoped to the same AWS account and partition.
        same_account = (
            isinstance(target, str)
            and resource_arn is not None
            and target.split(":")[:5] == resource_arn.split(":")[:5]
        )
        if _matches(_ROLE_ARN, target) and _matches(_SERVICE, service) and same_account:
            add(
                ["AIG004"],
                "Candidate PassRole allow statement for the exact role and service.",
                {
                    "Sid": "PassRoleScopedToService",
                    "Effect": "Allow",
                    "Action": "iam:PassRole",
                    "Resource": target,
                    "Condition": {"StringEquals": {"iam:PassedToService": service}},
                },
            )
        else:
            add(
                ["AIG004"],
                "Supply passrole_arn for the same account and partition, and target_service.",
            )

    if "AIG015" in rules:
        model = ctx.get("model_arn")
        if _matches(_MODEL_ARN, model):
            add(
                ["AIG015"],
                "Candidate invocation allow statement for the exact foundation model ARN.",
                {
                    "Sid": "InvokeSpecificModel",
                    "Effect": "Allow",
                    "Action": ["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream"],
                    "Resource": model,
                },
            )
        else:
            add(["AIG015"], "Supply an exact regional foundation model ARN as model_arn.")

    lambda_rules = sorted(rules & {"AIG006", "AIG016"})
    if lambda_rules:
        function, owner = ctx.get("function_arn"), ctx.get("owner_tag")
        if _matches(_FUNCTION_ARN, function) and _matches(_TAG, owner):
            add(
                lambda_rules,
                "Candidate invocation statement for the exact function and principal tag; "
                "a principal tag alone does not establish tenant isolation.",
                {
                    "Sid": "InvokeApprovedToolFunction",
                    "Effect": "Allow",
                    "Action": "lambda:InvokeFunction",
                    "Resource": function,
                    "Condition": {"StringEquals": {"aws:PrincipalTag/agent-owner": owner}},
                },
            )
        else:
            add(lambda_rules, "Supply exact function_arn and owner_tag; no wildcard defaults.")

    if "AIG017" in rules:
        add(
            ["AIG017"],
            "Review source and target role trust policies, sts:TagSession, mandatory tag "
            "keys, permitted values and transitive-tag controls together.",
        )

    boundary_rules = sorted(rules & _BOUNDARY_RULES)
    if boundary_rules:
        add(
            boundary_rules,
            "Design a permission boundary from approved workload actions and resources. "
            "Review resource policy grants, session principals and required availability; "
            "a generic allowlist or deny list cannot establish least privilege.",
        )
    return remediations


def remediate_to_json(remediations: list[Remediation]) -> str:
    """Serialize review candidates without claiming operational remediation."""
    return json.dumps(
        [
            {
                "resource": r.resource_name,
                "resource_arn": r.resource_arn,
                "findings_fixed": [],
                "findings_addressed": r.findings_addressed,
                "status": "review_required",
                "explanation": r.explanation,
                "terraform": r.terraform_hcl,
                "cloudformation": r.cloudformation_yaml,
                "policy_json": r.fixed_policy_json,
            }
            for r in remediations
        ],
        indent=2,
    )
