"""Product workflow regression: review a risky agent policy, fix it, rerun, compare.

Pins the before/after example documented in docs/PRODUCT.md and the known
static-analysis limitation around explicit Deny, so the product documentation
cannot drift from actual scanner behavior.
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

from aws_agent_identity_guard import scan_policy_document

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


def _scan(name: str):
    return scan_policy_document(json.loads((EXAMPLES / name).read_text()))


def _severities(findings) -> Counter:
    return Counter(f.to_dict()["severity"] for f in findings)


def test_risky_example_reports_documented_findings():
    findings = _scan("overprivileged_agent_bad.json")
    assert len(findings) == 17
    assert _severities(findings) == Counter({"critical": 7, "high": 7, "medium": 3})
    assert {"AIG002", "AIG004", "AIG005", "AIG011"} <= {f.to_dict()["rule_id"] for f in findings}
    # Statement-level findings point at statement 0. The kill-chain finding
    # (AIG019) combines actions across Allow statements, so it has no index.
    by_index = {f.to_dict()["rule_id"]: f.to_dict()["statement_index"] for f in findings}
    assert by_index.pop("AIG019") is None
    assert set(by_index.values()) == {0}


def test_remediated_example_has_no_findings():
    assert _scan("overprivileged_agent_remediated.json") == []


def test_explicit_deny_is_not_evaluated_statically():
    """Known limitation: an Allow later overridden by an explicit Deny is still reported.

    The scanner reviews each Allow statement; it does not compute effective
    permissions. If this test starts failing, update the limitation in
    docs/PRODUCT.md and README.md before changing it.
    """
    document = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": "iam:PassRole",
                "Resource": "arn:aws:iam::111122223333:role/agent-*",
            },
            {"Effect": "Deny", "Action": "iam:*", "Resource": "*"},
        ],
    }
    rule_ids = {f.to_dict()["rule_id"] for f in scan_policy_document(document)}
    assert {"AIG004", "AIG005"} <= rule_ids


def test_static_dashboard_matches_wildcard_fixture():
    import re

    page = (EXAMPLES.parent / "dashboard" / "index.html").read_text(encoding="utf-8")
    labels = re.findall(r'data-rule="(AIG[0-9]+)" data-severity="([a-z]+)"', page)
    actual = _scan("agent_policy_wildcard.json")
    assert len(actual) == 7
    assert _severities(actual) == Counter({"critical": 3, "high": 3, "medium": 1})
    assert Counter(labels) == Counter((finding.rule_id, finding.severity) for finding in actual)
    assert "new Date(" not in page


def test_iam_runtime_actions_require_scoping():
    for action in [
        "sagemaker:InvokeEndpoint",
        "sagemaker:InvokeEndpointAsync",
        "bedrock:InvokeAgent",
        "bedrock:Retrieve",
        "bedrock:RetrieveAndGenerate",
    ]:
        statement = {"Effect": "Allow", "Action": action, "Resource": "*"}
        findings = scan_policy_document({"Statement": [statement]})
        assert any(f.rule_id == "AIG006" for f in findings), action
