from datetime import datetime, timedelta, timezone
from unittest.mock import Mock

import pytest

from aws_agent_identity_guard.risk_review import (
    classify_usage,
    cloudtrail_activity,
    evaluate_request,
    iam_activity,
    prioritize,
)

NOW = datetime(2027, 1, 2, tzinfo=timezone.utc)
ARN = "arn:aws:iam::123456789012:role/agent"
RESOURCE = "arn:aws:s3:::example/key"


def evidence(last=None, complete=True):
    return {"last_attempt": last, "complete": complete}


@pytest.mark.parametrize(
    ("last", "complete", "expected"),
    [
        (NOW - timedelta(days=1), False, "ACTIVE"),
        (NOW - timedelta(days=60), True, "DORMANT"),
        (NOW - timedelta(days=60), False, "UNKNOWN"),
        (None, True, "UNKNOWN"),
    ],
)
def test_usage(last, complete, expected):
    result = classify_usage(
        role_last_used=last,
        created=NOW - timedelta(days=100),
        iam=evidence(complete=complete),
        trail=evidence(),
        now=NOW,
        days=30,
    )
    assert result["state"] == expected


def test_recent_attempt_overrides_stale_role_metadata():
    result = classify_usage(
        role_last_used=NOW - timedelta(days=60),
        created=NOW - timedelta(days=100),
        iam=evidence(NOW - timedelta(days=1), False),
        trail=evidence(complete=False),
        now=NOW,
        days=30,
    )
    assert result["state"] == "ACTIVE"


def test_critical_never_downgraded():
    findings = [
        {"severity": "high", "rule_id": "AIG004"},
        {"severity": "critical", "rule_id": "AIG005"},
    ]
    dormant = prioritize(findings, {"state": "DORMANT"}, "low")
    active = prioritize(findings, {"state": "ACTIVE"}, "critical")
    assert dormant[0]["severity"] == "critical"
    assert dormant[0]["risk_review"]["priority_band"] == "P0"
    assert len(dormant) == len(findings)
    assert active[0]["risk_review"]["priority_score"] > dormant[0]["risk_review"]["priority_score"]
    assert "risk_review" not in findings[0]


def test_iam_report_paginates_and_retains_attempts():
    client = Mock()
    client.generate_service_last_accessed_details.return_value = {"JobId": "job"}
    client.get_service_last_accessed_details.side_effect = [
        {
            "JobStatus": "COMPLETED",
            "ServicesLastAccessed": [{"LastAuthenticated": NOW - timedelta(days=5)}],
            "IsTruncated": True,
            "Marker": "next",
        },
        {
            "JobStatus": "COMPLETED",
            "ServicesLastAccessed": [{"LastAuthenticated": NOW - timedelta(days=1)}],
            "IsTruncated": False,
        },
    ]
    report = iam_activity(client, ARN, NOW)
    assert report["complete"]
    assert report["last_attempt"] == (NOW - timedelta(days=1)).isoformat()


def test_iam_access_denied_is_incomplete():
    client = Mock()
    client.generate_service_last_accessed_details.side_effect = RuntimeError("denied")
    assert not iam_activity(client, ARN, NOW)["complete"]


def test_cloudtrail_matches_role_id_and_arn_not_session_name():
    import json

    client = Mock()
    role_id = "AROATEST"
    event = {
        "eventTime": (NOW - timedelta(days=1)).isoformat(),
        "userIdentity": {
            "principalId": role_id + ":session",
            "sessionContext": {"sessionIssuer": {"arn": ARN, "principalId": role_id}},
        },
        "errorCode": "AccessDenied",
    }
    wrong = {
        **event,
        "userIdentity": {
            "principalId": "AROAOTHER:session",
            "sessionContext": {"sessionIssuer": {"arn": ARN, "principalId": "AROAOTHER"}},
        },
    }
    client.lookup_events.return_value = {
        "Events": [{"CloudTrailEvent": json.dumps(row)} for row in (event, wrong)]
    }
    result = cloudtrail_activity(client, ARN, role_id, NOW - timedelta(days=30), NOW)
    assert result["complete"]
    assert result["last_attempt"] == event["eventTime"]
    assert result["last_success"] is None


def test_cloudtrail_access_denied_is_incomplete():
    client = Mock()
    client.lookup_events.side_effect = RuntimeError("denied")
    assert not cloudtrail_activity(client, ARN, "AROATEST", NOW - timedelta(days=30), NOW)[
        "complete"
    ]


def test_supplied_deny_precedence_and_simulation_not_authorization():
    import json

    iam = Mock()
    iam.simulate_principal_policy.return_value = {
        "EvaluationResults": [
            {
                "EvalActionName": "s3:GetObject",
                "EvalResourceName": RESOURCE,
                "EvalDecision": "allowed",
            }
        ]
    }
    allow = json.dumps(
        {"Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": RESOURCE}]}
    )
    deny = json.dumps(
        {"Statement": [{"Effect": "Deny", "Action": "s3:GetObject", "Resource": RESOURCE}]}
    )
    result = evaluate_request(
        iam,
        ARN,
        {"action": "s3:GetObject", "resource": RESOURCE, "scp_levels": [[deny]]},
        [allow],
        None,
        collection_complete=True,
    )
    assert result["bounded_decision"] == "EXPLICIT_DENY"
    assert result["aws_simulation"]["decision"] == "allowed"
    assert result["effective_permissions"] == "UNKNOWN"
    result = evaluate_request(
        iam,
        ARN,
        {"action": "s3:GetObject", "resource": RESOURCE},
        [allow],
        None,
        collection_complete=False,
    )
    assert result["bounded_decision"] == "UNKNOWN"
