"""Opt-in, read-only, evidence-scoped review of one live IAM role."""

from __future__ import annotations

import argparse
import json
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .policy_layers import evaluate_supplied_layers

SEVERITY = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
IMPACT = {"critical": 3, "high": 2, "medium": 1, "low": 0, "unknown": 1}
CHAIN_SIGNALS = {"AIG004", "AIG005", "AIG019", "AIG020", "AIG021", "AIG-TP001"}


def timestamp(value: Any) -> datetime | None:
    try:
        if isinstance(value, str):
            value = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if isinstance(value, datetime) and value.tzinfo is not None:
            return value.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        pass
    return None


def _latest(values: list[Any], now: datetime) -> datetime | None:
    dates = [timestamp(value) for value in values]
    return max((date for date in dates if date is not None and date <= now), default=None)


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value is not None else None


def iam_activity(iam: Any, arn: str, now: datetime) -> dict[str, Any]:
    """Read a newly generated service report, with bounded polling/pagination."""
    dates: list[Any] = []
    complete = False
    error = None
    try:
        response = iam.generate_service_last_accessed_details(Arn=arn, Granularity="SERVICE_LEVEL")
        job = response["JobId"]
        page = {}
        for _ in range(6):
            page = iam.get_service_last_accessed_details(JobId=job)
            if page.get("JobStatus") != "IN_PROGRESS":
                break
            time.sleep(1)
        for _ in range(20):
            if page.get("JobStatus") != "COMPLETED":
                error = "report_not_completed"
                break
            dates.extend(row.get("LastAuthenticated") for row in page["ServicesLastAccessed"])
            if page.get("IsTruncated") is False:
                complete = True
                break
            marker = page.get("Marker")
            if not marker:
                error = "missing_marker"
                break
            page = iam.get_service_last_accessed_details(JobId=job, Marker=marker)
        if not complete and error is None:
            error = "page_limit"
    except Exception as exc:
        error = type(exc).__name__
    return {
        "last_attempt": _iso(_latest(dates, now)),
        "complete": complete,
        "error": error,
        "scope": "IAM service-level attempted access; delayed and not proof of success",
    }


def cloudtrail_activity(
    client: Any,
    arn: str,
    role_id: str,
    start: datetime,
    now: datetime,
) -> dict[str, Any]:
    """Inspect bounded regional management-event history; never match names alone."""
    dates: list[Any] = []
    successful: list[Any] = []
    complete = False
    error = None
    token = None
    seen: set[str] = set()
    try:
        for _ in range(20):
            params: dict[str, Any] = {"StartTime": start, "EndTime": now, "MaxResults": 50}
            if token:
                params["NextToken"] = token
            page = client.lookup_events(**params)
            for row in page["Events"]:
                event = json.loads(row["CloudTrailEvent"])
                identity = event.get("userIdentity", {})
                issuer = identity.get("sessionContext", {}).get("sessionIssuer", {})
                if (
                    issuer.get("arn") != arn
                    or issuer.get("principalId") != role_id
                    or not identity.get("principalId", "").startswith(role_id + ":")
                ):
                    continue
                when = timestamp(event.get("eventTime"))
                if when is None or not start <= when <= now:
                    continue
                dates.append(when)
                if not event.get("errorCode") and not event.get("errorMessage"):
                    successful.append(when)
            token = page.get("NextToken")
            if not token:
                complete = True
                break
            if token in seen:
                error = "repeated_token"
                break
            seen.add(token)
            time.sleep(0.5)
        if not complete and error is None:
            error = "page_limit"
    except Exception as exc:
        error = type(exc).__name__
    return {
        "last_attempt": _iso(_latest(dates, now)),
        "last_success": _iso(_latest(successful, now)),
        "complete": complete,
        "error": error,
        "scope": "regional CloudTrail management-event history only",
    }


def classify_usage(
    *,
    role_last_used: Any,
    created: Any,
    iam: dict[str, Any],
    trail: dict[str, Any],
    now: datetime,
    days: int,
) -> dict[str, Any]:
    if not 1 <= days <= 90:
        raise ValueError("activity window must be 1–90 days")
    start = now - timedelta(days=days)
    last = _latest([role_last_used, iam.get("last_attempt"), trail.get("last_attempt")], now)
    creation = timestamp(created)
    if last is not None and last >= start:
        state = "ACTIVE"
    elif (
        last is not None
        and creation is not None
        and creation <= last < start
        and iam.get("complete") is True
        and trail.get("complete") is True
        and timestamp(role_last_used) is not None
        and timestamp(role_last_used) <= now
    ):
        state = "DORMANT"
    else:
        state = "UNKNOWN"
    return {
        "state": state,
        "last_observed_attempt": _iso(last),
        "window_start": _iso(start),
        "window_end": _iso(now),
        "role_last_used": _iso(timestamp(role_last_used)),
        "iam": iam,
        "cloudtrail": trail,
        "scope": "observed activity only; DORMANT does not prove global inactivity",
    }


def prioritize(
    findings: list[dict[str, Any]], usage: dict[str, Any], impact: str
) -> list[dict[str, Any]]:
    """Preserve severity and findings. Add bounded, explainable urgency signals."""
    if impact not in IMPACT:
        raise ValueError("unsupported business impact")
    activity = {"ACTIVE": 2, "UNKNOWN": 1, "DORMANT": 0}[usage["state"]]
    ranked = []
    for finding in findings:
        exposure = SEVERITY[finding["severity"]]
        chain = int(finding["rule_id"] in CHAIN_SIGNALS)
        row = {
            **finding,
            "risk_review": {
                "exposure": finding["severity"],
                "exploitability": "potential_path_signal" if chain else "unverified",
                "activity": usage["state"],
                "business_impact": impact,
                "priority_score": exposure * 100 + chain * 10 + IMPACT[impact] * 3 + activity,
                "priority_band": "P0" if exposure == 4 else f"P{max(1, 4 - exposure)}",
                "effective_permissions": "UNKNOWN",
            },
        }
        ranked.append(row)
    return sorted(ranked, key=lambda row: -row["risk_review"]["priority_score"])


def evaluate_request(
    iam: Any,
    arn: str,
    request: dict[str, Any],
    identity: list[str],
    boundary: list[str] | None,
    *,
    collection_complete: bool,
) -> dict[str, Any]:
    """Compare bounded supplied layers with AWS simulation; never authorize access."""
    action, resource = request["action"], request["resource"]
    supplied = evaluate_supplied_layers(
        action=action,
        resource=resource,
        identity=identity,
        boundary=boundary,
        session=request.get("session"),
    )
    # Each SCP hierarchy level intersects independently; policies within a level union.
    scps = request.get("scp_levels")
    scp_results = []
    if isinstance(scps, list):
        for level in scps[:16]:
            scp_results.append(
                evaluate_supplied_layers(action=action, resource=resource, identity=level)
            )
    states = [supplied["decision"], *(row["decision"] for row in scp_results)]
    if "EXPLICIT_DENY" in states:
        bounded = "EXPLICIT_DENY"
    elif (
        not collection_complete
        or "UNKNOWN" in states
        or not isinstance(scps, list)
        or len(scps) > 16
        or request.get("session") is None
    ):
        bounded = "UNKNOWN"
    elif "NO_MATCHING_GRANT" in states:
        bounded = "NO_MATCHING_GRANT"
    else:
        bounded = "GRANTED_BY_SUPPLIED_LAYERS"
    simulation: dict[str, Any] = {"decision": "UNKNOWN"}
    # Only concrete, valid inputs accepted by the offline evaluator are simulated.
    if supplied["layers"]:
        try:
            result = iam.simulate_principal_policy(
                PolicySourceArn=arn, ActionNames=[action], ResourceArns=[resource]
            )
            rows = result.get("EvaluationResults", [])
            if len(rows) == 1 and not result.get("IsTruncated"):
                row = rows[0]
                if (
                    row.get("EvalActionName", "").lower() == action.lower()
                    and row.get("EvalResourceName") == resource
                    and not row.get("MissingContextValues")
                ):
                    simulation = {
                        "decision": row.get("EvalDecision", "UNKNOWN"),
                        "organizations": row.get("OrganizationsDecisionDetail"),
                        "boundary": row.get("PermissionsBoundaryDecisionDetail"),
                    }
        except Exception as exc:
            simulation["error"] = type(exc).__name__
    return {
        "action": action,
        "resource": resource,
        "supplied_layers": supplied,
        "supplied_scp_levels": scp_results,
        "bounded_decision": bounded,
        "aws_simulation": simulation,
        "effective_permissions": "UNKNOWN",
        "limitations": (
            "Not deployed authorization; resource policies, conditional SCPs, trust, "
            "service controls and actual session context may be missing."
        ),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--role-name", required=True)
    parser.add_argument("--region", required=True)
    parser.add_argument("--days", type=int, choices=range(1, 91), default=30)
    parser.add_argument("--impact", choices=tuple(IMPACT), default="unknown")
    parser.add_argument("--requests", type=Path, help="JSON array of concrete request probes")
    args = parser.parse_args(argv)
    from .live_scanner import LiveAccountScanner, RoleSummary

    requests: list[dict[str, Any]] = []
    if args.requests:
        try:
            with args.requests.open(encoding="utf-8") as stream:
                raw = stream.read(65537)
            if len(raw) > 65536:
                raise ValueError("request file exceeds limit")
            requests = json.loads(raw)
            if not isinstance(requests, list) or len(requests) > 20:
                raise ValueError("expected at most 20 request objects")
            for request in requests:
                if not isinstance(request, dict) or not all(
                    isinstance(request.get(key), str) for key in ("action", "resource")
                ):
                    raise ValueError("invalid request object")
        except (OSError, ValueError) as exc:
            parser.error(str(exc))
    scanner = LiveAccountScanner(region=args.region, role_name_filter=args.role_name)
    iam = scanner._iam
    role = iam.get_role(RoleName=args.role_name)["Role"]
    arn = role["Arn"]
    now = datetime.now(timezone.utc)
    policies = scanner._collect_role_policies(args.role_name, arn)
    boundary_arn = role.get("PermissionsBoundary", {}).get("PermissionsBoundaryArn")
    boundary_doc = scanner._get_managed_policy_document(boundary_arn) if boundary_arn else None
    complete = not scanner._collection_errors and (not boundary_arn or boundary_doc is not None)
    findings = scanner._scan_role(
        RoleSummary(
            role_name=args.role_name,
            role_arn=arn,
            trust_policy=role.get("AssumeRolePolicyDocument", {}),
            policies=policies,
            permission_boundary_arn=boundary_arn,
        )
    )
    iam_evidence = iam_activity(iam, arn, now)
    trail_evidence = cloudtrail_activity(
        scanner._session.client("cloudtrail", region_name=args.region),
        arn,
        role["RoleId"],
        now - timedelta(days=args.days),
        now,
    )
    usage = classify_usage(
        role_last_used=role.get("RoleLastUsed", {}).get("LastUsedDate"),
        created=role.get("CreateDate"),
        iam=iam_evidence,
        trail=trail_evidence,
        now=now,
        days=args.days,
    )
    identity = [json.dumps(policy.document) for policy in policies]
    boundary = [json.dumps(boundary_doc)] if boundary_doc is not None else None
    report = {
        "role_arn": arn,
        "region": args.region,
        "policy_collection_complete": complete,
        "activity": usage,
        "findings": prioritize(findings, usage, args.impact),
        "request_probes": [
            evaluate_request(iam, arn, request, identity, boundary, collection_complete=complete)
            for request in requests
        ],
    }
    print(json.dumps(report, indent=2, default=str))
    if not complete or any(f["severity"] in {"critical", "high"} for f in findings):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
