"""Mocked OIDC exchange and a separate third-party AssumeRole trust example.

The example checks a local tenant label before requesting temporary credentials.
That check is application logic. It cannot establish an AWS authorization decision.
Only the test suite and _demo wrap the exchange in moto.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from datetime import datetime

try:  # boto3 is optional at import time so this file can be inspected offline.
    import boto3
    from botocore.exceptions import ClientError
except Exception:  # pragma: no cover - only hit if boto3 missing
    boto3 = None  # type: ignore[assignment]
    ClientError = Exception  # type: ignore[assignment,misc]


# ---------------------------------------------------------------------------
# Result / error types
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class ScopedCredentials:
    """Short-lived credentials returned from STS AssumeRoleWithWebIdentity."""

    access_key_id: str
    secret_access_key: str
    session_token: str
    expiration: datetime
    assumed_role_arn: str

    @property
    def is_short_lived(self) -> bool:
        """True if these creds carry a session token (i.e. are temporary)."""
        return bool(self.session_token)


class ConfusedDeputyError(PermissionError):
    """The local tenant check or STS rejected this request."""


def build_third_party_trust_policy(principal_arn: str, external_id: str) -> dict[str, Any]:
    """Illustrate ExternalId on the separate AssumeRole operation."""
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": principal_arn},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"sts:ExternalId": external_id}},
            }
        ],
    }


def build_web_identity_trust_policy(
    oidc_provider_arn: str,
    oidc_audience: str,
    allowed_subject: str,
) -> dict[str, Any]:
    """Pin the OIDC provider, audience and subject in a web identity trust policy."""
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Federated": oidc_provider_arn},
                "Action": "sts:AssumeRoleWithWebIdentity",
                "Condition": {
                    "StringEquals": {
                        f"{_provider_host(oidc_provider_arn)}:aud": oidc_audience,
                        f"{_provider_host(oidc_provider_arn)}:sub": allowed_subject,
                    }
                },
            }
        ],
    }


def _provider_host(oidc_provider_arn: str) -> str:
    """Extract the provider host used to key OIDC token claims in conditions.

    e.g. arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com
         -> token.actions.githubusercontent.com
    """
    return oidc_provider_arn.split("oidc-provider/", 1)[-1]


# ---------------------------------------------------------------------------
# The delegated-credential exchange
# ---------------------------------------------------------------------------
def assume_role_for_agent(
    *,
    role_arn: str,
    web_identity_token: str,
    session_name: str,
    duration_seconds: int = 900,
    provided_external_id: str | None = None,
    expected_external_id: str,
    sts_client: Any | None = None,
) -> ScopedCredentials:
    """Apply a local tenant check, then request a temporary web identity session.

    The two external ID arguments are local labels only. AWS web identity
    federation does not accept ExternalId. The caller must supply trusted
    configuration for the expected tenant label.
    """
    if not provided_external_id or provided_external_id != expected_external_id:
        raise ConfusedDeputyError("AccessDenied: local tenant check failed before STS.")

    if boto3 is None and sts_client is None:  # pragma: no cover
        raise RuntimeError("boto3 not available and no sts_client injected")

    client = sts_client or boto3.client("sts", region_name="us-east-1")

    kwargs: dict[str, Any] = {
        "RoleArn": role_arn,
        "RoleSessionName": session_name,
        "WebIdentityToken": web_identity_token,
        "DurationSeconds": duration_seconds,
    }

    try:
        resp = client.assume_role_with_web_identity(**kwargs)
    except ClientError as exc:  # pragma: no cover - surfaced in real AWS
        code = exc.response.get("Error", {}).get("Code", "")
        if code in ("AccessDenied", "AccessDeniedException"):
            raise ConfusedDeputyError(f"AccessDenied from STS: {exc}") from exc
        raise

    creds = resp["Credentials"]
    assumed = resp.get("AssumedRoleUser", {}).get("Arn", role_arn)
    return ScopedCredentials(
        access_key_id=creds["AccessKeyId"],
        secret_access_key=creds["SecretAccessKey"],
        session_token=creds["SessionToken"],
        expiration=creds["Expiration"],
        assumed_role_arn=assumed,
    )


# ---------------------------------------------------------------------------
# The ANTI-PATTERN for contrast (do NOT do this in an agent)
# ---------------------------------------------------------------------------
def static_key_antipattern() -> dict[str, str]:
    """Illustrative ONLY. Long-lived static keys are what we want to avoid.

    Returns placeholder/fake values — never real credentials. The whole point
    of the delegated-credentials pattern above is to eliminate this.
    """
    return {
        # NOT REAL — obviously fake placeholders for teaching contrast.
        "aws_access_key_id": "AKIA_FAKE_STATIC_DO_NOT_USE",
        "aws_secret_access_key": "fake/secret/never/expires/rotate/me",
        "note": "Long-lived, no expiry, high blast radius. This is the bad path.",
    }


# ---------------------------------------------------------------------------
# Manual runnable demo (requires moto; harmless if run without it)
# ---------------------------------------------------------------------------
def _demo() -> None:  # pragma: no cover - convenience entrypoint
    """Run a self-contained MOCKED demo. Requires `moto` + `boto3`.

    This function starts moto's mock so NO real AWS is touched.
    """
    from moto import mock_aws

    oidc_provider = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"
    role_arn = "arn:aws:iam::123456789012:role/agent-delegated-role"
    external_id = "agent-tenant-7f3a-external-id"

    trust = build_web_identity_trust_policy(
        oidc_provider_arn=oidc_provider,
        oidc_audience="sts.amazonaws.com",
        allowed_subject="repo:poojakira/aws-agent-identity-guard:ref:refs/heads/main",
    )
    print("Trust policy the agent role would carry (MOCKED demo):")
    print(json.dumps(trust, indent=2))

    with mock_aws():
        # Correct ExternalId -> short-lived creds
        creds = assume_role_for_agent(
            role_arn=role_arn,
            web_identity_token="mock.oidc.jwt.token",
            session_name="agent-session",
            duration_seconds=900,
            provided_external_id=external_id,
            expected_external_id=external_id,
        )
        print("\n[OK] Received SHORT-LIVED scoped creds (MOCKED, not real AWS):")
        print(f"     Expiration  : {creds.expiration.isoformat()}")
        print(f"     short_lived : {creds.is_short_lived}")

        # Wrong local tenant label -> rejected before STS
        try:
            assume_role_for_agent(
                role_arn=role_arn,
                web_identity_token="mock.oidc.jwt.token",
                session_name="agent-session",
                duration_seconds=900,
                provided_external_id="attacker-guessed-id",
                expected_external_id=external_id,
            )
        except ConfusedDeputyError as e:
            print(f"\n[BLOCKED] Local tenant check rejected request: {e}")


if __name__ == "__main__":  # pragma: no cover
    _demo()
