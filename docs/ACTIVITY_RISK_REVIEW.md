# Activity-aware role risk review (review candidate)

## Decision

Use policy exposure to establish the severity floor; use observed activity,
potential escalation signals and explicitly supplied business impact to order
remediation within that floor. Activity is not permission and inactivity is not
a security control. This is read-only review, not runtime enforcement.

## Run

Install the live extra, then use authorized AWS credentials:

```sh
python -m aws_agent_identity_guard.risk_review --role-name my-agent-role \
  --region us-east-1 --days 30 --impact high
```

The opt-in command reviews one role and does not change the existing static
scanner, JSON/SARIF contracts or CLI gates. It uses existing role policy and
trust-policy collection, IAM role-last-used metadata, newly generated IAM service
last-accessed details and regional CloudTrail management-event history. Read
permissions include iam:GetRole, iam:ListRolePolicies, iam:GetRolePolicy,
iam:ListAttachedRolePolicies, iam:GetPolicy, iam:GetPolicyVersion,
iam:GenerateServiceLastAccessedDetails, iam:GetServiceLastAccessedDetails and
cloudtrail:LookupEvents. Optional concrete probes need iam:SimulatePrincipalPolicy.
No policy or role is modified; IAM report generation is an analysis job only.

## Evidence model

- ACTIVE: a matching recent observed attempt (even if denied).
- DORMANT: positive older evidence, role existed during the window, role-last-used
  metadata is present, and both bounded regional CloudTrail and IAM report
  collection completed. This means dormant in the observed scope, not globally.
- UNKNOWN: absent evidence, incomplete coverage, missing metadata or failed collection.

CloudTrail history is regional and covers management events for up to 90 days.
It does not establish data-event coverage or cross-region inactivity. IAM
last-accessed data can lag and reports attempted, not necessarily successful,
access. Match CloudTrail sessions using exact issuer ARN and immutable role ID.
Report only timestamps and coverage indicators, not raw events. Collection is
bounded at 20 pages per source and six IAM job polls. Partial positive evidence
may establish ACTIVE but missing evidence never establishes inactivity.

## Permission-layer probes

Optionally pass a JSON array of at most 20 concrete action/resource requests:

```json
[{"action":"s3:GetObject","resource":"arn:aws:s3:::example/key"}]
```

The review uses the existing bounded unconditional evaluator for identity and
collected permissions boundary, optionally caller-supplied session documents
(`session`: array of JSON strings) and SCP levels (`scp_levels`: array of arrays
of JSON policy strings, one array per hierarchy level). Within a level grants
union; applicable levels intersect; matching explicit denies take precedence in
the supported subset. Missing/unsupported context is UNKNOWN. Supplied policy
documents are not proof that they are deployed or applicable. The separate IAM
principal simulation is recorded with its own decision and details; it does not
execute the operation. No simulation or bounded decision establishes full AWS
effective authorization. Resource policies, cross-account trust, RCPs, conditional
SCPs, service-specific restrictions and actual session context require further
evidence. Findings are not suppressed based on probes.

## Ranking and release gates

Severity is immutable. Priority score = severity ordinal × 100 + potential
escalation signal × 10 + business impact ordinal × 3 + activity ordinal.
Critical stays P0 even when dormant. ACTIVE=2, UNKNOWN=1, DORMANT=0;
business impact is reviewer-supplied, unknown by default, not inferred from tags.
Escalation signals indicate potential, not verified exploitability. The score
is a transparent heuristic, not a calibrated probability or financial loss.

Exit 1 indicates high/critical static findings or incomplete policy collection.
Activity collection gaps remain visible in JSON and never downgrade severity.
Exit 0 does not establish safety. This candidate is not released. Independent
review and an authorized AWS pilot remain required.

## Verification evidence

January 2, 2027 hosted candidate: [source `5e84b63b`](https://github.com/poojakira/aws-agent-identity-guard/tree/5e84b63b070e2cf7397230ac5ea728ed9b010993), [CI run 53337241219](https://github.com/poojakira/aws-agent-identity-guard/actions/runs/53337241219). Each of Python 3.10, 3.11 and 3.12 passed 290 tests (zero failures, errors or skips). Lint, format, security audit and static-scanner performance gates passed. Tests use controlled/mocked evidence; no live AWS account validation is established.

The performance gate measures the static scanner, not cloud collection latency. The test suite exercises classification, error handling, pagination, identity matching, severity preservation and bounded policy probes. The command reviews one named role; fleet-level ranking and full deployed authorization are not validated.

AWS references:
- https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_last-accessed.html
- https://docs.aws.amazon.com/awscloudtrail/latest/userguide/view-cloudtrail-events.html
- https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_testing-policies.html
