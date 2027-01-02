> **READ THIS LICENSE BEFORE USING THIS REPOSITORY.** Owner-controlled new releases are subject to the [proprietary All Rights Reserved LICENSE](LICENSE): copying, modification, and redistribution require written authorization except where law or GitHub's Terms allow. Previously granted MIT rights remain valid for versions covered by that license; see the [historical license](docs/license-history/LICENSE-BEFORE-2026-10-13.txt). Third-party rights remain unaffected.

# AWS Agent Identity Guard

**Find risky permissions in an AWS agent role before deployment.**

An agent inherits the consequences of its workload identity. AWS Agent Identity Guard analyzes supplied IAM policy JSON to identify overbroad grants, privilege-management actions, trust-policy weaknesses and audit-tampering signals. The default local-file scanner has no AWS network calls or runtime dependencies; an optional boto3-based mode reads live IAM role metadata.

**Product brief:** [docs/PRODUCT.md](docs/PRODUCT.md) covers who it is for, a verified before/after review (17 findings to 0), the explicit-Deny limitation and the roadmap. Status: independent product, release assessment PARTIAL.

[Architecture](#system-architecture) · [Quick start](#quick-start) · [Verification](#verification) · [Documentation](#documentation) · [License](LICENSE)

Maintainer: [Pooja Kiran](https://github.com/poojakira) · [Engineering portfolio](https://poojakira.github.io/Pooja_Kiran_Portfolio_Website/)

Static lint still reports a risky Allow when another statement denies it.
For a concrete action and resource ARN, the [offline policy-layer evaluator](docs/BOUNDED_POLICY_EVALUATION.md) separately checks supplied unconditional identity, boundary and session policies. Explicit Deny wins. Conditions, trust and resource policies, SCPs and cross-account context require separate review. Effective permissions remain UNKNOWN.

[Why prioritize finding accuracy over rule count?](docs/PRODUCT.md#investment-decision)

## Design principles

| Layer | Responsibility |
| --- | --- |
| Input | Pass identity documents to the CLI or trust documents to the trust scanner. Supply boundary documents separately to the offline evaluator. |
| Static analysis | Apply 24 static checks; one additional check requires live role context. |
| Review evidence | Report rule, severity, affected statement and remediation. |
| Integration | Export text, JSON or SARIF 2.1.0 to developer and CI workflows. |
| Decision | Return explicit exit codes for findings or invalid inputs. |

## System architecture

```text
Policy JSON / authorized live IAM metadata
        |
        v
Bounded JSON parsing and validation
        |
        v
24 static checks + 1 additional live-context check
        |
        v
Statement-level findings and remediation
        |
        v
Text / JSON / SARIF 2.1.0 -> CI or human review
```

The static scanner produces findings; the CI or integrating application determines whether to block deployment.

## Quick start

### Install

```bash
git clone https://github.com/poojakira/aws-agent-identity-guard.git
cd aws-agent-identity-guard
python -m pip install -e .
```

### Usage

```bash
aws-agent-identity-guard examples/overprivileged_agent_bad.json
# Expect exit 1. Review the findings before running the second example.
aws-agent-identity-guard examples/overprivileged_agent_remediated.json
```

The risky fixture produces seven critical, seven high and three medium findings. The revised example removes unnecessary administration privileges and scopes data access. Zero findings on the second file means no rule matched. Check the deployed role, trust policy and account controls before approving access.

Exit code `1` means at least one high or critical finding was detected. Whether that blocks deployment is controlled by your CI policy.

#### Output Formats

```bash
# Human-readable (default)
aws-agent-identity-guard policy.json

# JSON for programmatic consumption
aws-agent-identity-guard policy.json --format json

# SARIF for GitHub Advanced Security
aws-agent-identity-guard policy.json --format sarif --output results.sarif
```

### Exit Codes

| Code | Meaning |
|------|---------|
| 0 | No critical or high findings found by these rules |
| 1 | Critical or high findings found |
| 2 | Invalid input or CLI error |

## Engineering reference

### What It Catches: 25 rules

21 identity rules apply to the file CLI and three trust rules are available through `scan_trust_policy`. AIG-PB001 additionally runs in `--live-scan` mode (it needs role metadata from the AWS API). All 25 rule IDs are emitted by the code and covered by tests.

| Rule | Severity | Pattern |
|------|----------|---------|
| AIG001 | HIGH / CRITICAL | NotAction/NotResource in agent policies (escalates to CRITICAL for `NotAction`+`Allow`, a wildcard-equivalent grant) |
| AIG002 | CRITICAL | Wildcard service prefix (`bedrock:*`, `s3:*`), including the `NotAction`+`Allow` complement |
| AIG003 | HIGH | `Resource: "*"` - unbounded blast radius |
| AIG004 | CRITICAL | `iam:PassRole` without `iam:PassedToService` condition (also evaluated on the `NotAction`+`Allow` complement) |
| AIG005 | CRITICAL | Privilege-management / escalation actions (iam:*, policy modification, `CreateAccessKey`, `Create`/`UpdateLoginProfile`, `Put`/`AttachGroupPolicy`) |
| AIG006 | HIGH | Tool execution (Lambda, SSM, ECS, Bedrock) without resource scoping |
| AIG007 | MEDIUM | Sensitive data access without ABAC tags |
| AIG008 | CRITICAL | Bedrock control-plane, agent can modify itself |
| AIG009 | HIGH | SageMaker control-plane in a runtime role |
| AIG010 | HIGH | Network egress modification (ENI, security groups) |
| AIG011 | CRITICAL | Audit trail tampering (CloudTrail, GuardDuty, Config) |
| AIG012 | MEDIUM | Excessive action breadth (>15 actions per statement) |
| AIG013 | MEDIUM | `Resource: "*"` with zero Condition keys |
| AIG014 | HIGH | S3 write/delete without key-prefix scoping |
| AIG015 | MEDIUM | Bedrock InvokeModel without model-ID scoping |
| AIG016 | HIGH | Lambda invoke without function-name scoping |
| AIG017 | HIGH | `sts:AssumeRole` without session tag requirements |
| AIG018 | HIGH | Database full-table access without row-level conditions |
| AIG019 | CRITICAL | Credential-access and identity-pivot actions in Allow statements; effective permissions require review |
| AIG020 | HIGH | Credential-access and instance-identity discovery actions; does not prove IMDS reachability |
| AIG021 | CRITICAL | All three action categories appear; does not prove an executable chain |
| AIG-TP001 | CRITICAL / HIGH | Wildcard principal (`*`); severity is lower when a Condition block exists because static analysis cannot prove its sufficiency |
| AIG-TP002 | MEDIUM | AWS-principal trust without `sts:ExternalId`; advisory for third-party/shared-service delegation, not a universal cross-account requirement |
| AIG-TP003 | MEDIUM | AWS service-principal trust without `aws:SourceArn` / `aws:SourceAccount` / `aws:SourceOrg*` scoping where supported |
| AIG-PB001 | MEDIUM | Role with critical findings but no permission boundary (emitted only in `--live-scan` mode, where role metadata is available) |

### CI Integration

```yaml
- run: pip install aws-agent-identity-guard
- run: aws-agent-identity-guard deploy/agent-role-policy.json --format sarif --output results.sarif
- uses: github/codeql-action/upload-sarif@v3
  if: ${{ !cancelled() && hashFiles('results.sarif') != '' }}
  with:
    sarif_file: results.sarif
```

Findings can appear inline on pull requests through GitHub Code Scanning. Critical or high findings return exit code `1`, so a workflow can use the result as a merge gate.

Full workflow example:

```yaml
name: Agent IAM Lint
on: [pull_request]
jobs:
  lint:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: '3.12'
      - run: pip install aws-agent-identity-guard
      - run: aws-agent-identity-guard deploy/agent-role-policy.json --format sarif --output results.sarif
      - uses: github/codeql-action/upload-sarif@v3
        if: ${{ !cancelled() && hashFiles('results.sarif') != '' }}
        with:
          sarif_file: results.sarif
```

### Live Account Scanning

Scan roles in a running AWS account (requires `boto3`):

```bash
pip install 'aws-agent-identity-guard[live]'

# Scan all roles
aws-agent-identity-guard --live-scan --format json

# Scan a specific agent role
aws-agent-identity-guard --live-scan --role-name my-bedrock-agent-role

# SARIF output
aws-agent-identity-guard --live-scan --format sarif --output scan.sarif
```

### Failure Semantics

This tool is a static linter. It reads a file, analyzes it, and exits. There is no persistent process, no daemon, no network listener, and no fail-open/fail-closed runtime behavior.

| Exit Code | Meaning | When It Happens |
|-----------|---------|-----------------|
| **0** | Clean scan | No critical or high-severity findings were detected. The policy may still have medium/low findings. |
| **1** | Findings detected | At least one critical or high-severity finding exists. In `--enforce` mode with `--live-scan`, also returned when the scan was incomplete or encountered errors. |
| **2** | Input/CLI error | The input file does not exist, is not valid JSON, is not a JSON object, cannot be decoded as UTF-8, or the CLI was invoked with invalid arguments. The tool prints a diagnostic message to stderr/stdout and exits immediately. |

**Design rationale:** Exit code 2 signals "the tool could not do its job" — the input was unusable. Exit code 1 signals "the tool did its job and found problems." CI pipelines should treat exit 2 as an infrastructure failure (fix the input), and exit 1 as a policy gate (fix the policy or accept the risk).

**No fail-closed behavior:** Because this is not a runtime gatekeeper, there is no concept of "fail closed." If the tool cannot parse the input, it exits 2 and produces no findings — it does not block or allow anything. Whether a CI pipeline treats exit 2 as a blocking failure is a pipeline-configuration decision, not a tool decision.

### Companion demo: delegated short-lived credentials (mocked)

An additive, illustrative demo lives under [`examples/delegated_credentials/`](examples/delegated_credentials/README.md). It shows an agent exchanging an OIDC/workload-identity token for **short-lived, scoped credentials** via STS `AssumeRoleWithWebIdentity`, with audience and subject restrictions in the example trust policy. A separate third-party `AssumeRole` example illustrates the external ID condition.

This demo is **mocked with [moto](https://github.com/getmoto/moto) (`@mock_aws`) — it does not call live AWS.** It is illustrative only and does not change the fact that the core tool is a static IAM linter. Mock responses demonstrate expiry. They cannot establish deployed AWS authorization. See [`examples/delegated_credentials/README.md`](examples/delegated_credentials/README.md) for details.

### Additional Documentation

- [INCIDENT_RUNBOOK.md](INCIDENT_RUNBOOK.md) - incident response for false positives and escalation patterns
- [docs/PERFORMANCE_BASELINE.md](docs/PERFORMANCE_BASELINE.md) - scan performance baselines and regression gates
- [benchmarks/perf_gate.py](benchmarks/perf_gate.py) - CI performance gate (p95 < 10ms, >1000 policies/sec)

## Verification

### December 1 hosted main-branch snapshot

**247 collected, 244 passed, 3 skipped, 0 failures/errors** on hosted Python 3.12 at [source `a99248bdd082`](https://github.com/poojakira/aws-agent-identity-guard/tree/a99248bdd082c833ff1d216958392cfef1890738), [CI run 46725789751](https://github.com/poojakira/aws-agent-identity-guard/actions/runs/46725789751) and [test job 142923382287](https://github.com/poojakira/aws-agent-identity-guard/actions/runs/46725789751/job/142923382287). This result is for the December 1 main-branch source, not the 272-pass November candidate. The November local candidate and its PARTIAL release assessment remain distinct; passing CI does not establish production readiness or field effectiveness.

### November 18 reviewed candidate

**Reviewed local candidate (not default branch): 272 passed, 3 skipped, 77.15% statement coverage; release decision PARTIAL.** Source: [`abe1c0a1e595`](https://github.com/poojakira/aws-agent-identity-guard/tree/abe1c0a1e5953b18eae762a5c41f400ff677adb2) · [assessment](https://github.com/poojakira/aws-agent-identity-guard/blob/a396433a4070a0ddc68aa83f9b1093e87fc3224f/release-evidence/RELEASE_ASSESSMENT.md) · [manifest](https://github.com/poojakira/aws-agent-identity-guard/blob/a396433a4070a0ddc68aa83f9b1093e87fc3224f/release-evidence/manifest.json) · [review #75](https://github.com/poojakira/aws-agent-identity-guard/pull/75).

The reviewed candidate is separate from the default-branch snapshot. The evidence establishes the specific tested behavior, not production scale or field effectiveness.

## Integration boundaries

This is a static linter, not a runtime enforcement service or an AWS effective-permissions evaluator. Static findings are review signals; full Deny/SCP/boundary/session/resource-policy interaction and exploitability are not established. Live mode requires authorized AWS access. The three November candidate skips concern the absent legacy TestRulesModule API, not AWS credentials.

## Documentation

[Threat model](THREAT_MODEL.md) · [Runbook](RUNBOOK.md) · [Product validation](PRODUCT_VALIDATION.md) · [Verified metrics](VERIFIED_METRICS.md) · [Production considerations](PRODUCTION.md)

- [Complete historical README at the original commit](https://github.com/poojakira/aws-agent-identity-guard/blob/97a83dade38a38fab8e80c93a257a2c4f6cc8f21/README.md) — earlier test snapshots, audit history, integration examples and maintenance notes.
- [Reviewed-candidate evidence graphic](poster/reviewed-candidate-evidence.svg) — archived visual evidence, not a current-branch measurement.
- [Security policy](SECURITY.md) · [Contribution guidance](CONTRIBUTING.md)

## Security and credentials

Use your own authorized credentials and keep secrets outside Git. Use local ignored environment files or a secret manager; commit only empty or placeholder templates. Revoke or rotate any exposed credential at its provider before removing it from source and history.

## License

Proprietary / All Rights Reserved. See [LICENSE](LICENSE) and the prior-license history referenced above.

## Activity-aware risk review (CI-verified candidate, release HOLD)

**Prioritize permission exposure without treating inactivity as safety.** The opt-in named-role review collects IAM role-last-used metadata, IAM service last-accessed reports and regional CloudTrail management events. It classifies observed activity as ACTIVE, DORMANT or UNKNOWN and adds a transparent remediation score while retaining the original severity. Critical findings remain P0. Bounded identity, boundary, supplied session and SCP probes and separate IAM simulation evidence do not establish deployed effective permissions.

See [Activity-aware role risk review](docs/ACTIVITY_RISK_REVIEW.md) for invocation, evidence boundaries and permission requirements. The existing static scanner remains unchanged.

January 2, 2027 hosted candidate: [source `5e84b63b`](https://github.com/poojakira/aws-agent-identity-guard/tree/5e84b63b070e2cf7397230ac5ea728ed9b010993), [CI run 53337241219](https://github.com/poojakira/aws-agent-identity-guard/actions/runs/53337241219). Each of Python 3.10, 3.11 and 3.12 passed 290 tests (zero failures, errors or skips). Lint, format, security audit and static-scanner performance gates passed. Tests use controlled/mocked evidence; no live AWS account validation is established.

This is a candidate in [PR #93](https://github.com/poojakira/aws-agent-identity-guard/pull/93), dependent on PR #84. Independent review and authorized live AWS validation remain open.
