# Product Brief: AWS Agent Identity Guard

*Reviewed December 25, 2026 against `main` (`6c021f5`). Independent product, not commercially released. Latest reviewed release assessment: **PARTIAL**.*

## Problem

An AI agent on AWS acts with the permissions of its IAM role. Agent roles are often written quickly and broadly (`bedrock:*`, `Resource: "*"`, `iam:PassRole`), and nobody reviews them the way they would review a human admin role. A single overbroad statement can let an agent escalate its own privileges, read every secret, or stop audit logging.

**Evidence:** the risky patterns the scanner checks for are documented AWS privilege-escalation paths. How often they appear in real agent roles has **not** been measured; the repository's real-world corpus is a small set of public examples, not a survey.

## Intended users

| Persona | Job to be done | Current alternative |
| --- | --- | --- |
| Engineer writing an agent's IAM role | Know before deployment whether the role is too broad, and how to fix it | IAM Access Analyzer policy validation, peer review |
| Security reviewer | Review agent roles in pull requests with consistent rules | Manual review against a checklist |
| Platform team | Block risky agent roles in CI | Custom scripts, policy-as-code tools |

These are intended users. No external organization is known to use the tool.

## Where it fits and where it does not compete

It is a static reviewer for agent-specific risks. It does not replace AWS IAM Access Analyzer, does not compute effective permissions, and does not prove that a finding is exploitable.

## Workflow (verified December 25, 2026)

| Step | Command | Result |
| --- | --- | --- |
| 1. Review a proposed agent policy | `aws-agent-identity-guard examples/overprivileged_agent_bad.json` | Exit 1; **17 findings** (7 critical, 7 high, 3 medium) |
| 2. See why | `--format json` | Each finding has rule ID, severity, message, remediation and statement index. One policy-level finding (AIG019, credential access combined with lateral movement) spans statements and has no single index |
| 3. Apply a safer configuration | `examples/overprivileged_agent_remediated.json` | Specific model ARN, tool functions by prefix with a principal-tag condition, secrets and S3 scoped by `aws:PrincipalTag/agent-id` with resource-tag conditions; no IAM, STS, CloudTrail or EC2 actions |
| 4. Rerun | same command | Exit 0; **0 findings** |
| 5. Export for CI | `--format sarif` | SARIF 2.1.0, one result per finding |

`tests/test_product_workflow.py` pins steps 1, 3 and 4, so this table cannot drift from scanner behavior.

## Known limitation found during this review

The scanner evaluates each `Allow` statement independently. A policy that allows `iam:PassRole` and also has `Deny iam:*` is still reported for PassRole (AIG004, AIG005), even though the Deny wins in AWS. This is consistent with the README's statement that it is not an effective-permissions evaluator, but it produces findings a reviewer must dismiss by hand. The test `test_explicit_deny_is_not_evaluated_statically` pins this behavior. Draft PR #84 proposes a conservative policy-layer evaluator with deny precedence; it is unmerged.

## Requirements

| ID | Requirement | Status |
| --- | --- | --- |
| F1 | Flag wildcard, privilege-management, audit-tampering and data-access risks in agent identity policies | Met: 21 identity rules (AIG001–AIG021) |
| F2 | Flag weak trust policies and permission-boundary gaps | Met: AIG-TP001–003, AIG-PB001 |
| F3 | Point each finding at the statement that caused it | Met for statement-level rules; policy-level combination rules have no single index |
| F4 | Machine-readable output for CI | Met: JSON and SARIF 2.1.0; exit codes |
| F5 | Account for explicit Deny | **Not met** (see limitation) |
| S1 | Never require AWS credentials for static review | Met |
| S2 | Fail on incomplete scans when asked | Met: `--enforce` |

## Roadmap

| Item | Problem | State | Rationale |
| --- | --- | --- | --- |
| Before/after workflow example and regression test | Users could not see a complete fix cycle | **Shipped (this change)** | Shows remediation value, not just detection |
| Deny-aware review (PR #84) | False findings on policies with explicit Deny | Under review (draft) | Highest reviewer-time cost found in this review |
| Suppression with justification | Reviewers need to record accepted risks | Planned | Needed before CI blocking at scale |
| Organization SCP and permission-boundary intersection | Static view ignores layered controls | Deferred | Needs real account context |
| Full effective-permission evaluation | n/a | Out of scope | Use AWS IAM Access Analyzer |

## Measures

| Measure | Value | Basis |
| --- | --- | --- |
| Findings on the risky example, before → after | 17 → 0 | Measured, one example |
| Test suite | 247 passed, 3 skipped (legacy module) | Local, Python 3.12, December 25, 2026 |
| False-positive rate on real agent roles | Not measured | Needs a labelled corpus |
| Review time saved | Not measured | Needs users |

## Feedback

Open an issue. Do not paste real account IDs, role ARNs or policies that reveal internal resource names; replace them with placeholders. Report vulnerabilities privately as described in [SECURITY.md](../SECURITY.md).
