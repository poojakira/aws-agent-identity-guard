# Product Brief: AWS Agent Identity Guard

**Review broad grants before approving an agent role.** In one controlled review, I reduced the scanner output from **17 findings to zero** by changing the example policy. The remaining question is which actions the deployed role could perform. That requires account context.

Independent project. Release assessment **PARTIAL**. The December 25 workflow below used `6c021f5`. The separate offline evaluator is described for this revision.

## Problem

A role intended for model inference can also contain broad data access or privilege management permissions. Reviewers need the affected statement, why it matters and a way to check a narrower replacement. The frequency of these patterns in deployed roles is unknown.

## Intended users

| Persona | Job to be done | Current alternative |
| --- | --- | --- |
| Engineer writing an agent's IAM role | Know before deployment whether the role is too broad, and how to fix it | IAM Access Analyzer policy validation, peer review |
| Security reviewer | Review agent roles in pull requests with consistent rules | Manual review against a checklist |
| Platform team | Block risky agent roles in CI | Custom scripts, policy-as-code tools |

External adoption has not been measured.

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

`tests/test_product_workflow.py` pins steps 1, 3 and 4, and checks the severity distribution and statement references.

## Why the two review paths can disagree

Keep a risky Allow visible even when a separate Deny may constrain it. This costs reviewer time but prevents incomplete context from hiding an actionable grant. The [static scanner](../src/aws_agent_identity_guard/scanner.py) checks patterns without credentials. It can flag `NotAction` and `NotResource` and inspect condition structure. It cannot compute their full meaning. A trust document needs the separate `scan_trust_policy` function. The optional live scanner needs AWS credentials and can check boundary presence. Presence does not establish protection.

For a specific action and resource ARN, the [offline evaluator](BOUNDED_POLICY_EVALUATION.md) combines unconditional identity grants and intersects supplied boundary and session layers. A matching supported Deny wins. Unsupported conditions, negative selectors and malformed documents yield UNKNOWN unless a supported Deny settles the request. No resource-policy grants, organizational policies, live principal context or service-specific rules are discovered. Effective permissions stay UNKNOWN even when the subset grants access.

In the negative control, lint flags `iam:PassRole` (AIG004 and AIG005) while the evaluator returns EXPLICIT_DENY for the matching request under `Deny iam:*`. Keep the lint signal and inspect the real policy set. Stop automated approval on an invalid file, an incomplete review or unknown context. Require a human decision on unresolved findings. The static CLI rejects missing or empty statements and malformed selectors with exit 2. Validate full IAM grammar separately. Only live mode uses `--enforce` for incomplete scans.

Reproduce with `python -m pytest tests/test_product_workflow.py tests/test_policy_layers.py tests/test_cli_output.py tests/test_enforce_mode.py`. The example changes several permissions at once. Validate each change against intended workloads before rollout to avoid disrupting legitimate tasks.

## Activity-aware triage (January 2, 2027 candidate)

**Preserve exposure; use evidence to order remediation.** A reviewer of a named role may need to distinguish a dormant permission exposure from one associated with recent activity. The opt-in activity review combines IAM last-accessed evidence and regional CloudTrail management-event history, classifies ACTIVE/DORMANT/UNKNOWN and adds priority context from potential escalation signals and reviewer-supplied business impact. No finding is suppressed or downgraded; critical remains P0. Activity is not proof of permission, and DORMANT describes observed scope only. Concrete request probes report bounded supplied-layer evaluation and separate AWS simulation evidence; deployed effective permissions remain UNKNOWN. See [activity review](ACTIVITY_RISK_REVIEW.md).

January 2, 2027 hosted candidate: [source `5e84b63b`](https://github.com/poojakira/aws-agent-identity-guard/tree/5e84b63b070e2cf7397230ac5ea728ed9b010993), [CI run 53337241219](https://github.com/poojakira/aws-agent-identity-guard/actions/runs/53337241219). Each of Python 3.10, 3.11 and 3.12 passed 290 tests (zero failures, errors or skips). Lint, format, security audit and static-scanner performance gates passed. Tests use controlled/mocked evidence; no live AWS account validation is established.

The workflow is a single-role review, not fleet-wide prioritization, and the score is a heuristic without a field-calibrated risk baseline. Release HOLD; independent review and authorized AWS validation remain pending.

## Requirements

| ID | Requirement | Status |
| --- | --- | --- |
| F1 | Flag wildcard, privilege-management, audit-tampering and data-access risks in agent identity policies | Met: 21 identity rules (AIG001–AIG021) |
| F2 | Flag weak trust policies and permission-boundary gaps | Met: AIG-TP001–003, AIG-PB001 |
| F3 | Point each finding at the statement that caused it | Met for statement-level rules; policy-level combination rules have no single index |
| F4 | Machine-readable output for CI | Met: JSON and SARIF 2.1.0; exit codes |
| F5 | Account for explicit Deny | Supported in the bounded evaluator only. Lint retains the Allow finding. |
| F6 | Add observed identity activity and immutable severity to triage | CI-verified candidate; live collection not yet verified |
| F7 | Review supplied policy-layer context without claiming deployed authorization | CI-verified bounded candidate; full authorization remains UNKNOWN |
| S1 | Never require AWS credentials for static review | Met |
| S2 | Fail on incomplete scans when asked | Live mode only with `--enforce` |

## Roadmap

| Item | Problem | State | Rationale |
| --- | --- | --- | --- |
| Before/after workflow example and regression test | Users could not see a complete fix cycle | **Shipped (this change)** | Shows remediation value, not just detection |
| Deny-aware review (PR #84) | False findings on policies with explicit Deny | Separate offline API in this revision | Preserve review signals without assuming deployed access |
| Activity-aware role triage (PR #93) | Prioritize exposure with observed activity | CI-verified candidate; live pilot pending | Preserve severity and disclose missing context |
| Suppression with justification | Reviewers need to record accepted risks | Planned | Needed before CI blocking at scale |
| Organization SCP and deployed boundary evaluation | Static view lacks complete account context | Deferred | Needs real account context |
| Full effective-permission evaluation | n/a | Out of scope | Review the deployed context in AWS |

## Measures

| Measure | Value | Basis |
| --- | --- | --- |
| Findings on the risky example, before → after | 17 → 0 | Measured, one example |
| Test suite | 247 passed, 3 skipped (legacy module) | Local, Python 3.12, December 25, 2026 |
| January 2 candidate test suite | 290 passed per Python 3.10/3.11/3.12 | [Hosted CI run 53337241219](https://github.com/poojakira/aws-agent-identity-guard/actions/runs/53337241219); mocked/controlled tests |
| False-positive rate on real agent roles | Not measured | Needs a labelled corpus |
| Review time saved | Not measured | Needs users |

Proposed field measures include median reviewer time, actionable findings per reviewed finding, false-positive rate on labeled cases, remediation completion, policy review coverage and incomplete reviews per attempt. No field baseline has been established.

## Feedback

Open an issue. Do not paste real account IDs, role ARNs or policies that reveal internal resource names; replace them with placeholders. Report vulnerabilities privately as described in [SECURITY.md](../SECURITY.md).

## Investment decision

**Improve accuracy before adding rules.** A reviewer needs to distinguish a risky statement from an available permission. The proposal below uses risk and reviewer effort because reach and adoption have no measured baseline. The maintainer would own prioritization. A security reviewer should approve any change to suppression.

![IAM review investment decision](decision.svg)

Snapshot on December 29, 2026. [PR #84](https://github.com/poojakira/aws-agent-identity-guard/pull/84) was open at [8ac2af1](https://github.com/poojakira/aws-agent-identity-guard/tree/8ac2af1df2f81acce31c16e7f47ba2485de7ad5b). [Workflow tests](../tests/test_product_workflow.py) and [layer tests](../tests/test_policy_layers.py) describe different decisions. The evaluator remains a candidate until merged.

| Choice | Value and cost | Gate or reason to wait |
| --- | --- | --- |
| First, improve decision accuracy | Preserve evidence for security reviewers. Moderate effort to adjudicate paired cases. High confidence in the documented disagreement, unknown frequency. | Retain every risky finding under a matching Deny, conditional Deny, wrong resource and missing context. Reject automatic suppression on UNKNOWN. Review misses before expansion. |
| Next, test justified exceptions | Could reduce repeat triage. Moderate workflow effort and low demand confidence. | Require a scoped reason, owner, expiry, audit history and automatic reopening when the policy changes. Never erase the original result. |
| Defer wider policy context | Better inputs could help platform teams. High integration cost and risk of incomplete account snapshots. | Require authorized data collection, freshness checks and an incomplete-context state first. |
| Add rules selectively | A new rule can close a demonstrated gap or add review noise. Confidence depends on paired positive and benign controls. | Require reproducible missed risks and review cost per additional actionable finding. |

Use [IAM Access Analyzer](https://docs.aws.amazon.com/IAM/latest/UserGuide/what-is-access-analyzer.html) for AWS policy grammar, best-practice validation and custom policy checks against security standards. Compare API request charges, integration effort and reviewer time before funding a duplicate check. Local lint can run without AWS credentials. Its action catalog requires maintenance against the official [Bedrock](https://docs.aws.amazon.com/service-authorization/latest/reference/list_bedrock.html) and [SageMaker](https://docs.aws.amazon.com/service-authorization/latest/reference/list_sagemaker.html) IAM names. SDK runtime service names can differ.

### Proposed reviewer pilot

Have two reviewers independently label synthetic Allow and Deny pairs before seeing results. Resolve disagreements separately. Alternate the order of static and contextual views, retaining unresolved cases. The proposed security lead reviews each release candidate. Field baselines are **Not measured**. Set targets after the pilot. Any known risk silently suppressed blocks rollout regardless of speed.

| Measure from adjudication log | Calculation | Decision |
| --- | --- | --- |
| False-positive rate | Benign cases flagged / all benign cases | Tune rule specificity |
| Manual review share | Findings escalated / findings reviewed | Prioritize missing explanations |
| Investigation time | Median active minutes to disposition, reporting abandoned cases separately | Assess workflow cost |
| Remediation effectiveness | Accepted fixes passing risk and workload retests / attempted fixes | Revise guidance |
| Missed risks | Unflagged risky cases / all adjudicated risky cases | Hold and add a regression case |

Synthetic cases cannot establish customer prevalence or realized savings.
