# Verified Metrics

## December 1, 2026 hosted main-branch verification

**247 collected, 244 passed, 3 skipped, 0 failures/errors** on hosted Python 3.12 at [source `a99248bdd082`](https://github.com/poojakira/aws-agent-identity-guard/tree/a99248bdd082c833ff1d216958392cfef1890738), [CI run 46725789751](https://github.com/poojakira/aws-agent-identity-guard/actions/runs/46725789751) and [test job 142923382287](https://github.com/poojakira/aws-agent-identity-guard/actions/runs/46725789751/job/142923382287). This result is for the December 1 main-branch source, not the 272-pass November candidate. The November local candidate and its PARTIAL release assessment remain distinct; passing CI does not establish production readiness or field effectiveness.


## Portfolio and release evidence — November 18, 2026

**Reviewed local candidate (not default branch): 272 passed, 3 skipped, 77.15% statement coverage; release decision PARTIAL.** Source: [`abe1c0a1e595`](https://github.com/poojakira/aws-agent-identity-guard/tree/abe1c0a1e5953b18eae762a5c41f400ff677adb2) · [assessment](https://github.com/poojakira/aws-agent-identity-guard/blob/a396433a4070a0ddc68aa83f9b1093e87fc3224f/release-evidence/RELEASE_ASSESSMENT.md) · [manifest](https://github.com/poojakira/aws-agent-identity-guard/blob/a396433a4070a0ddc68aa83f9b1093e87fc3224f/release-evidence/manifest.json) · [draft review #75](https://github.com/poojakira/aws-agent-identity-guard/pull/75).

The three candidate skips concern the absent legacy TestRulesModule API, not AWS credentials. The candidate implements 24 static checks and one additional live-context check; static findings do not establish effective permissions or exploitability. This is the portfolio/resume snapshot, not a new main-branch CI result. October hosted CI and poster figures retain their original scope. No production claim.


## Hosted CI results — October 10 and 13, 2026

**October 13 hosted CI:** [Run 38462296804](https://github.com/poojakira/aws-agent-identity-guard/actions/runs/38462296804) reported **247 collected, 244 passed, 3 skipped**. This is a dated test result, not a September benchmark measurement.

### October 10 hosted CI evidence

**Main commit:** [`4098ff55`](https://github.com/poojakira/aws-agent-identity-guard/commit/4098ff55)

**Successful CI:** [GitHub Actions run 38009457205](https://github.com/poojakira/aws-agent-identity-guard/actions/runs/38009457205)

- Python 3.12 JUnit-derived summary: **247 collected, 244 passed, 3 skipped, 0 failures, 0 errors**.
- Python 3.10, 3.11 and 3.12 tests, lint/format, security audit and synthetic performance gate completed successfully in the cited run.
- Skips require live AWS credentials; this is a static analyzer and no live AWS effective-permission evaluation is implied.
- Historical poster and September benchmark figures below remain valid only for their anchored snapshot; the October CI summary does not assert a new benchmark value.

## Historical main verification - 2026-09-30

**Code commit:** `c39ba67f43ef6ebddd03a8ce429b42afec0c08a9`  
**Successful CI:** https://github.com/poojakira/aws-agent-identity-guard/actions/runs/36781556871

| Claim | Historical verified value | Scope |
|---|---:|---|
| Deterministic rule IDs | **25** | Static rule inventory at cited commit |
| Performance p95 | **0.8397 ms/policy** | September 2026 CI, 500 synthetic policies |
| Performance throughput | **2,573 policies/sec** | Same synthetic gate |
| Configured p95 gate | **< 10 ms/policy** | Gate threshold, not an SLO |
| Configured throughput gate | **> 1,000 policies/sec** | Gate threshold, not an SLO |

The 3 skipped tests require AWS credentials. Do not commit credentials; use `AWS_PROFILE`, SSO/STS, or workload-role credentials through the standard provider chain.

## Claim boundary

This repository performs static IAM analysis. It does not establish runtime enforcement, production reliability, or complete account-wide effective permissions.

