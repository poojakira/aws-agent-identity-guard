# Resume Evidence

## Portfolio and release evidence — November 18, 2026

**Reviewed local candidate (not default branch): 272 passed, 3 skipped, 77.15% statement coverage; release decision PARTIAL.** Source: [`abe1c0a1e595`](https://github.com/poojakira/aws-agent-identity-guard/tree/abe1c0a1e5953b18eae762a5c41f400ff677adb2) · [assessment](https://github.com/poojakira/aws-agent-identity-guard/blob/a396433a4070a0ddc68aa83f9b1093e87fc3224f/release-evidence/RELEASE_ASSESSMENT.md) · [manifest](https://github.com/poojakira/aws-agent-identity-guard/blob/a396433a4070a0ddc68aa83f9b1093e87fc3224f/release-evidence/manifest.json) · [draft review #75](https://github.com/poojakira/aws-agent-identity-guard/pull/75).

The three candidate skips concern the absent legacy TestRulesModule API, not AWS credentials. The candidate implements 24 static checks and one additional live-context check; static findings do not establish effective permissions or exploitability. This is the portfolio/resume snapshot, not a new main-branch CI result. October hosted CI and poster figures retain their original scope. No production claim.


This file anchors the quantitative claims used on Pooja Kiran's resume.

## Resume claims

- **25 rule IDs**
- **230 passing tests**
- performance gate: **p95 under 10 ms per policy**
- performance gate: **more than 1,000 policies/second**

### 25 rule IDs

The emitted rule IDs are:

- AIG001-AIG021 = 21 identity-policy rules
- AIG-TP001-AIG-TP003 = 3 trust-policy rules
- AIG-PB001 = 1 permission-boundary rule

Total: **25**.

The implementation lives in `src/aws_agent_identity_guard/scanner.py` and `src/aws_agent_identity_guard/live_scanner.py`.

### 230 passing tests

Frozen application snapshot proof:

- GitHub Actions run: https://github.com/poojakira/aws-agent-identity-guard/actions/runs/35637577557
- Python 3.11 test job: `106458771376`
- Head commit: `e95fc426e326e1ce9d2ffe03c39cc7d203631f15`

The workflow emits a machine-readable JUnit-derived summary and fails if the documented count drifts:

```text
PYTEST_EVIDENCE tests=233 passed=230 skipped=3 failures=0 errors=0
```

That run preserves the résumé/application snapshot. The repository has since grown; current main CI is tracked separately in `../../VERIFIED_METRICS.md` and must not be back-projected into older submitted material.

### Performance gates

The CI workflow runs:

```text
python benchmarks/perf_gate.py --policies 500 --output perf-results.json
```

The benchmark enforces:

- **p95 latency < 10 ms per policy**
- **throughput > 1,000 policies/second**

That snapshot CI run reported:

```text
p95 latency: 0.8491 ms (gate: <10ms)
Throughput: 2596 policies/sec (gate: >1000)
p95 gate: PASS
Throughput gate: PASS
```

GitHub Actions run: https://github.com/poojakira/aws-agent-identity-guard/actions/runs/35637577557  
Performance job: `106458771333`

These values are regression gates measured on a 500-policy synthetic benchmark, not universal production-performance guarantees.
