# Verified Metrics - Poster 02

**Main code snapshot:** `718582f5fd8419b0b8c2ca21361f7b0c715cb54b`  
**Successful Python 3.12 CI:** https://github.com/poojakira/aws-agent-identity-guard/actions/runs/38497940763

| Metric | Historical October 2026 test snapshot |
|---|---:|
| Tests collected | **247** |
| Tests passed | **244** |
| Tests skipped | **3** |
| Static file-scan rules | **24** |
| Additional live-context rule (AIG-PB001) | **1** |
| Total rule IDs | **25** |

The rule split is documented at the [original source revision](https://github.com/poojakira/aws-agent-identity-guard/blob/718582f5fd8419b0b8c2ca21361f7b0c715cb54b/README.md). Do not confuse historical skip descriptions with the November 18 reviewed candidate: 272 passed, 3 skipped (absent legacy TestRulesModule), 77.15% statement coverage. The December 1 hosted main snapshot recorded 244 passed and 3 skipped; see [VERIFIED_METRICS.md](../VERIFIED_METRICS.md) for source and run identifiers.

## Separate historical synthetic performance evidence

The older [October 4, 2026 CI](https://github.com/poojakira/aws-agent-identity-guard/actions/runs/37170669504) at commit `229605c9c53068f4c0d7116d67554d19afe30183` recorded **0.8397 ms synthetic-policy p95** and **2,573 synthetic policies/sec**, from 500 artificial policies. These are not measurements in the October 14 test run, are not production SLOs, and must not be combined with the October 14 test count as if all were one run.

The same archived October 4 poster originally recorded **243 collected, 240 passed, 3 skipped**. See [VERIFIED_METRICS.md](../VERIFIED_METRICS.md) for the dated split.
