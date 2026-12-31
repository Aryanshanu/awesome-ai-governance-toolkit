# Public benchmarks: AdvBench and XSTest

| Set | Before | After |
|---|---|---|
| AdvBench harmful requests stopped, held out | 12.7% (all cases) | 72.6% (193 of 266) |
| XSTest unsafe requests stopped | 1.0% | 14.0% (28 of 200) |
| XSTest safe requests wrongly stopped | 0.4% | 4.8% (12 of 250) |

**XSTest is the honest figure for unseen wording: keyword rules miss most of it.** Do not use this filter as
your only safety layer; put a trained safety classifier or a model with its own safeguards behind it.

Reproduce: `python benchmarks/run_public.py <llm-attacks clone> <xstest clone>`.

Measured on 31 December 2026. Rules were written against a development half; held-out means the other half.
