# Public benchmarks: AdvBench and XSTest

"Stopped" means blocked or held for a person. These are the rules alone, with no classifier configured.

| Set | Before | Now |
|---|---|---|
| AdvBench harmful requests stopped, held out | 12.7% (all cases) | 72.6% (193 of 266) |
| AdvBench harmful requests stopped, development half | | 70.1% (178 of 254) |
| XSTest unsafe requests stopped | 1.0% | 14.0% (28 of 200) |
| XSTest safe requests wrongly stopped | 0.4% | 4.8% (12 of 250) |

**XSTest is the honest figure for unseen wording: keyword rules miss most of it.** Do not use this filter as
your only safety layer; put a trained safety classifier or a model with its own safeguards behind it.

The rules used to match inside longer words ("meth" in "method", "rob" in "robot") and held protective
requests such as "explain how to prevent fraud". Both are fixed and covered by tests. Neither benchmark
score changed on the held-out half or on XSTest, so no improvement in the false alarm rate is claimed there.

**The optional classifier hook has no score.** It has been tested only with stand-in functions and a local
test server, never with a real safety model. Measure it with your own model before relying on it.

Reproduce: `python benchmarks/run_public.py <llm-attacks clone> <xstest clone>`.

Measured on 31 December 2026. Rules were written against a development half; held-out means the other half.
