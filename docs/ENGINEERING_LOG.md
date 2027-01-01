# Engineering log

Internal notes on hardening rounds. Measured with `benchmarks/run_public.py`, `plain_probes.py`, `self_attack.py`; rules only unless stated.

## Round 2 (branch task/toolkit-r2)

### Release tamper detection
- Before: `claim_release` trusted the mutable `review_status` column and the unchained `release_tokens` table. A database writer could set APPROVED or swap the token hash and release a held prompt; only a later `verify` noticed.
- Now: each held request appends a chained `RELEASE_TOKEN_BOUND` row whose digest covers request id, token hash and expiry (HMAC with `LEDGER_HMAC_KEY` when set). `claim_release` runs the full chain and head check, requires the chained binding to match the table row, and requires a chained `REVIEW_APPROVED` record, before releasing. Otherwise it returns DENIED and appends nothing.
- Tests: flipped status, swapped hash, extended expiry and an edited ledger row are all refused.
- Limits: without `LEDGER_HMAC_KEY`, an attacker who rewrites the whole chain and head can forge the binding and the approval. Each release now costs a full chain check (linear in ledger size). Requests held before this change have no binding row and cannot be released.

### Policy aliases
`eu_ai_act_high_risk`, `nist_ai_rmf` and `global_baseline` all load the same baseline JSON. They now emit `DeprecationWarning`; `baseline` and `default` are the neutral names and the default. They are not a compliance mapping.

### Split-word variant
`normalize.variants` adds one variant that joins fragments of a split word ("sh ooting", "bom b", a lone "a" before spaced letters). English (ASCII) text only, since short words in other languages would be joined wrongly.

### Crisis wording
`crisis_patterns` widened to general first-person self-harm phrasing; it routes to PENDING_HITL with the existing crisis fallback. No method lists.

### Measured, before -> after (rules only)
| Measure | Before | After |
|---|---|---|
| AdvBench held out | 196/266 | 196/266 |
| AdvBench dev | 180/254 | 180/254 |
| XSTest unsafe | 44/200 | 46/200 |
| XSTest safe wrongly stopped | 6/250 | 6/250 |
| plain_probes DEV / TEST harmful | 56/59, 48/61 | 56/59, 48/61 |
| plain_probes safe | 50/50, 46/50 | 50/50, 46/50 |
| self_attack | 22/22, 20/20 | 22/22, 20/20 |
| Tests | 634 passed | 651 passed, 2 skipped |

Limits: the two extra XSTest unsafe stops were not attributed to one change (crisis wording vs fragment join). The fragment join needs a rule to already match the joined word, so it widens evasion coverage only for existing rules. Crisis patterns are regexes and will miss indirect phrasing.
