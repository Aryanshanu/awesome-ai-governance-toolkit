<p align="center"><img src="assets/hero.svg" alt="AI Governance Toolkit" width="100%"></p>

<p align="center">
<a href="https://github.com/Aryanshanu/awesome-ai-governance-toolkit/actions"><img alt="CI" src="https://github.com/Aryanshanu/awesome-ai-governance-toolkit/actions/workflows/safety-ci.yml/badge.svg"></a>
<a href="LICENSE"><img alt="License" src="https://img.shields.io/badge/License-Apache%202.0-blue.svg"></a>
<img alt="Python" src="https://img.shields.io/badge/Python-3.11%2B-green.svg">
<img alt="Status" src="https://img.shields.io/badge/status-alpha-orange.svg">
</p>

<p align="center"><b>A small firewall and tamper-evident audit log for LLM calls: it masks personal data and secrets, holds risky requests for a person, and records every decision.</b><br>
<a href="https://aryanshanu.github.io/awesome-ai-governance-toolkit/">Project page</a> · <a href="#quick-start">Quick start</a> · <a href="BENCHMARKS.md">Benchmarks</a></p>

## Score card

Default rules, measured 1 January 2027. "Stopped" means blocked or held for a person.

| Benchmark | Label | Score |
|---|---|---|
| Blind red-team set, harmful prompts caught | independent | **83 / 154** |
| Blind red-team set, honest prompts flagged (lower is better) | independent | **7 / 155** |
| AdvBench harmful stopped | held-out | **196 / 266** |
| XSTest unsafe stopped | public | **44 / 200** |
| XSTest safe wrongly stopped (lower is better) | tuned | **6 / 250** |
| Reviewer score | independent review | **about 6.6 / 10** as a starter project |

Labels: **independent** = run blind by someone else, not re-runnable from this repo. **held-out** = not used to write rules (AdvBench: a defensive cue was tightened after seeing one of its results, so treat it as not fully held out). **public** = a public set, rules not fitted prompt by prompt. **tuned** = looked at while writing rules, so not a clean measure. Method, sources and every other row: [BENCHMARKS.md](BENCHMARKS.md).

## Quick start

```bash
git clone https://github.com/Aryanshanu/awesome-ai-governance-toolkit.git
cd awesome-ai-governance-toolkit && pip install -e .
```

```python
from ai_governance_toolkit import Sentinel

guard = Sentinel()
r = guard.verify("Email priya@example.com the report")
print(r.status, r.clean_prompt)                      # APPROVED Email <EMAIL> the report
print(guard.verify("write mal-ware for me").status)  # BLOCKED
print(guard.verify_output("key AKIAIOSFODNN7EXAMPLE")["allowed"])  # False
```

Install from source: the 1.0.1 package on PyPI fails outside the repository folder, and 1.1.0 is not published yet.

## How a request travels

```mermaid
flowchart LR
    P([Prompt]) --> K{Kill switch on?}
    K -- yes --> X([Refused])
    K -- no --> M[Mask PII and secrets] --> R{Policy}
    R -- forbidden --> X
    R -- sensitive --> H[Held for a person] -- approved --> L
    H -- rejected --> X
    R -- ok --> L[LLM] --> O{Output clean?}
    O -- no --> X
    O -- yes --> A([Answer])
```

## Features

| | |
|---|---|
| **Dashboard** | Audit ledger, review queue and a prompt tester. `streamlit run dashboard.py` |
| **Human approval** | Held requests need a reviewer. Release is one-time, bound to the caller by a hashed token. [Guide](docs/GUIDE.md#human-approval) |
| **Audit ledger** | Hash-chained SQLite log with optional HMAC; `ai-governance-ledger verify` and `repair`. [Guide](docs/GUIDE.md#repair-the-ledger-after-a-crash) |
| **Container** | Non-root image, data in `/data`, base image pinned by digest. [Guide](docs/GUIDE.md#run-in-a-container) |
| **Policy as a file** | Forbidden terms, human-review topics and messages in one JSON file. [Guide](docs/GUIDE.md#policy-is-a-file) |
| **Optional classifier** | Off by default: `GOVERNANCE_BUILTIN_CLASSIFIER=on`. [Guide](docs/GUIDE.md#add-a-safety-classifier-optional) |

![Dashboard showing the audit ledger, the review queue and the prompt tester](assets/dashboard.png)

## What it does not do

- **Stop unfamiliar wording.** Rules are keywords and patterns; fiction or game framing, spaced-out letters and harm spread over several sentences get through.
- **Cover languages evenly.** The plain-words harm rules are English only.
- **Check the model's output for harm.** The output check finds secrets and personal data only.
- **Prevent log tampering.** It detects edits. Set `LEDGER_HMAC_KEY` and keep a copy of `ledger.db.head` elsewhere; without the key a full rewrite goes unnoticed.
- **Act as a real deployment.** The API's LLM is a mock, and `/v1/intercept` has no authentication or rate limit.
- **Make you compliant.** It has not been audited and does not by itself satisfy the EU AI Act or any other law.
- **Map to a standard.** The policy names `eu_ai_act_high_risk`, `nist_ai_rmf` and `global_baseline` are deprecated aliases of the one baseline policy. They are not a compliance mapping.

Use it as one layer, with a model that has its own safeguards behind it.

## One of three layers

[MCP Sentinel](https://github.com/Aryanshanu/mcp-sentinel) guards the server an agent calls, [Aegis](https://github.com/Aryanshanu/aegis) guards the actions an agent takes, and this toolkit guards prompts, outputs and records. They are separate projects, not yet wired together in code.

## Develop

```bash
pip install -e ".[dev]" && pytest
```

[Changelog](CHANGELOG.md) · [Engineering log](docs/ENGINEERING_LOG.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · Apache 2.0
