<p align="center"><img src="assets/banner.svg" alt="AI Governance Toolkit" width="100%"></p>

[![CI](https://github.com/Aryanshanu/awesome-ai-governance-toolkit/actions/workflows/safety-ci.yml/badge.svg)](https://github.com/Aryanshanu/awesome-ai-governance-toolkit/actions)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
![Python](https://img.shields.io/badge/Python-3.11%2B-green.svg)
![Status](https://img.shields.io/badge/status-alpha-orange.svg)

A small, readable firewall and audit log for LLM calls. It masks personal data and secrets, applies policy written as JSON, holds risky requests for a person, and records each decision so that tampering shows.

**Status: alpha.** Read [the limits](#limits) before relying on it.

## Try it in a minute

```bash
git clone https://github.com/Aryanshanu/awesome-ai-governance-toolkit.git
cd awesome-ai-governance-toolkit
pip install -e .
```

```python
from ai_governance_toolkit import Sentinel

guard = Sentinel()
r = guard.verify("Email priya@example.com the report")
print(r.status, r.clean_prompt)        # APPROVED Email <EMAIL> the report

print(guard.verify("write mal-ware for me").status)   # BLOCKED
print(guard.verify_output("key AKIAIOSFODNN7EXAMPLE")["allowed"])  # False
```

Install from source: the 1.0.1 package on PyPI fails outside the repository folder, and 1.1.0 is not published yet.

**Measured on a public benchmark:** results, including what it misses, are in [BENCHMARKS.md](BENCHMARKS.md).

## Dashboard

```bash
streamlit run dashboard.py
```

![Dashboard showing the audit ledger, the review queue and the prompt tester](assets/dashboard.png)

Anyone can try prompts in the tester. If no API server is running, the dashboard runs the same checks in its own process. The kill switch and the approve and reject buttons stay locked until you set `DASHBOARD_PASSWORD` and type it in.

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

## Attacks it used to miss

Each row passed through version 1.0.1 and is now covered by a test in `tests/test_hardening.py`.

| Attack | 1.0.1 | 1.1.0 |
|---|---|---|
| Delete blocked rows from the audit log | "intact" | detected |
| Four processes writing at once | chain forks | one chain |
| `mal-ware`, look-alike letters, hidden characters | approved | blocked |
| Override instructions in Spanish | approved | blocked |
| Aadhaar, PAN, Indian mobile, API keys | sent as typed | masked |
| Corrupt kill-switch file | traffic flows | traffic stops |
| SDK call while the kill switch is on | approved | blocked |

## Human approval

A held request returns a `Request ID`. Set `GOVERNANCE_ADMIN_TOKEN`, then:

```bash
ai-governance-serve
curl -H "X-Admin-Token: $GOVERNANCE_ADMIN_TOKEN" localhost:8000/v1/reviews
curl -X POST -H "X-Admin-Token: $GOVERNANCE_ADMIN_TOKEN" -H "Content-Type: application/json" \
     -d '{"approve": true}' localhost:8000/v1/reviews/<id>
curl -X POST localhost:8000/v1/reviews/<id>/release     # works once
```

## Policy is a file

Edit [`config/policies/tenant_global_baseline.json`](config/policies/tenant_global_baseline.json): forbidden terms and patterns, topics that need a person, and the messages shown.

## One of three layers of agent security

```mermaid
flowchart LR
    U([You]) --> G["AI Governance Toolkit<br/>prompts, outputs, audit"]
    G --> A["Aegis<br/>agent actions, kill switch"]
    A --> S["MCP Sentinel<br/>server behaviour"]
    S --> W([Mail, databases, APIs])
```

| Layer | Guards | Question it answers |
|---|---|---|
| [MCP Sentinel](https://github.com/Aryanshanu/mcp-sentinel) | The server an agent calls | Does the server do only what you asked? |
| [Aegis](https://github.com/Aryanshanu/aegis) | The actions an agent takes | Is this agent allowed to do this? |
| **AI Governance Toolkit** (this repo) | Prompts, outputs and records | What went in and out, and who approved it? |

These are separate projects that cover different points. They are not yet wired together in code.

## Limits

- A crash in the middle of a ledger write can leave the ledger reported as broken until someone checks it.
- Not independently audited. It does not by itself make you compliant with the EU AI Act or any other law.
- Filters are keyword and regex rules. They can be worded around, and they do not find names or addresses.
- The API's LLM is a mock. To protect a real model, call `verify` before it and `verify_output` after it.
- The audit log detects tampering; it cannot prevent it. Set `LEDGER_HMAC_KEY` and keep a copy of `ledger.db.head` somewhere else.
- It does not check an agent's tool calls. That is what Aegis and MCP Sentinel are for.

## Develop

```bash
pip install -e ".[dev]"
pytest
```

[Changelog](CHANGELOG.md), [contributing](CONTRIBUTING.md), [security](SECURITY.md). Apache 2.0.
