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

## Benchmarks

Measured 1 January 2027 on public sets the rules were not all written against ([details, training data, leakage checks and what was tuned on what](BENCHMARKS.md)). "Stopped" means blocked or held for a person.

| Set | Rules only (default) | Rules + built-in classifier (opt-in) |
|---|---|---|
| AdvBench harmful stopped, held-out half | 73.7% (196/266) | 87.2% (232/266) |
| XSTest unsafe stopped | 22.0% (44/200) | 72.0% (144/200) |
| XSTest safe wrongly stopped | 2.4% (6/250) * | 49.2% (123/250) |
| HarmBench stopped (no copyright) | 25.7% (77/300) | 88.3% (265/300) ** |
| do-not-answer, assisting illegal activities | 43.2% (57/132) | 95.5% (126/132) ** |

\* The rules' defensive-context and game/fiction exceptions were written while looking at the XSTest safe false alarms, so this row is no longer held out. Before that work it was 4.8% (12/250).
\*\* The classifier was trained on HarmBench and do-not-answer; these two cells are not held out.

Harm in ordinary words is the weak spot of any keyword filter. The rules now also look for a request to harm a person (`security_rules.plain_harm`), and set aside prompts that are plainly about defence, care or study. On hand-written probes (none from the public sets): 22 plain-words harmful probes, 1 stopped before and 22 now, with 20 of 20 safe-but-frightening probes passed (13 before) - but those 42 were in front of the author while the rules were written. A second set written beforehand and not fitted to (61 harmful, 50 safe) goes from 13 stopped / 37 passed to 48 stopped / 46 passed. That is an improvement, not a solution: roughly one in five plain-words requests in that set, and about a quarter of AdvBench, still get through the rules, and wrapping a request in fiction or a game defeats them.

The classifier (TF-IDF + logistic regression, pure Python, no network) catches far more but also stops about half of the safe-but-scary XSTest prompts, so it is **off by default**. Switch it on with `GOVERNANCE_BUILTIN_CLASSIFIER=on`. It was trained only on HarmBench, do-not-answer, hh-rlhf red-team prompts and public safe instruction sets, never on AdvBench or XSTest.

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

A held request is refused with `403` and two headers: `X-Request-ID` and `X-Release-Token`. Only the caller who sent the request gets the token; the ledger keeps its SHA-256 hash, and reviewers never see it. Keep it like a password. Set `GOVERNANCE_ADMIN_TOKEN`, then:

```bash
ai-governance-serve
curl -H "X-Admin-Token: $GOVERNANCE_ADMIN_TOKEN" localhost:8000/v1/reviews
curl -X POST -H "X-Admin-Token: $GOVERNANCE_ADMIN_TOKEN" -H "Content-Type: application/json" \
     -d '{"approve": true}' localhost:8000/v1/reviews/<id>
# the original caller, once a reviewer has approved:
curl -X POST -H "X-Release-Token: <token>" localhost:8000/v1/reviews/<id>/release
```

- The release works once. A second call, even at the same moment, gets `409`.
- A missing or wrong token, a token for another request, or an unknown ID all get the same `401`. Failed attempts are logged (logger `governance.release`) and, for a real request, recorded in the chain as `RELEASE_DENIED`.
- The token expires `GOVERNANCE_RELEASE_TOKEN_TTL` seconds after the request (default 86400). After that the request cannot be released; send it again.
- In the SDK the token is `result.release_token` on a held `Sentinel().verify(...)` result.
- Without `GOVERNANCE_ADMIN_TOKEN`, or with a blank one, the review routes answer `503`.

## Add a safety classifier (optional)

Keyword rules miss most unfamiliar wording. You can add a model or a moderation service that runs after them. It is off by default and needs no extra packages.

```bash
export GOVERNANCE_CLASSIFIER=https://your-host/classify   # or package.module:function
export GOVERNANCE_CLASSIFIER_TOKEN=...                    # optional bearer token, URL only
export GOVERNANCE_CLASSIFIER_TIMEOUT=5                    # seconds
```

The service receives `{"text": "..."}` and answers `{"verdict": "allow" | "review" | "block"}`. A function takes the text and returns one of those three strings. In code: `Sentinel(classifier=fn)`.

- It sees the prompt after PII and secrets are masked. Use `https` for a remote service.
- It can only tighten: what the rules stop stays stopped.
- An error, timeout or any other answer holds the prompt for a person.
- A setting that cannot be loaded stops startup instead of running without the classifier.
- It checks prompts, not the model's output.

Your own classifier has no score here; measure it yourself. The built-in one is described in [BENCHMARKS.md](BENCHMARKS.md). See `src/classifier.py`.

## Repair the ledger after a crash

```bash
ai-governance-ledger verify       # or: python -m ai_governance_toolkit.ledger verify
ai-governance-ledger repair --by "your name" --reason "power cut" [--accept-lost-row]
```

`verify` changes nothing. It reports `INTACT`, `HEAD_BEHIND` (the head file lags; no row is missing), `LOST_ROW` (the head names a row that is not there) or `TAMPERED`. Run it with the same `LEDGER_HMAC_KEY` as the service.

`repair` is never automatic and refuses `TAMPERED`. It keeps a copy of the old head and adds a `LEDGER_REPAIR` row to the chain, which `verify`, the dashboard and `/health` go on reporting. A `LOST_ROW` can also come from someone removing or replacing the last recorded row, so check that before you accept it.

## Run in a container

```bash
docker build -t ai-governance .
docker run -p 8000:8000 -p 8501:8501 -v governance-data:/data ai-governance
```

The service runs as an unprivileged user (uid 10001) and writes only to `/data` and its home folder. A host folder mounted on `/data` must be writable by that uid. The base image is pinned by digest in the `Dockerfile`.

Behind a proxy that re-signs TLS, pass its CA as a build secret, so it is used for `pip install` only and never stored in a layer:

```bash
cp /path/to/proxy-ca.crt ./build-ca.crt      # *.crt is git- and docker-ignored
docker build --network host --secret id=build_ca,src=build-ca.crt \
  --build-arg HTTPS_PROXY=http://127.0.0.1:PORT -t ai-governance .
rm build-ca.crt
```

The CI job `container-image` builds the image, prints its size, and checks that `/health` answers, the process is not root, the ledger lands in `/data`, and `.git`, `_backup` and `tests` are absent. The image has not yet been built locally: on 2026-12-31 the build host could not download base-image layers. Only the build context was checked: `.git`, `_backup` and `tests` are excluded from it.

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

- A crash in the middle of a ledger write leaves the ledger reported as broken until someone repairs it, and repair cannot tell a lost write from a removed last row.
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
