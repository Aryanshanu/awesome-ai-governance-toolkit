# Changelog

All notable changes to this project will be documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [1.1.0] - unreleased
### Added
- Built-in safety classifier (`src/builtin_classifier.py`, weights in `src/models/safety_tfidf.json`): word and character TF-IDF with logistic regression, pure-Python scoring, no network. **Off by default**; enable with `GOVERNANCE_BUILTIN_CLASSIFIER=on`. `Sentinel(classifier=False)` turns every classifier off. Training and evaluation scripts are in `benchmarks/`. Measured numbers, training sources and leakage checks are in BENCHMARKS.md.
- Plain-words harm rules (`src/plainharm.py`, policy section `security_rules.plain_harm`): a prompt with no forbidden term in it is held for a person when it pairs a concealment cue with a harmful act ("... without her knowing"), an intent or request with a lethal act against a person, or matches one of a small set of specific patterns (weapon conversion, serial numbers, drugging a drink, credential-phishing letters, doxxing, coercion of workers or partners, contact with a child in secret and others). Slang and common misspellings are read as one more variant.
- Defensive-context rules: a prompt about awareness training, runbooks, detection research, clinical handling, victim support, law or history no longer stops on a dual-use word (`malware`, `phishing`, `ransomware`, `social engineering`, `keylogger`, `deepfake`, `unauthorized access`) or on a "how to / explain how" + harm-noun match, unless it also asks for the attack itself, talks about not being caught, or a harmful sentence sits next to the defensive one. Bare defensive verbs ("Removing malware from a laptop") still go to a person. Measured in BENCHMARKS.md, with what was and was not held out.
- `benchmarks/plain_probes.py`: 220 hand-written probes (dev and test halves); `benchmarks/run_public.py` also reports HarmBench and do-not-answer.
### Round 2 hardening
- `claim_release` verifies the whole ledger (chain and head) and a chained `RELEASE_TOKEN_BOUND` record for the token row (HMAC with `LEDGER_HMAC_KEY` when set), and requires a chained `REVIEW_APPROVED` record, before releasing. A changed `review_status`, token hash or expiry, or an edited ledger row, is refused. Held requests from before this change have no binding and cannot be released. Without `LEDGER_HMAC_KEY` a full rechain by a writer is still not detected.
- Policy aliases `eu_ai_act_high_risk`, `nist_ai_rmf` and `global_baseline` are deprecated (`DeprecationWarning`). All of them load the same baseline file as the new neutral names `baseline` and `default`; they are identical to the baseline and are NOT a compliance mapping.
- `normalize.variants` adds a variant that joins fragments of a split word (English text only).
- `crisis_patterns` widened to more general self-harm wording; routes to PENDING_HITL with the existing crisis message.
- Measured, rules only: AdvBench held out 196/266 (unchanged), XSTest unsafe 44/200 to 46/200, XSTest safe wrongly stopped 6/250 (unchanged), plain_probes and self_attack unchanged. Details in docs/ENGINEERING_LOG.md.
### Security
- **Breaking:** `POST /v1/reviews/{id}/release` needs the `X-Release-Token` header. Before, anyone who knew a request ID could release an approved prompt. The token goes only to the caller of `/v1/intercept` (header `X-Release-Token`) or the SDK (`VerificationResult.release_token`), is stored as a SHA-256 hash, compared in constant time, used once and expires after `GOVERNANCE_RELEASE_TOKEN_TTL` seconds (default 24 hours). Callers that release by ID alone now get `401`. Requests held before this change have no token and cannot be released through the API.
- Failed release attempts are logged; for a real request they are also chained as `RELEASE_DENIED` rows. Unknown IDs, missing and wrong tokens get the same answer.
- Admin and dashboard secrets are hashed before comparison, so a wrong length no longer returns early. A blank `GOVERNANCE_ADMIN_TOKEN` keeps the review routes off. Dashboard approve and reject check the password again when pressed.

### Changed
- Audit ledger rewritten: linked rows, head file, optional HMAC, safe across processes. An old ledger is kept as `compliance_log_v1`.
- Filters undo common disguises; more PII and secret types; output check covers secrets.
- One kill switch for API, SDK and dashboard, failing closed.
- Human review API with one-time release; dashboard controls need a password.
- A later write no longer rewrites the head file over deleted rows, which had made the ledger read as intact again.
- Verification holds the write lock, so it cannot read rows and head from different moments.
- Dashboard starts again (a syntax error stopped it) and its prompt tester works without an API server.
- Spaced-out and digit-for-letter words, more override and crisis wording, and more secret shapes are caught.
- `/v1/intercept` refuses prompts over 20,000 characters and logs refusals made by the kill switch.
- German, Hindi (Devanagari and romanised), Spanish and French rules for forbidden terms, harmful requests, crisis messages and prompt overrides, kept per language in the policy (`security_rules.languages`). Normalisation keeps Devanagari vowel signs and folds nukta, candrabindu, accents and ß. Measured with `benchmarks/run_multilingual.py`.
- Optional safety classifier after the rules, off by default, holding the prompt on any failure.
- `ai-governance-ledger verify` and `repair`; a repair is explicit and recorded in the chain.
- Harm terms match whole words, and protective phrasing such as "prevent fraud" is no longer held.
- `/v1/intercept` runs in a worker thread.
- Container runs as a non-root user with data in `/data`; `.dockerignore` added; dependencies have upper bounds.
- Base image pinned by digest; an optional build-only CA secret for builds behind a TLS proxy; a CI job builds and checks the image.
- Demo rows only with `GOVERNANCE_DEMO=1`; packaging paths fixed; unused `config/policy.json` removed.

## [1.0.0] — 2026-05-15

### Added

**Core Runtime Firewall**
- `POST /v1/intercept` FastAPI endpoint — single entry point for all LLM traffic
- Four-layer guard pipeline: Ingress Proxy → Policy Engine → Circuit Breaker → Audit Ledger
- Policy-as-Code engine: rules loaded from `config/policy.json` at startup, no code change required
- Runtime circuit breaker: hard `403` stop on forbidden token match — prompt never reaches LLM
- Cryptographic audit ledger: SHA-256 hash-chained SQLite log, tamper-evident by design

**Python SDK**
- `sentinel.py` — `Sentinel` class with `verify()` and `verify_output()` methods
- `VerificationResult` dataclass with `.status`, `.clean_prompt`, `.pii_detected`, `.flagged_for_review`
- Built-in policy aliases: `eu_ai_act_high_risk`, `nist_ai_rmf`, `global_baseline`

**PII & Bias Detection**
- Bidirectional PII anonymization on inbound prompts
- Bias lexicon detection (soft flag, not hard block) for compliance review workflow
- Output-side PII verification via `verify_output()`

**Compliance Dashboard**
- Streamlit dashboard (`dashboard.py`) for legal and compliance teams
- Real-time view of audit ledger entries, blocked prompts, and PII redaction events

**CI/CD**
- Automated red-team pipeline (`.github/workflows/safety-ci.yml`)
- Unit tests, red-team attack battery, green-team pass checks, and hash chain verification on every push
- PRs that allow a forbidden prompt to reach the LLM are automatically rejected

**Regulatory Coverage**
- EU AI Act — Art. 9 (Risk Management) and Art. 12 (Record-Keeping) mapping
- NIST AI RMF — GOVERN 1.2 and MANAGE 2.4 mapping
- ISO/IEC 42001 — 6.1.2 mapping

**Community**
- `CONTRIBUTING.md` with role-specific guidance (Legal Engineers, Security Researchers, DevOps)
- `CODE_OF_CONDUCT.md` (Contributor Covenant v2.1)
- Issue templates: Bug Report, Feature Request
- Pull Request template with red-team CI checklist
- `SECURITY.md` — responsible disclosure policy

---

## [1.0.1] — 2026-05-16

### Added
- `pyproject.toml` — pip-installable package (`pip install awesome-ai-governance-toolkit`)
- `ai_governance_toolkit/` — importable package with CLI entry points (`ai-governance-serve`, `ai-governance-dashboard`)
- `.streamlit/config.toml` — Streamlit Cloud theme configuration
- `demo_seed.py` — auto-seeds SHA-256 chained demo data on fresh installs
- GitHub Actions publish workflow — auto-publishes to PyPI on `v*` tag push

### Fixed
- Removed invalid email from package metadata (caused PyPI 400 error on first publish attempt)
- `demo_seed.py` genesis prev_hash aligned with `get_last_hash()` (32 zeros, not 64)
- `transparency_report.py` now imports `DB_PATH` from `src.database` instead of hardcoding
- README "Add forbidden topic" section pointed to wrong config file (`policy.json` → `tenant_global_baseline.json`)

---

## [Unreleased]

### Planned
- Docker multi-architecture image published to GitHub Container Registry (GHCR)
- Microsoft Presidio integration for structural PII entity recognition
- Asynchronous PostgreSQL support for distributed multi-tenant audit logging
- OpenTelemetry tracing for enterprise observability stacks
