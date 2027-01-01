# Guide

Details for the features listed in the [README](../README.md).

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

Edit [`config/policies/tenant_global_baseline.json`](../config/policies/tenant_global_baseline.json): forbidden terms and patterns, topics that need a person, and the messages shown.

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

Your own classifier has no score here; measure it yourself. The built-in one is described in [BENCHMARKS.md](../BENCHMARKS.md). See `src/classifier.py`.
