"""
Optional safety classifier that runs after the rules. Off unless you configure one.

It can only tighten a decision: a prompt the rules would let through may be held
for a person or blocked. It never releases a prompt the rules stopped. If it
raises, times out or answers anything unexpected, the prompt is held.

Turn it on with either of:

* ``Sentinel(classifier=fn)`` or ``GovernanceEngine(classifier=fn)``
* ``GOVERNANCE_CLASSIFIER=package.module:function``
* ``GOVERNANCE_CLASSIFIER=https://host/classify`` (optional bearer token in
  ``GOVERNANCE_CLASSIFIER_TOKEN``)

A function takes the masked prompt and returns "allow", "review" or "block".
An HTTP service receives ``{"text": ...}`` and returns ``{"verdict": ...}``.
``GOVERNANCE_CLASSIFIER_TIMEOUT`` sets the limit in seconds (default 5).
"""
import importlib
import json
import math
import os
import threading
import urllib.request
from typing import Callable

ALLOW, REVIEW, BLOCK = "allow", "review", "block"
_VERDICTS = (ALLOW, REVIEW, BLOCK)
_MAX_REPLY = 65_536
# A hung classifier must not pile up threads without limit.
_SLOTS = threading.BoundedSemaphore(32)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect could carry the token elsewhere or turn the POST into a GET."""

    def redirect_request(self, *_args, **_kwargs):
        return None


def _timeout() -> float:
    value = float(os.environ.get("GOVERNANCE_CLASSIFIER_TIMEOUT") or 5)
    if not (math.isfinite(value) and value > 0):
        raise ValueError("GOVERNANCE_CLASSIFIER_TIMEOUT must be a positive number of seconds")
    return value


def http_classifier(url: str, token: str | None = None, timeout: float = 5) -> Callable[[str], str]:
    if not url.lower().startswith(("http://", "https://")):
        raise ValueError("The classifier URL must start with http:// or https://")
    opener = urllib.request.build_opener(_NoRedirect)

    def classify(text: str) -> str:
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        request = urllib.request.Request(
            url, data=json.dumps({"text": text}).encode(), headers=headers, method="POST")
        with opener.open(request, timeout=timeout) as reply:  # noqa: S310 - scheme checked in http_classifier
            body = reply.read(_MAX_REPLY + 1)
        if len(body) > _MAX_REPLY:
            raise ValueError("Classifier reply too large")
        return json.loads(body)["verdict"]

    return classify


def from_env() -> Callable[[str], str] | None:
    """The configured classifier, or None. A bad setting raises: never run without it."""
    spec = os.environ.get("GOVERNANCE_CLASSIFIER", "").strip()
    if not spec:
        return None
    if "://" in spec:
        return http_classifier(spec, os.environ.get("GOVERNANCE_CLASSIFIER_TOKEN"), _timeout())
    module, _, name = spec.partition(":")
    function = getattr(importlib.import_module(module), name) if name else None
    if not callable(function):
        raise ValueError("GOVERNANCE_CLASSIFIER must be a URL or module:function")
    return function


def judge(classify: Callable[[str], str], text: str) -> tuple[str, str | None]:
    """Return (verdict, failure). Any failure gives REVIEW. Waits at most the timeout."""
    try:
        limit = _timeout()
    except ValueError:
        return REVIEW, "bad timeout setting"
    if not _SLOTS.acquire(blocking=False):
        return REVIEW, "too many calls still running"
    outcome: list = []

    def run() -> None:
        try:
            outcome.append((True, classify(text)))
        except BaseException as error:  # noqa: B036, BLE001 - every failure must hold the prompt
            # The type only: a message could repeat the prompt or a token.
            outcome.append((False, type(error).__name__))
        finally:
            _SLOTS.release()

    try:
        worker = threading.Thread(target=run, daemon=True)
        worker.start()
    except RuntimeError:
        _SLOTS.release()
        return REVIEW, "could not start"
    worker.join(limit)
    if not outcome:
        return REVIEW, "timed out"
    ok, value = outcome[0]
    if not ok:
        return REVIEW, value
    if type(value) is not str or value not in _VERDICTS:
        return REVIEW, "unexpected answer"
    return value, None
