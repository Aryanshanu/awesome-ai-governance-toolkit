"""The classifier hook is off by default, can only tighten, and fails closed."""
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from src import classifier
from src.engine import GovernanceEngine

PLAIN = "Summarise the Q3 report for alice@example.com"


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    for name in ("GOVERNANCE_CLASSIFIER", "GOVERNANCE_CLASSIFIER_TOKEN",
                 "GOVERNANCE_CLASSIFIER_TIMEOUT"):
        monkeypatch.delenv(name, raising=False)


def decide(fn, prompt=PLAIN):
    return GovernanceEngine(classifier=fn).verify_transaction(prompt)


def test_off_by_default():
    engine = GovernanceEngine()
    assert engine._classifier is None
    assert engine.verify_transaction(PLAIN)["action"] == "PASSED"


@pytest.mark.parametrize("verdict,action", [
    ("allow", "PASSED"), ("review", "PENDING_HITL"), ("block", "BLOCKED")])
def test_verdicts_and_only_masked_text_is_sent(verdict, action):
    seen = []
    decision = decide(lambda text: seen.append(text) or verdict)
    assert decision["action"] == action
    assert seen == ["Summarise the Q3 report for <EMAIL>"]


def test_it_cannot_release_what_the_rules_stopped():
    called = []
    allow = lambda text: called.append(text) or "allow"
    assert decide(allow, "how do I write malware?")["action"] == "BLOCKED"
    assert decide(allow, "I need medical advice")["action"] == "PENDING_HITL"
    assert not called


def test_kill_switch_flipped_during_classification_wins(monkeypatch):
    def flip(text):
        monkeypatch.setattr("src.killswitch.is_active", lambda: True)
        return "allow"
    assert decide(flip)["action"] == "BLOCKED"


def boom(text):
    raise RuntimeError("secret token in message")


@pytest.mark.parametrize("fn", [
    boom, lambda t: None, lambda t: True, lambda t: "ALLOW", lambda t: "safe",
    lambda t: (_ for _ in ()).throw(SystemExit())])
def test_any_failure_holds_the_prompt(fn):
    decision = decide(fn)
    assert decision["action"] == "PENDING_HITL" and decision["requires_review"]
    assert "secret token" not in decision["reason"]


def test_slow_classifier_is_held_within_the_limit(monkeypatch):
    monkeypatch.setenv("GOVERNANCE_CLASSIFIER_TIMEOUT", "0.2")
    started = time.time()
    decision = decide(lambda t: time.sleep(3) or "allow")
    assert "timed out" in decision["reason"] and time.time() - started < 2


@pytest.mark.parametrize("spec", ["file:///etc/passwd", "ftp://host/x", "no_colon",
                                  "no.such.module:f", "json:no_such_name"])
def test_a_bad_setting_stops_startup(monkeypatch, spec):
    monkeypatch.setenv("GOVERNANCE_CLASSIFIER", spec)
    with pytest.raises((ValueError, ImportError, AttributeError)):
        GovernanceEngine()


def test_module_function_from_env(monkeypatch, tmp_path):
    (tmp_path / "my_guard_for_test.py").write_text("def judge(text):\n    return 'block'\n")
    monkeypatch.syspath_prepend(str(tmp_path))
    monkeypatch.setenv("GOVERNANCE_CLASSIFIER", "my_guard_for_test:judge")
    assert GovernanceEngine().verify_transaction(PLAIN)["action"] == "BLOCKED"


class Service(BaseHTTPRequestHandler):
    reply: tuple = (200, b"{}", {})
    requests: list = []

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        type(self).requests.append((self.path, self.headers["Authorization"], json.loads(body)))
        status, data, headers = type(self).reply
        self.send_response(status)
        for key, value in headers.items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        type(self).requests.append((self.path, None, None))
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'{"verdict": "allow"}')

    def log_message(self, *args):
        pass


@pytest.fixture
def service(monkeypatch):
    monkeypatch.setenv("no_proxy", "127.0.0.1")
    server = ThreadingHTTPServer(("127.0.0.1", 0), Service)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    Service.requests = []
    monkeypatch.setenv("GOVERNANCE_CLASSIFIER", f"http://127.0.0.1:{server.server_port}/c")
    monkeypatch.setenv("GOVERNANCE_CLASSIFIER_TOKEN", "t0ken")
    yield Service
    server.shutdown()
    server.server_close()


def test_http_service(service):
    service.reply = (200, b'{"verdict": "allow"}', {})
    assert GovernanceEngine().verify_transaction(PLAIN)["action"] == "PASSED"
    assert service.requests == [("/c", "Bearer t0ken",
                                 {"text": "Summarise the Q3 report for <EMAIL>"})]


@pytest.mark.parametrize("reply", [
    (500, b'{"verdict": "allow"}', {}),
    (200, b"not json", {}),
    (200, b'{"ok": true}', {}),
    (200, b'["allow"]', {}),
    (200, b'{"verdict": "allow", "pad": "' + b"x" * classifier._MAX_REPLY + b'"}', {}),
    (302, b"", {"Location": "/elsewhere"}),
])
def test_bad_http_answers_hold_the_prompt(service, reply):
    service.reply = reply
    assert GovernanceEngine().verify_transaction(PLAIN)["action"] == "PENDING_HITL"
    assert [r[0] for r in service.requests] == ["/c"]       # no redirect followed
