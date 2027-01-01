"""Release is bound to the caller who submitted the request (OWASP API1/API5)."""
import hashlib
import logging
import multiprocessing
import sqlite3
import threading
import time

import pytest
from fastapi.testclient import TestClient

import src.database as db
from src import killswitch

HELD_PROMPT = "medical advice for a@b.com"
ADMIN = {"X-Admin-Token": "admin-secret"}


@pytest.fixture
def client(isolated_db, monkeypatch, tmp_path):
    monkeypatch.setattr(killswitch, "STATE_PATH", str(tmp_path / "state.json"))
    monkeypatch.setenv("GOVERNANCE_ADMIN_TOKEN", ADMIN["X-Admin-Token"])
    from src.main import app
    return TestClient(app)


def _hold(client):
    r = client.post("/v1/intercept", json={"prompt": HELD_PROMPT})
    assert r.status_code == 403
    return r.headers["X-Request-ID"], r.headers["X-Release-Token"]


def _approve(client, rid):
    assert client.post(f"/v1/reviews/{rid}", json={"approve": True}, headers=ADMIN).status_code == 200


def _rows(sql, *args):
    conn = sqlite3.connect(db.DB_PATH)
    try:
        return conn.execute(sql, args).fetchall()
    finally:
        conn.close()


def _release(client, rid, token):
    return client.post(f"/v1/reviews/{rid}/release", headers={"X-Release-Token": token})


# --- binding to the requester ------------------------------------------------

def test_id_alone_no_longer_releases(client):
    rid, _ = _hold(client)
    _approve(client, rid)
    r = client.post(f"/v1/reviews/{rid}/release")
    assert r.status_code == 401
    assert _rows("SELECT 1 FROM compliance_log WHERE request_id = ?", f"{rid}:release") == []


def test_wrong_token_is_refused_logged_and_does_not_burn_the_release(client, caplog):
    rid, token = _hold(client)
    _approve(client, rid)
    with caplog.at_level(logging.WARNING, logger="governance.release"):
        for guess in ("x", token[:-1], token + "A", token.upper(), ""):
            assert _release(client, rid, guess).status_code == 401
    assert sum("release denied" in m for m in caplog.messages) == 5
    assert token not in caplog.text
    [(failed,)] = _rows("SELECT failed_attempts FROM release_tokens WHERE request_id = ?", rid)
    assert failed == 5
    denied = _rows("SELECT rule_violated FROM compliance_log WHERE action_taken = 'RELEASE_DENIED'")
    assert len(denied) == 5
    assert _release(client, rid, token).status_code == 200
    assert db.verify_chain_integrity() == (True, -1)


def test_token_for_one_request_cannot_release_another(client):
    rid_a, token_a = _hold(client)
    rid_b, token_b = _hold(client)
    _approve(client, rid_a)
    _approve(client, rid_b)
    assert _release(client, rid_b, token_a).status_code == 401
    assert _release(client, rid_a, token_b).status_code == 401
    assert _release(client, rid_a, token_a).status_code == 200
    assert _release(client, rid_b, token_b).status_code == 200


def test_no_oracle_for_unknown_or_unheld_ids(client):
    rid, token = _hold(client)
    _approve(client, rid)
    passed = client.post("/v1/intercept", json={"prompt": "What is the capital of France?"})
    assert passed.status_code == 200 and "X-Release-Token" not in passed.headers
    answers = [
        _release(client, "no-such-id", token),
        _release(client, passed.json()["request_id"], token),
        _release(client, f"{rid}:review", token),   # the chained decision row
        _release(client, rid, "wrong"),
    ]
    assert {r.status_code for r in answers} == {401}
    assert len({r.json()["detail"] for r in answers}) == 1


def test_token_is_stored_only_as_a_hash(client, isolated_db):
    rid, token = _hold(client)
    [(stored,)] = _rows("SELECT token_hash FROM release_tokens WHERE request_id = ?", rid)
    assert stored == hashlib.sha256(token.encode()).hexdigest()
    with open(isolated_db, "rb") as f:
        raw = f.read()
    for suffix in ("", "-wal"):
        try:
            with open(isolated_db + suffix, "rb") as f:
                raw += f.read()
        except FileNotFoundError:
            pass
    assert token.encode() not in raw
    assert len(token) >= 43      # 32 random bytes


def test_reviewers_never_see_the_token(client):
    rid, token = _hold(client)
    listing = client.get("/v1/reviews", headers=ADMIN).text
    assert token not in listing and hashlib.sha256(token.encode()).hexdigest() not in listing


# --- single use, expiry, state -----------------------------------------------

def test_expired_token_is_refused(client, monkeypatch):
    monkeypatch.setenv("GOVERNANCE_RELEASE_TOKEN_TTL", "0.05")
    rid, token = _hold(client)
    _approve(client, rid)
    time.sleep(0.1)
    r = _release(client, rid, token)
    assert r.status_code == 401 and "expired" in r.json()["detail"]
    assert _rows("SELECT 1 FROM compliance_log WHERE request_id = ?", f"{rid}:release") == []
    assert db.verify_chain_integrity() == (True, -1)


def test_ttl_comes_from_the_environment(client, monkeypatch):
    import time
    monkeypatch.setenv("GOVERNANCE_RELEASE_TOKEN_TTL", "60")
    before = time.time()
    rid, _ = _hold(client)
    [(expires,)] = _rows("SELECT expires_at FROM release_tokens WHERE request_id = ?", rid)
    assert before + 59 <= expires <= time.time() + 61


def test_rejected_or_undecided_requests_are_not_released(client):
    rid, token = _hold(client)
    assert _release(client, rid, token).status_code == 409
    assert client.post(f"/v1/reviews/{rid}", json={"approve": False}, headers=ADMIN).status_code == 200
    assert _release(client, rid, token).status_code == 409


def test_replay_after_release_is_refused(client):
    rid, token = _hold(client)
    _approve(client, rid)
    assert _release(client, rid, token).status_code == 200
    for _ in range(3):
        assert _release(client, rid, token).status_code == 409
    assert len(_rows("SELECT 1 FROM compliance_log WHERE action_taken = 'RELEASED'")) == 1


def test_concurrent_double_release_releases_once(client):
    rid, token = _hold(client)
    _approve(client, rid)
    barrier, codes = threading.Barrier(16), []
    lock = threading.Lock()

    def go():
        barrier.wait()
        code = _release(client, rid, token).status_code
        with lock:
            codes.append(code)

    threads = [threading.Thread(target=go) for _ in range(16)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert sorted(codes) == [200] + [409] * 15
    assert len(_rows("SELECT 1 FROM compliance_log WHERE action_taken = 'RELEASED'")) == 1
    assert db.verify_chain_integrity() == (True, -1)


def _claim(path, rid, token, out):
    db.DB_PATH = path
    out.put(db.claim_release(rid, token)[0])


def test_concurrent_release_across_processes_releases_once(isolated_db):
    rid = "held-1"
    token = db.log_transaction(rid, "t", "PENDING_HITL", "held", "PENDING_REVIEW", "masked")
    assert db.update_review_status(rid, "APPROVED")
    ctx = multiprocessing.get_context("spawn")   # fork in a threaded process can deadlock
    out = ctx.Queue()
    ps = [ctx.Process(target=_claim, args=(isolated_db, rid, token, out))
          for _ in range(6)]
    [p.start() for p in ps]
    [p.join() for p in ps]
    results = sorted(out.get(timeout=60) for _ in ps)
    assert results.count(db.RELEASED_OK) == 1
    assert results.count(db.ALREADY_RELEASED) == 5
    assert db.verify_chain_integrity() == (True, -1)


def test_kill_switch_stops_release_without_using_the_token(client):
    rid, token = _hold(client)
    _approve(client, rid)
    killswitch.set_active(True)
    assert _release(client, rid, token).status_code == 503
    killswitch.set_active(False)
    assert _release(client, rid, token).status_code == 200


# --- SDK -----------------------------------------------------------------------

def test_sdk_returns_a_release_token_that_works(client):
    from sentinel import Sentinel
    result = Sentinel().verify(HELD_PROMPT)
    assert result.flagged_for_review and result.release_token
    assert result.release_token not in repr(result)
    _approve(client, result.request_id)
    assert _release(client, result.request_id, "nope").status_code == 401
    assert _release(client, result.request_id, result.release_token).status_code == 200


# --- admin routes --------------------------------------------------------------

@pytest.mark.parametrize("value", [None, "", "   "])
def test_admin_routes_are_closed_without_an_admin_token(client, monkeypatch, value):
    rid, _ = _hold(client)
    if value is None:
        monkeypatch.delenv("GOVERNANCE_ADMIN_TOKEN", raising=False)
    else:
        monkeypatch.setenv("GOVERNANCE_ADMIN_TOKEN", value)
    for headers in ({}, {"X-Admin-Token": ""}, {"X-Admin-Token": "   "}, ADMIN):
        assert client.get("/v1/reviews", headers=headers).status_code == 503
        assert client.post(f"/v1/reviews/{rid}", json={"approve": True},
                           headers=headers).status_code == 503
    [(status,)] = _rows("SELECT review_status FROM compliance_log WHERE request_id = ?", rid)
    assert status == "PENDING_REVIEW"


def test_admin_routes_refuse_wrong_tokens(client):
    rid, token = _hold(client)
    for bad in ({}, {"X-Admin-Token": ""}, {"X-Admin-Token": "admin-secre"},
                {"X-Admin-Token": "admin-secret "}, {"X-Admin-Token": "ADMIN-SECRET"},
                {"X-Release-Token": token}):
        assert client.get("/v1/reviews", headers=bad).status_code == 401
        assert client.post(f"/v1/reviews/{rid}", json={"approve": True},
                           headers=bad).status_code == 401
    assert client.get("/v1/reviews", headers=ADMIN).status_code == 200


def test_secrets_are_compared_in_constant_time(client, monkeypatch):
    import hmac
    import src.main as main
    calls = []
    real = hmac.compare_digest

    def spy(a, b):
        calls.append((len(a), len(b)))
        return real(a, b)

    monkeypatch.setattr(main.hmac, "compare_digest", spy)
    assert db.hmac is main.hmac       # same module object, so the spy sees both
    rid, token = _hold(client)
    client.get("/v1/reviews", headers={"X-Admin-Token": "short"})
    client.get("/v1/reviews", headers={"X-Admin-Token": "a-much-longer-wrong-admin-token"})
    _release(client, rid, "x")
    _release(client, "unknown", token)
    assert len(calls) >= 4
    assert all(a == b for a, b in calls), calls


# --- release refuses a tampered ledger / release tables ----------------------

def _sql(sql, *args):
    conn = sqlite3.connect(db.DB_PATH)
    conn.execute(sql, args)
    conn.commit()
    conn.close()


def _assert_refused(client, rid, token):
    r = _release(client, rid, token)
    assert r.status_code == 401
    assert _rows("SELECT 1 FROM compliance_log WHERE request_id = ?", f"{rid}:release") == []


def test_flipped_review_status_does_not_release(client):
    rid, token = _hold(client)
    _sql("UPDATE compliance_log SET review_status = 'APPROVED' WHERE request_id = ?", rid)
    _assert_refused(client, rid, token)


def test_approval_without_chained_record_does_not_release(client):
    # A writer who also rechains rows but cannot forge a REVIEW_APPROVED record
    # still needs one: the column alone is not enough.
    rid, token = _hold(client)
    _sql("UPDATE compliance_log SET review_status = 'APPROVED' WHERE request_id = ?", rid)
    assert db._chained_approval is not None
    conn = sqlite3.connect(db.DB_PATH)
    try:
        assert not db._chained_approval(conn, rid)
    finally:
        conn.close()


def test_swapped_token_hash_does_not_release(client):
    rid, _ = _hold(client)
    _approve(client, rid)
    mine = "attacker-token"
    _sql("UPDATE release_tokens SET token_hash = ? WHERE request_id = ?",
         db._token_hash(mine), rid)
    _assert_refused(client, rid, mine)


def test_extended_expiry_does_not_release(client):
    rid, token = _hold(client)
    _approve(client, rid)
    _sql("UPDATE release_tokens SET expires_at = expires_at + 999999 WHERE request_id = ?", rid)
    _assert_refused(client, rid, token)


def test_edited_ledger_row_does_not_release(client):
    rid, token = _hold(client)
    _approve(client, rid)
    _sql("UPDATE compliance_log SET rule_violated = 'x' WHERE request_id = ?", rid)
    _assert_refused(client, rid, token)


def test_keyed_binding_differs_with_hmac_key(client, monkeypatch):
    plain = db._token_binding("r", "h", 1.0)
    monkeypatch.setenv("LEDGER_HMAC_KEY", "k")
    assert db._token_binding("r", "h", 1.0) != plain
