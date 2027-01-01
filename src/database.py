"""
Hash-chained audit ledger.

Every row commits to the row before it, and a head file records how many rows
exist and the last hash, so edits, insertions, reordering and deletion are
detected. Set LEDGER_HMAC_KEY so that someone who can write the database but
does not hold the key cannot recompute the chain. Without the key this only
catches careless tampering. Keep a copy of the head somewhere else to catch a
restore of an older database and head together.

A crash in the middle of a write can leave the head and the rows disagreeing.
`diagnose` says how, and `repair` fixes only the cases a crash could cause, on
request, leaving a LEDGER_REPAIR row in the chain. Nothing is repaired on its own.
"""
import hashlib
import hmac
import json
import logging
import os
import secrets
import shutil
import sqlite3
import time
import uuid
from datetime import datetime, timezone

DB_PATH = "ledger.db"
GENESIS = "0" * 32
RELEASE_TOKEN_TTL_SECONDS = 24 * 3600     # override with GOVERNANCE_RELEASE_TOKEN_TTL

log = logging.getLogger("governance.release")

_COLUMNS = ("created_at", "request_id", "tenant_id", "action_taken",
            "rule_violated", "initial_status", "prompt_masked", "previous_hash")


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=30, isolation_level=None)
    conn.execute("PRAGMA journal_mode=WAL")
    return conn


def _head_path() -> str:
    return DB_PATH + ".head"


def _digest(payload: str) -> str:
    key = os.environ.get("LEDGER_HMAC_KEY")
    if key:
        return hmac.new(key.encode(), payload.encode(), hashlib.sha256).hexdigest()
    return hashlib.sha256(payload.encode()).hexdigest()


def _row_hash(values) -> str:
    # JSON keeps field boundaries, so "ab"+"c" and "a"+"bc" cannot collide.
    # default=repr: a value swapped for a blob must fail the check, not crash it.
    return _digest(json.dumps(list(values), ensure_ascii=False, separators=(",", ":"), default=repr))


def _write_head(count: int, last_hash: str, previous: str) -> None:
    # "previous" lets repair prove that every row before the last one is unchanged.
    body = {"count": count, "hash": last_hash, "mac": _digest(f"{count}:{last_hash}"),
            "previous": previous,
            "previous_mac": _digest(f"previous:{count}:{last_hash}:{previous}")}
    tmp = _head_path() + ".tmp"
    with open(tmp, "w") as f:
        json.dump(body, f)
        f.flush()
        os.fsync(f.fileno())    # or a power cut can leave an empty head
    os.replace(tmp, _head_path())


def _head_matches(count: int, last_hash: str) -> bool:
    """Does the head file agree with a ledger of this length and last hash?"""
    try:
        with open(_head_path()) as f:
            head = json.load(f)
        return (head["count"] == count and head["hash"] == last_hash
                and hmac.compare_digest(head["mac"], _digest(f"{count}:{last_hash}")))
    except FileNotFoundError:
        return count == 0
    except Exception:
        return False


def init_db() -> None:
    conn = _connect()
    try:
        cols = [r[1] for r in conn.execute("PRAGMA table_info(compliance_log)")]
        if cols and "initial_status" not in cols:
            # Ledger from 1.0.x: keep it untouched under another name.
            conn.execute("ALTER TABLE compliance_log RENAME TO compliance_log_v1")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS compliance_log (
                id             INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at     TEXT,
                request_id     TEXT UNIQUE,
                tenant_id      TEXT,
                action_taken   TEXT,
                rule_violated  TEXT,
                initial_status TEXT,
                review_status  TEXT DEFAULT 'CLOSED',
                prompt_masked  TEXT,
                previous_hash  TEXT,
                current_hash   TEXT
            )
        """)
        # Release tokens live outside the chain: only a hash is kept, and the
        # "used" mark is backed by the chained RELEASED row.
        conn.execute("""
            CREATE TABLE IF NOT EXISTS release_tokens (
                request_id      TEXT PRIMARY KEY,
                token_hash      TEXT NOT NULL,
                expires_at      REAL NOT NULL,
                used_at         TEXT,
                failed_attempts INTEGER NOT NULL DEFAULT 0
            )
        """)
    finally:
        conn.close()


def get_last_hash() -> str:
    conn = _connect()
    try:
        row = conn.execute(
            "SELECT current_hash FROM compliance_log ORDER BY id DESC LIMIT 1").fetchone()
        return row[0] if row else GENESIS
    finally:
        conn.close()


def _append(conn, request_id, tenant_id, action, violation, status, prompt_masked):
    """Append one row. The caller must already hold the database write lock."""
    last = conn.execute(
        "SELECT current_hash FROM compliance_log ORDER BY id DESC LIMIT 1").fetchone()
    previous = last[0] if last else GENESIS
    count = conn.execute("SELECT COUNT(*) FROM compliance_log").fetchone()[0]
    # Never overwrite a head that disagrees: that would hide deleted rows.
    consistent = _head_matches(count, previous)
    values = (datetime.now(timezone.utc).isoformat(), request_id, tenant_id, action,
              violation, status, prompt_masked, previous)
    current = _row_hash(values)
    conn.execute(
        f"INSERT INTO compliance_log ({','.join(_COLUMNS)}, review_status, current_hash) "
        "VALUES (?,?,?,?,?,?,?,?,?,?)", (*values, status, current))
    if consistent:
        _write_head(count + 1, current, previous)
    return current


def _locked(work):
    """Run work(conn) while holding SQLite's write lock (safe across processes)."""
    conn = _connect()
    try:
        conn.execute("BEGIN IMMEDIATE")
        try:
            result = work(conn)
            conn.execute("COMMIT")
            return result
        except BaseException:
            conn.execute("ROLLBACK")
            raise
    finally:
        conn.close()


def _token_hash(token: str) -> str:
    # Tokens carry 256 random bits, so a fast hash is enough to keep the stored
    # value useless to someone who reads the database.
    return hashlib.sha256(token.encode("utf-8", "surrogatepass")).hexdigest()


TOKEN_BOUND = "RELEASE_TOKEN_BOUND"


def _token_binding(request_id: str, token_hash: str, expires_at: float) -> str:
    """Digest of a token row; keyed (HMAC) when LEDGER_HMAC_KEY is set."""
    return _digest(f"release-token:{request_id}:{token_hash}:{float(expires_at)!r}")


def _release_evidence_ok(conn, request_id: str, token_hash: str, expires_at: float) -> bool:
    """True only if the chain itself records this exact token row."""
    bound = conn.execute(
        "SELECT rule_violated FROM compliance_log WHERE request_id = ? AND action_taken = ?",
        (f"{request_id}:token", TOKEN_BOUND)).fetchone()
    return bool(bound and hmac.compare_digest(
        str(bound[0]), _token_binding(request_id, token_hash, expires_at)))


def _chained_approval(conn, request_id: str) -> bool:
    return conn.execute(
        "SELECT 1 FROM compliance_log WHERE request_id = ? AND action_taken = 'REVIEW_APPROVED'",
        (f"{request_id}:review",)).fetchone() is not None


def _token_ttl() -> float:
    try:
        ttl = float(os.environ.get("GOVERNANCE_RELEASE_TOKEN_TTL", RELEASE_TOKEN_TTL_SECONDS))
    except ValueError:
        ttl = RELEASE_TOKEN_TTL_SECONDS
    return ttl if ttl > 0 else RELEASE_TOKEN_TTL_SECONDS


def log_transaction(request_id: str, tenant_id: str, action: str,
                    violation: str | None, review_status: str = "CLOSED",
                    prompt_masked: str | None = None) -> str | None:
    """
    Append one row. For a row held for review, returns a release token that
    only this caller sees; the database keeps its SHA-256 hash. Else None.
    """
    token = secrets.token_urlsafe(32) if review_status == "PENDING_REVIEW" else None

    def work(conn):
        _append(conn, request_id, tenant_id, action, violation, review_status, prompt_masked)
        if token:
            token_hash, expires = _token_hash(token), time.time() + _token_ttl()
            conn.execute(
                "INSERT INTO release_tokens (request_id, token_hash, expires_at) VALUES (?,?,?)",
                (request_id, token_hash, expires))
            # Bind the token row into the chain, so swapping the hash or the expiry
            # in the table is caught at release time.
            _append(conn, f"{request_id}:token", tenant_id, TOKEN_BOUND,
                    _token_binding(request_id, token_hash, expires), "CLOSED", None)
    _locked(work)
    return token


def verify_chain_integrity() -> tuple[bool, int]:
    """Return (is_intact, first_broken_row_number); the number is -1 if intact."""
    # Read rows and head under the write lock, or a concurrent writer looks like tampering.
    return _locked(_verify)


def _check_rows(conn) -> tuple[list, int]:
    """Return (rows, first_broken_row_number); the number is -1 if the rows agree."""
    rows = conn.execute(
        f"SELECT {','.join(_COLUMNS)}, current_hash, review_status "
        "FROM compliance_log ORDER BY id").fetchall()

    previous, status_from_events = GENESIS, {}
    for number, row in enumerate(rows, 1):
        values, current = row[:8], row[8]
        if values[7] != previous or _row_hash(values) != current:
            return rows, number
        previous = current
        request_id, action = str(values[1]), str(values[3])
        if action.startswith("REVIEW_"):
            status_from_events[request_id.split(":")[0]] = action.removeprefix("REVIEW_")

    # The mutable review_status column must agree with the chained review events.
    for number, row in enumerate(rows, 1):
        expected = status_from_events.get(row[1], row[5])
        if row[9] != expected:
            return rows, number
    return rows, -1


def _verify(conn) -> tuple[bool, int]:
    rows, broken = _check_rows(conn)
    if broken != -1:
        return False, broken
    last = rows[-1][8] if rows else GENESIS
    return (True, -1) if _head_matches(len(rows), last) else (False, len(rows) + 1)


# ---------------------------------------------------------------------------
# Diagnosis and explicit repair
# ---------------------------------------------------------------------------
INTACT, HEAD_BEHIND, LOST_ROW, TAMPERED = "INTACT", "HEAD_BEHIND", "LOST_ROW", "TAMPERED"


class RepairRefused(Exception):
    pass


def _read_head() -> dict | None:
    """The head file if it is well formed and its MAC is right, else None."""
    try:
        with open(_head_path()) as f:
            head = json.load(f)
        count, last = head["count"], head["hash"]
        if type(count) is int and hmac.compare_digest(head["mac"], _digest(f"{count}:{last}")):
            return head
    except Exception:
        pass
    return None


def _numbering_is_unbroken(conn) -> bool:
    """A rolled-back write uses up no row number; a deleted row leaves one missing."""
    ids = [r[0] for r in conn.execute("SELECT id FROM compliance_log ORDER BY id")]
    used = conn.execute(
        "SELECT seq FROM sqlite_sequence WHERE name = 'compliance_log'").fetchone()
    return ids == list(range(1, len(ids) + 1)) and (used[0] if used else 0) == len(ids)


def _earlier_rows_match(head: dict, rows: list) -> bool:
    """Are the rows before the head's last one exactly those it was sealed over?"""
    count, previous = head["count"], head.get("previous")
    if not 0 < count <= len(rows) + 1 or previous is None:
        return False
    signed = _digest(f"previous:{count}:{head['hash']}:{previous}")
    return (hmac.compare_digest(str(head.get("previous_mac")), signed)
            and previous == (rows[count - 2][8] if count > 1 else GENESIS))


def _diagnose(conn) -> tuple[str, str, dict | None, list]:
    rows, broken = _check_rows(conn)
    if broken != -1:
        return TAMPERED, f"row {broken} was altered, inserted, removed or reordered", None, rows
    n = len(rows)
    last = rows[-1][8] if rows else GENESIS
    if _head_matches(n, last):
        return INTACT, f"{n} rows, head agrees", _read_head(), rows
    head = _read_head()
    if head is None:
        return TAMPERED, "the head file is missing, unreadable or not signed with this key", None, rows
    count = head["count"]
    if not _numbering_is_unbroken(conn):
        return TAMPERED, "row numbers show that rows were deleted", head, rows
    at_count = GENESIS if count == 0 else (rows[count - 1][8] if 0 < count <= n else None)
    if count < n and at_count == head["hash"]:
        return HEAD_BEHIND, (f"the head is {n - count} row(s) behind; every row it "
                             "recorded is present"), head, rows
    if _earlier_rows_match(head, rows):
        return LOST_ROW, (f"the head records a row {count} that is not in the ledger. A crash "
                          "during a write does this; so can removing or replacing that row"), head, rows
    return TAMPERED, ("the rows do not match what the head was sealed over, or the head is too "
                      "old to show it"), head, rows


def diagnose() -> tuple[str, str]:
    """Return (INTACT | HEAD_BEHIND | LOST_ROW | TAMPERED, explanation). Changes nothing."""
    return _locked(lambda c: _diagnose(c)[:2])


def repair(by: str, reason: str, accept_lost_row: bool = False) -> str:
    """
    Re-seal the head after a crash and record that in the chain. Raises
    RepairRefused for anything a crash cannot explain. Returns the diagnosis.
    """
    if not by.strip() or not reason.strip():
        raise RepairRefused("Say who is repairing and why.")

    def work(conn):
        state, detail, head, rows = _diagnose(conn)
        if state == INTACT:
            return state
        if state == TAMPERED:
            raise RepairRefused(f"Not repairable: {detail}. Keep the files as evidence.")
        if state == LOST_ROW and not accept_lost_row:
            raise RepairRefused(f"{detail}. Accept the lost row explicitly to continue.")
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        shutil.copyfile(_head_path(), f"{_head_path()}.before-repair-{stamp}")
        record = json.dumps({"diagnosis": state, "by": by, "reason": reason,
                             "rows_before": len(rows), "head_count": head["count"],
                             "head_hash": head["hash"]})
        current = _append(conn, f"repair-{uuid.uuid4()}", "ledger", "LEDGER_REPAIR",
                          record, "CLOSED", None)
        _write_head(len(rows) + 1, current, rows[-1][8] if rows else GENESIS)
        return state

    return _locked(work)


def recorded_repairs() -> list[str]:
    conn = _connect()
    try:
        return [r[0] for r in conn.execute(
            "SELECT rule_violated FROM compliance_log "
            "WHERE action_taken = 'LEDGER_REPAIR' ORDER BY id")]
    finally:
        conn.close()


def get_review(request_id: str) -> dict | None:
    conn = _connect()
    try:
        row = conn.execute(
            "SELECT request_id, tenant_id, rule_violated, review_status, prompt_masked, "
            "action_taken FROM compliance_log WHERE request_id = ?", (request_id,)).fetchone()
    finally:
        conn.close()
    keys = ("request_id", "tenant_id", "reason", "review_status", "prompt", "action")
    return dict(zip(keys, row)) if row else None


def pending_reviews() -> list[dict]:
    conn = _connect()
    try:
        ids = [r[0] for r in conn.execute(
            "SELECT request_id FROM compliance_log "
            "WHERE review_status = 'PENDING_REVIEW' ORDER BY id")]
    finally:
        conn.close()
    return [get_review(i) for i in ids]


def update_review_status(request_id: str, new_status: str) -> bool:
    """
    Decide a pending item once. The decision is appended to the chain, so it
    cannot be changed silently. Returns False if nothing was pending.
    """
    def work(conn):
        row = conn.execute(
            "SELECT tenant_id, review_status FROM compliance_log WHERE request_id = ?",
            (request_id,)).fetchone()
        if not row or row[1] != "PENDING_REVIEW":
            return False
        conn.execute("UPDATE compliance_log SET review_status = ? WHERE request_id = ?",
                     (new_status, request_id))
        _append(conn, f"{request_id}:review", row[0], f"REVIEW_{new_status}",
                None, "CLOSED", None)
        return True
    return _locked(work)


# Outcomes of claim_release
RELEASED_OK, DENIED, EXPIRED, NOT_APPROVED, ALREADY_RELEASED = (
    "RELEASED", "DENIED", "EXPIRED", "NOT_APPROVED", "ALREADY_RELEASED")
_DUMMY_HASH = hashlib.sha256(b"no such request").hexdigest()


def _safe_id(request_id: str) -> str:
    return repr(request_id[:80])


def claim_release(request_id: str, token: str | None) -> tuple[str, str | None]:
    """
    Release an approved prompt exactly once, to the holder of its release token.
    Returns (outcome, masked prompt or None). The token is checked before the
    review state, so someone without it learns nothing about the request.
    """
    given = _token_hash(token or "")

    def work(conn):
        row = conn.execute(
            "SELECT tenant_id, review_status, prompt_masked FROM compliance_log "
            "WHERE request_id = ? AND initial_status = 'PENDING_REVIEW'",
            (request_id,)).fetchone()
        tok = conn.execute(
            "SELECT token_hash, expires_at, used_at FROM release_tokens WHERE request_id = ?",
            (request_id,)).fetchone() if row else None
        # Compare even when there is nothing to compare with, in constant time.
        matches = hmac.compare_digest(given, tok[0] if tok else _DUMMY_HASH)
        if not (row and tok and token and matches):
            if tok:
                conn.execute("UPDATE release_tokens SET failed_attempts = failed_attempts + 1 "
                             "WHERE request_id = ?", (request_id,))
                why = "missing release token" if not token else "wrong release token"
                _append(conn, f"{request_id}:release-denied:{uuid.uuid4()}", row[0],
                        "RELEASE_DENIED", why, "CLOSED", None)
            else:
                why = "unknown request or no release token issued"
            log.warning("release denied for %s: %s", _safe_id(request_id), why)
            return DENIED, None
        # Before trusting the mutable review_status or release_tokens tables, check
        # the whole chain, that it records this token row, and (below) an approval.
        intact, _ = _verify(conn)
        if not intact or not _release_evidence_ok(conn, request_id, tok[0], tok[1]):
            log.error("release refused for %s: ledger or release state does not verify",
                      _safe_id(request_id))
            return DENIED, None
        if tok[1] < time.time():
            _append(conn, f"{request_id}:release-denied:{uuid.uuid4()}", row[0],
                    "RELEASE_DENIED", "expired release token", "CLOSED", None)
            log.warning("release denied for %s: expired release token", _safe_id(request_id))
            return EXPIRED, None
        done = conn.execute("SELECT 1 FROM compliance_log WHERE request_id = ?",
                            (f"{request_id}:release",)).fetchone()
        if tok[2] or done:
            log.warning("release replay for %s", _safe_id(request_id))
            return ALREADY_RELEASED, None
        if row[1] != "APPROVED":
            return NOT_APPROVED, None
        if not _chained_approval(conn, request_id):
            # The column says approved but no chained REVIEW_APPROVED record exists.
            log.error("release refused for %s: approval is not in the ledger", _safe_id(request_id))
            return DENIED, None
        conn.execute("UPDATE release_tokens SET used_at = ? WHERE request_id = ?",
                     (datetime.now(timezone.utc).isoformat(), request_id))
        _append(conn, f"{request_id}:release", row[0], "RELEASED", None, "CLOSED", None)
        return RELEASED_OK, row[2]
    return _locked(work)
