"""
Hash-chained audit ledger.

Every row commits to the row before it, and a head file records how many rows
exist and the last hash, so edits, insertions, reordering and deletion are
detected. Set LEDGER_HMAC_KEY so that someone who can write the database but
does not hold the key cannot recompute the chain. Without the key this only
catches careless tampering. Keep a copy of the head somewhere else to catch a
restore of an older database and head together.
"""
import hashlib
import hmac
import json
import os
import sqlite3
from datetime import datetime, timezone

DB_PATH = "ledger.db"
GENESIS = "0" * 32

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
    return _digest(json.dumps(list(values), ensure_ascii=False, separators=(",", ":")))


def _write_head(count: int, last_hash: str) -> None:
    body = {"count": count, "hash": last_hash, "mac": _digest(f"{count}:{last_hash}")}
    tmp = _head_path() + ".tmp"
    with open(tmp, "w") as f:
        json.dump(body, f)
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
        _write_head(count + 1, current)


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


def log_transaction(request_id: str, tenant_id: str, action: str,
                    violation: str | None, review_status: str = "CLOSED",
                    prompt_masked: str | None = None) -> None:
    _locked(lambda c: _append(c, request_id, tenant_id, action, violation,
                              review_status, prompt_masked))


def verify_chain_integrity() -> tuple[bool, int]:
    """Return (is_intact, first_broken_row_number); the number is -1 if intact."""
    # Read rows and head under the write lock, or a concurrent writer looks like tampering.
    return _locked(_verify)


def _verify(conn) -> tuple[bool, int]:
    rows = conn.execute(
        f"SELECT {','.join(_COLUMNS)}, current_hash, review_status "
        "FROM compliance_log ORDER BY id").fetchall()

    previous, status_from_events = GENESIS, {}
    for number, row in enumerate(rows, 1):
        values, current = row[:8], row[8]
        if values[7] != previous or _row_hash(values) != current:
            return False, number
        previous = current
        request_id, action = values[1], values[3]
        if action.startswith("REVIEW_"):
            status_from_events[request_id.split(":")[0]] = action.removeprefix("REVIEW_")

    # The mutable review_status column must agree with the chained review events.
    for number, row in enumerate(rows, 1):
        expected = status_from_events.get(row[1], row[5])
        if row[9] != expected:
            return False, number

    return (True, -1) if _head_matches(len(rows), previous) else (False, len(rows) + 1)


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


def claim_release(request_id: str) -> str | None:
    """Release an approved prompt exactly once. Returns the masked prompt or None."""
    def work(conn):
        row = conn.execute(
            "SELECT tenant_id, review_status, prompt_masked FROM compliance_log "
            "WHERE request_id = ?", (request_id,)).fetchone()
        done = conn.execute("SELECT 1 FROM compliance_log WHERE request_id = ?",
                            (f"{request_id}:release",)).fetchone()
        if not row or row[1] != "APPROVED" or done:
            return None
        _append(conn, f"{request_id}:release", row[0], "RELEASED", None, "CLOSED", None)
        return row[2]
    return _locked(work)
