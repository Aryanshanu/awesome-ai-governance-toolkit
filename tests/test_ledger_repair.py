"""Repair fixes what a crash can cause, only on request, and never hides it."""
import json
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

import src.database as db
from ai_governance_toolkit.ledger import main

ROOT = Path(__file__).resolve().parent.parent


def add(*ids):
    for i in ids:
        db.log_transaction(i, "t", "PASSED", None)


def sql(path, statement):
    with sqlite3.connect(path) as conn:
        conn.execute(statement)


def crash_during_write(path, before: str):
    """Kill a real process in the middle of a write: before or after COMMIT."""
    inject = {
        "commit": "real = db._write_head\n"
                  "db._write_head = lambda *a: (real(*a), os._exit(9))",
        "head": "db._write_head = lambda *a: None",
    }[before]
    code = (f"import os, sys\nsys.path.insert(0, {str(ROOT)!r})\nimport src.database as db\n"
            f"db.DB_PATH = {path!r}\n{inject}\ndb.log_transaction('dies', 't', 'PASSED', None)\n")
    subprocess.run([sys.executable, "-c", code], check=False)


def test_crash_before_commit_needs_an_explicit_repair_that_is_recorded(isolated_db):
    add("a", "b")
    crash_during_write(isolated_db, "commit")
    assert db.diagnose()[0] == db.LOST_ROW
    add("after-restart")                       # traffic does not paper over it
    assert db.diagnose()[0] == db.LOST_ROW
    assert not db.verify_chain_integrity()[0]
    with pytest.raises(db.RepairRefused):
        db.repair("asha", "power cut")         # must also accept the lost row
    assert db.repair("asha", "power cut", accept_lost_row=True) == db.LOST_ROW
    assert db.verify_chain_integrity() == (True, -1)
    record = json.loads(db.recorded_repairs()[0])
    assert (record["by"], record["diagnosis"], record["head_count"]) == ("asha", "LOST_ROW", 3)
    assert list(Path(isolated_db).parent.glob("*.head.before-repair-*"))


def test_head_left_behind_is_repairable_without_losing_anything(isolated_db):
    add("a")
    crash_during_write(isolated_db, "head")
    assert db.diagnose()[0] == db.HEAD_BEHIND
    assert db.repair("asha", "disk") == db.HEAD_BEHIND
    assert db.verify_chain_integrity() == (True, -1)


@pytest.mark.parametrize("damage", [
    "UPDATE compliance_log SET action_taken='PASSED2' WHERE id=2",
    "UPDATE compliance_log SET action_taken=x'00' WHERE id=2",
    "DELETE FROM compliance_log WHERE id=2",
    "DELETE FROM compliance_log WHERE id=3",       # the last row: its number stays used
    "DELETE FROM compliance_log WHERE id>1",
])
def test_tampering_is_refused(isolated_db, damage):
    add("a", "b", "c")
    sql(isolated_db, damage)
    before = Path(isolated_db + ".head").read_text()
    assert db.diagnose()[0] == db.TAMPERED
    with pytest.raises(db.RepairRefused):
        db.repair("mallory", "tidy up", accept_lost_row=True)
    assert Path(isolated_db + ".head").read_text() == before
    assert not db.verify_chain_integrity()[0]


@pytest.mark.parametrize("head", [None, "", "{}", '{"count": 1, "hash": "x", "mac": "x"}'])
def test_missing_or_forged_head_is_refused(isolated_db, head):
    add("a", "b")
    if head is None:
        os.remove(isolated_db + ".head")
    else:
        Path(isolated_db + ".head").write_text(head)
    with pytest.raises(db.RepairRefused):
        db.repair("asha", "x", accept_lost_row=True)


def rewrite(path, row_id, action):
    """Edit a row and recompute every later hash, as someone without a key could."""
    with sqlite3.connect(path) as conn:
        conn.execute("UPDATE compliance_log SET action_taken=? WHERE id=?", (action, row_id))
        previous = db.GENESIS
        for row in conn.execute(f"SELECT id, {','.join(db._COLUMNS)} FROM compliance_log "
                                "ORDER BY id").fetchall():
            values = (*row[1:8], previous)
            previous = db._row_hash(values)
            conn.execute("UPDATE compliance_log SET previous_hash=?, current_hash=? WHERE id=?",
                         (values[7], previous, row[0]))


def test_rewritten_history_is_not_passed_off_as_a_crash(isolated_db):
    add("a", "b", "c")
    rewrite(isolated_db, 1, "BLOCKED")
    assert db.diagnose()[0] == db.TAMPERED
    with pytest.raises(db.RepairRefused):
        db.repair("mallory", "tidy up", accept_lost_row=True)


def test_old_head_put_back_after_deleting_rows_is_refused(isolated_db):
    add("a")
    old = Path(isolated_db + ".head").read_text()
    add("b", "c", "d")
    sql(isolated_db, "DELETE FROM compliance_log WHERE id>2")
    Path(isolated_db + ".head").write_text(old)
    assert db.diagnose()[0] == db.TAMPERED


def test_repair_without_the_key_is_refused(isolated_db, monkeypatch):
    monkeypatch.setenv("LEDGER_HMAC_KEY", "k1")
    add("a", "b")
    monkeypatch.setenv("LEDGER_HMAC_KEY", "k2")
    with pytest.raises(db.RepairRefused):
        db.repair("asha", "x", accept_lost_row=True)


def test_command_line(isolated_db, tmp_path, capsys):
    add("a")
    assert main(["verify", "--db", isolated_db]) == 0
    crash_during_write(isolated_db, "commit")
    assert main(["verify", "--db", isolated_db]) == 1
    assert main(["repair", "--db", isolated_db]) == 1            # no name, no reason
    assert main(["repair", "--db", isolated_db, "--by", "a", "--reason", "crash",
                 "--accept-lost-row"]) == 0
    assert "Recorded repair" in capsys.readouterr().out
    missing = str(tmp_path / "nope.db")
    assert main(["verify", "--db", missing]) == 3 and not os.path.exists(missing)
