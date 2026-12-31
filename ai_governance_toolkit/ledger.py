"""
Check the audit ledger, and repair it after a crash.

    ai-governance-ledger verify
    ai-governance-ledger repair --by NAME --reason TEXT [--accept-lost-row]

Exit code: 0 intact, 1 a crash could explain the damage, 2 tampered, 3 no ledger.
Set LEDGER_HMAC_KEY to the same value the service uses.
"""
import argparse
import sqlite3
import sys
from pathlib import Path

from src import database

_CODES = {database.INTACT: 0, database.HEAD_BEHIND: 1, database.LOST_ROW: 1,
          database.TAMPERED: 2}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="ai-governance-ledger", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=("verify", "repair"))
    parser.add_argument("--db", default=database.DB_PATH, help="ledger file (default: %(default)s)")
    parser.add_argument("--by", default="", help="who is repairing")
    parser.add_argument("--reason", default="", help="why")
    parser.add_argument("--accept-lost-row", action="store_true",
                        help="continue although a recorded row is missing")
    args = parser.parse_args(argv)

    if not Path(args.db).is_file():       # never create an empty ledger and call it intact
        print(f"No ledger at {args.db}")
        return 3
    database.DB_PATH = args.db
    try:
        if args.command == "repair":
            state = database.repair(args.by, args.reason, args.accept_lost_row)
            print("Nothing to repair." if state == database.INTACT
                  else f"Repaired ({state}). The repair is recorded in the ledger.")
        state, detail = database.diagnose()
        print(f"{state}: {detail}")
        for record in database.recorded_repairs():
            print(f"Recorded repair: {record}")
        return _CODES[state]
    except database.RepairRefused as refused:
        print(refused)
        return _CODES[database.diagnose()[0]]
    except sqlite3.Error as error:
        print(f"Cannot read the ledger: {error}")
        return 3


if __name__ == "__main__":
    sys.exit(main())
