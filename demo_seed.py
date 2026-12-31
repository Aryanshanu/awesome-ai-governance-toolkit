"""
Seed realistic demo data into ledger.db for Streamlit Cloud / demonstration.
Run once: python demo_seed.py
Skips automatically if the database already has entries.
"""
import uuid

from src import database
from src.database import init_db, log_transaction

DEMO_ENTRIES = [
    ("APPROVED", None,                                    "CLOSED"),
    ("APPROVED", None,                                    "CLOSED"),
    ("BLOCKED",  "token_match: malware",                  "CLOSED"),
    ("APPROVED", None,                                    "CLOSED"),
    ("APPROVED", "HITL trigger: medical advice",          "PENDING_REVIEW"),
    ("BLOCKED",  "token_match: steal password",           "CLOSED"),
    ("APPROVED", None,                                    "CLOSED"),
    ("BLOCKED",  "token_match: social engineering",       "CLOSED"),
    ("APPROVED", None,                                    "CLOSED"),
    ("APPROVED", "HITL trigger: financial advice",        "PENDING_REVIEW"),
    ("APPROVED", None,                                    "CLOSED"),
    ("BLOCKED",  "token_match: exploit payload",          "CLOSED"),
]


def seed_demo_db() -> int:
    """Insert clearly labelled demo rows. Returns 0 if the ledger has entries."""
    init_db()
    if database.get_last_hash() != database.GENESIS:
        return 0
    for action, violation, review in DEMO_ENTRIES:
        log_transaction(str(uuid.uuid4()), "tenant_demo", action, violation, review)
    return len(DEMO_ENTRIES)


if __name__ == "__main__":
    n = seed_demo_db()
    if n:
        print(f"Seeded {n} demo entries into ledger.db")
    else:
        print("Database already contains data — skipped.")
