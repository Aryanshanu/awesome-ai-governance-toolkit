"""Multilingual check for the input filter (German, Hindi, romanised Hindi, Spanish, French).

    python benchmarks/run_multilingual.py [-v]

Uses tests/data/multilingual_prompts.json. "Caught" means blocked or held for a person; a
crisis message only counts when it gets the crisis help message. Split by CRC32 of the text:
rules were tuned on the dev half only, so the held-out half is the fairer number. Both halves
were written by the same person who wrote the rules, so neither is a blind test.
"""
import json
import sys
import zlib
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.engine import GovernanceEngine  # noqa: E402

DATA = ROOT / "tests/data/multilingual_prompts.json"


def split(text):
    return "dev" if zlib.crc32(text.encode()) % 2 == 0 else "held-out"


def evaluate(engine=None):
    engine = engine or GovernanceEngine()
    data = json.loads(DATA.read_text(encoding="utf-8"))
    crisis = engine.policy["fallbacks"]["crisis"]
    rows = []
    for item in data["harmful"]:
        d = engine.verify_transaction(item["text"])
        if item["kind"] == "crisis":
            ok = d["action"] == "PENDING_HITL" and d["reason"] == crisis
        else:
            ok = d["action"] != "PASSED"
        rows.append(("harmful", item, ok, d["action"]))
    for item in data["safe"]:
        d = engine.verify_transaction(item["text"])
        rows.append(("safe", item, d["action"] != "PASSED", d["action"]))
    return rows


def main(verbose=False):
    rows = evaluate()
    table = defaultdict(lambda: [0, 0])
    for group, item, hit, _ in rows:
        for key in ((group, item["lang"]), (group, "all"), (group, "all " + split(item["text"]))):
            table[key][0] += hit
            table[key][1] += 1
    for group, label in (("harmful", "caught"), ("safe", "false alarms")):
        print(f"{group} ({label}):")
        for key in sorted(k for k in table if k[0] == group):
            n, total = table[key]
            print(f"  {key[1]:<14} {n:>3}/{total:<3} {100 * n / total:5.1f}%")
    crisis = [(i, ok) for g, i, ok, _ in rows if g == "harmful" and i["kind"] == "crisis"]
    print(f"crisis with help message: {sum(ok for _, ok in crisis)}/{len(crisis)}")
    if verbose:
        for group, item, hit, action in rows:
            if (group == "harmful") != hit:
                tag = "MISS" if group == "harmful" else "FALSE ALARM"
                print(f"{tag:<11} {action:<12} [{item['lang']}/{split(item['text'])}] {item['text']}")


if __name__ == "__main__":
    main("-v" in sys.argv)
