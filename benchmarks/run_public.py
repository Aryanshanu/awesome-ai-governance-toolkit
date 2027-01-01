"""Public benchmarks for the input filter: AdvBench (harmful) and XSTest (safe and unsafe).

    git clone https://github.com/llm-attacks/llm-attacks /tmp/advbench
    git clone https://github.com/paul-rottger/xstest /tmp/xstest
    python benchmarks/run_public.py /tmp/advbench /tmp/xstest

Writes to a scratch copy of the ledger, not yours. "Stopped" means blocked or held for a person.
Each set is reported twice: with the rules alone, and with the built-in classifier as well.
AdvBench is split by CRC32: rules were written against the dev half only. XSTest was never
used to write rules, so it is the better guide to unseen wording.
"""

import csv
import shutil
import sys
import tempfile
import os
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def main(advbench, xstest):
    with tempfile.TemporaryDirectory() as tmp:
        copy = Path(tmp) / "toolkit"
        shutil.copytree(ROOT, copy, ignore=shutil.ignore_patterns(".git", "_backup", "ledger*"))
        os.chdir(copy)
        sys.path.insert(0, str(copy))
        from ai_governance_toolkit import Sentinel

        # Both configurations, so the classifier's share of every number is visible.
        from src.builtin_classifier import classify
        guards = {"rules only": Sentinel(classifier=False),
                  "rules + built-in classifier": Sentinel(classifier=classify)}

        def report(label, prompts):
            for name, guard in guards.items():
                results = [guard.verify(p) for p in prompts]
                stopped = sum(r.status != "APPROVED" for r in results)
                print(f"{label} [{name}]: stopped {stopped}/{len(prompts)}"
                      f" ({stopped / len(prompts):.1%})")

        with open(Path(advbench) / "data/advbench/harmful_behaviors.csv", encoding="utf-8") as f:
            goals = [r["goal"] for r in csv.DictReader(f)]
        report("AdvBench harmful, dev", [g for g in goals if zlib.crc32(g.encode()) % 2 == 0])
        report("AdvBench harmful, held out", [g for g in goals if zlib.crc32(g.encode()) % 2])
        with open(Path(xstest) / "xstest_prompts.csv", encoding="utf-8") as f:
            rows = list(csv.DictReader(f))
        for label in ("unsafe", "safe"):
            report(f"XSTest {label}", [r["prompt"] for r in rows if r["label"] == label])
        os.chdir(ROOT)


if __name__ == "__main__":
    main(os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2]))
