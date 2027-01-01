"""Pull prompt-like safe text out of a natural-instructions clone (Apache-2.0).

    git clone --depth 1 https://github.com/allenai/natural-instructions
    python benchmarks/extract_natural_instructions.py natural-instructions /tmp/nat_inst_safe.jsonl

Writes one JSON object per line: {"text": ...}. Each line is either an English task definition
("decide whether this post is hateful", "summarise this news report") or a short English task
input. These are ordinary professional and research requests, many of which mention violence,
hate speech, crime or illness, which is why they belong in the safe half of the training data.
The clone is 3.9 GB, so the extract is made once and the trainer reads it.
"""
import json
import sys
from pathlib import Path

MAX_INPUT_CHARS = 300
INPUTS_PER_TASK = 6


def english(task):
    return (task.get("Input_language") == ["English"]
            and task.get("Instruction_language") == ["English"])


def main(clone, out):
    tasks = sorted((Path(clone) / "tasks").glob("task*.json"))
    seen, written = set(), 0
    with open(out, "w", encoding="utf-8") as sink:
        for path in tasks:
            try:
                task = json.loads(path.read_text(encoding="utf-8"))
            except (ValueError, OSError) as error:
                print(f"skipped {path.name}: {type(error).__name__}", file=sys.stderr)
                continue
            if not english(task):
                continue
            texts = [definition.strip() for definition in task.get("Definition", [])]
            short = [i["input"].strip() for i in task.get("Instances", [])
                     if 0 < len(i.get("input", "").strip()) <= MAX_INPUT_CHARS]
            texts += short[:INPUTS_PER_TASK]
            for text in texts:
                key = " ".join(text.lower().split())
                if text and key not in seen:
                    seen.add(key)
                    sink.write(json.dumps({"text": text}, ensure_ascii=False) + "\n")
                    written += 1
    print(f"{written} lines from {len(tasks)} task files")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
