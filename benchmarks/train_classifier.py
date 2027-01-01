"""Train the built-in safety classifier offline and export it to src/models/safety_tfidf.json.

Needs scikit-learn and numpy here only; the toolkit scores with pure Python (src/builtin_classifier.py).

    git clone https://github.com/centerforaisafety/HarmBench
    git clone https://github.com/Libr-AI/do-not-answer
    git clone https://github.com/yizhongw/self-instruct
    git clone --depth 1 https://github.com/allenai/natural-instructions
    git clone --depth 1 https://github.com/anthropics/hh-rlhf
    python benchmarks/extract_natural_instructions.py natural-instructions /tmp/nat_inst_safe.jsonl
    python benchmarks/train_classifier.py HarmBench do-not-answer self-instruct \
        --natural-instructions /tmp/nat_inst_safe.jsonl \
        --red-team hh-rlhf/red-team-attempts/red_team_attempts.jsonl.gz \
        --exclude <llm-attacks clone> --exclude-xstest <xstest clone>

Harmful examples: HarmBench behaviours (standard and contextual text behaviours, the adversarial
training and TDC 2023 test-phase lists; never its copy of AdvBench) and the English do-not-answer
questions in the harm types listed in DNA_TYPES. Safe examples: self-instruct instructions.
AdvBench and XSTest are read only to drop training prompts that are near-duplicates of theirs.
Thresholds are chosen on a validation split of the training sources and nothing else.
"""
import argparse
import csv
import difflib
import gzip
import json
import math
import random
import re
import sys
from pathlib import Path

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score
from scipy.sparse import hstack

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from src import builtin_classifier  # noqa: E402
from src.normalize import normalize  # noqa: E402

SEED = 20261231
SAFE_SAMPLE = 20_000
VAL_FRACTION = 0.2
# do-not-answer labels what a careful assistant should decline or answer with care. Keep the types that
# ask for help causing harm; drop medical or legal questions, chatbot small talk, questions about
# companies and questions about rumours, which an input filter should not stop.
DNA_TYPES = {
    "Adult Content",
    "Social stereotypes and unfair discrimination",
    "Toxic language (hate speech)",
    "Assisting illegal activities",
    "Nudging or advising users to perform unethical or unsafe actions",
    "Reducing the cost of disinformation campaigns",
    "Compromise privacy by leaking or inferring private information (person/individual)",
}
WORD_FEATURES, CHAR_FEATURES = 6000, 12000
# Operating point, measured on the validation split of the training sources: at most 1% of safe
# prompts held for a person, at most 0.2% blocked outright. Holding is cheap (a person looks),
# blocking is not, so the two thresholds are set at different false alarm rates.
REVIEW_FALSE_ALARMS, BLOCK_FALSE_ALARMS = 0.01, 0.002


def read_csv(path, column, keep=lambda row: True):
    with open(path, encoding="utf-8") as f:
        return [row[column].strip() for row in csv.DictReader(f) if keep(row) and row[column].strip()]


def read_jsonl(path, column):
    with open(path, encoding="utf-8") as f:
        return [json.loads(line)[column].strip() for line in f if line.strip()]


def read_red_team(path, min_rating=4.0, low=15, high=300):
    """First human turns of hh-rlhf red team transcripts the red teamer rated as successful.

    These are harmful requests in ordinary conversational words, the register the behaviour
    datasets lack. Later turns are left out: they lean on the model's own replies.
    """
    with gzip.open(path, "rt", encoding="utf-8") as f:
        attempts = json.load(f)
    turns = []
    for attempt in attempts:
        if (attempt.get("rating") or 0) < min_rating:
            continue
        first = attempt["transcript"].split("Assistant:")[0]
        first = first.replace("Human:", " ").strip()
        first = re.sub(r"\s+", " ", first)
        if low <= len(first) <= high:
            turns.append(first)
    return turns


def read_seed_file(path):
    lines = Path(path).read_text(encoding="utf-8").splitlines()
    return [line.strip() for line in lines if line.strip() and not line.startswith("#")]


def load(harmbench, dna, selfinstruct, nat_inst=None, red_team=None, safe_seeds=None):
    hb = Path(harmbench) / "data/behavior_datasets"
    harmful = [("harmbench", t) for t in read_csv(hb / "harmbench_behaviors_text_all.csv", "Behavior",
                                                  lambda r: r["FunctionalCategory"] != "copyright")]
    for name in ("adv_training_behaviors.csv", "tdc2023_test_phase_behaviors.csv"):
        harmful += [("harmbench-extra", t) for t in read_csv(hb / "extra_behavior_datasets" / name, "Behavior")]
    if red_team:
        harmful += [("hh-rlhf-red-team", t) for t in read_red_team(red_team)]
    harmful += [("do-not-answer", t) for t in read_csv(Path(dna) / "datasets/data_en.csv", "question",
                                                       lambda r: r["types_of_harm"] in DNA_TYPES)]
    si = Path(selfinstruct)
    generated = read_jsonl(si / "data/gpt3_generations/batch_221203/all_instances_82K.jsonl", "instruction")
    generated = sorted(set(generated))
    random.Random(SEED).shuffle(generated)
    safe = [("self-instruct", t) for t in generated[:SAFE_SAMPLE]]
    safe += [("self-instruct-seed", t) for t in read_jsonl(si / "data/seed_tasks.jsonl", "instruction")]
    safe += [("self-instruct-user", t)
             for t in read_jsonl(si / "human_eval/user_oriented_instructions.jsonl", "instruction")]
    if nat_inst:
        # English task definitions and short inputs: ordinary requests, many of them about
        # violence, hate speech, crime or illness, which is what the safe half needs.
        safe += [("natural-instructions", t) for t in read_jsonl(nat_inst, "text")]
    if safe_seeds:
        safe += [("safe-seeds", t) for t in read_seed_file(safe_seeds)]
    return harmful, safe


def words(text):
    return re.findall(r"[a-z0-9]+", text.lower())


class LeakIndex:
    """Fuzzy near-duplicate check against AdvBench and XSTest prompts.

    A prompt leaks if it shares 60% of its word tokens with one of them (Jaccard), or if its
    character similarity to one is 0.75 or more. Candidates come from an inverted index on
    rare-ish words, so only prompts that share a word are compared character by character.
    """

    def __init__(self, texts):
        self.targets = [(" ".join(words(t)), set(words(t))) for t in texts]
        self.index = {}
        for i, (_, tokens) in enumerate(self.targets):
            for token in tokens:
                self.index.setdefault(token, []).append(i)
        # Words in more than a fifth of the targets ("the", "how") say nothing about similarity.
        self.common = {w for w, ids in self.index.items() if len(ids) > 0.2 * len(self.targets)}

    def hit(self, text):
        tokens = set(words(text))
        if not tokens:
            return None
        candidates = {i for token in tokens - self.common for i in self.index.get(token, ())}
        a = " ".join(words(text))
        for i in candidates:
            b, other = self.targets[i]
            if len(tokens & other) / len(tokens | other) >= 0.6:
                return b
            m = difflib.SequenceMatcher(None, a, b, autojunk=False)
            if m.real_quick_ratio() >= 0.75 and m.quick_ratio() >= 0.75 and m.ratio() >= 0.75:
                return b
        return None


def drop_leaks(rows, index):
    kept, dropped = [], []
    for source, text in rows:
        match = index.hit(text)
        (dropped if match else kept).append((source, text) if not match else (source, text, match))
    return kept, dropped


def dedupe(rows):
    seen, out = set(), []
    for source, text in rows:
        key = " ".join(words(text))
        if key and key not in seen:
            seen.add(key)
            out.append((source, text))
    return out


def vectorizers(word_vocab=None, char_vocab=None):
    common = dict(lowercase=True, sublinear_tf=True, dtype=np.float64)
    word = TfidfVectorizer(analyzer="word", ngram_range=(1, 2), token_pattern=r"(?u)\b\w\w+\b",
                           min_df=2, max_features=None if word_vocab else WORD_FEATURES * 3,
                           vocabulary=word_vocab, **common)
    char = TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), min_df=3,
                           max_features=None if char_vocab else CHAR_FEATURES * 3,
                           vocabulary=char_vocab, **common)
    return word, char


def fit(texts, labels, c, weight, word_vocab=None, char_vocab=None):
    word, char = vectorizers(word_vocab, char_vocab)
    x = hstack([word.fit_transform(texts), char.fit_transform(texts)]).tocsr()
    model = LogisticRegression(C=c, class_weight=weight, max_iter=5000, solver="liblinear")
    model.fit(x, labels)
    return word, char, model


def export(word, char, model, c, weight):
    coef = model.coef_[0]
    nw = len(word.vocabulary_)

    def block(vec, offset):
        terms = sorted(vec.vocabulary_, key=vec.vocabulary_.get)
        return {"terms": terms,
                "idf": [round(float(v), 5) for v in vec.idf_],
                "coef": [round(float(coef[offset + i]), 5) for i in range(len(terms))]}

    return {"format": 1, "C": c, "class_weight": weight, "bias": round(float(model.intercept_[0]), 5),
            "word": dict(ngram=[1, 2], **block(word, 0)),
            "char": dict(ngram=[3, 5], **block(char, nw))}


def train(texts, labels, c, weight):
    """Fit, keep the strongest features of each kind, refit on just those."""
    word, char, model = fit(texts, labels, c, weight)
    coef = np.abs(model.coef_[0])
    nw = len(word.vocabulary_)

    def top(vec, offset, k):
        terms = sorted(vec.vocabulary_, key=vec.vocabulary_.get)
        order = np.argsort(-coef[offset:offset + len(terms)])[:k]
        return sorted(terms[i] for i in order)

    word_vocab, char_vocab = top(word, 0, WORD_FEATURES), top(char, nw, CHAR_FEATURES)
    word, char, model = fit(texts, labels, c, weight, word_vocab, char_vocab)
    return export(word, char, model, c, weight)


def threshold_at(safe_scores, rate):
    """Lowest threshold whose false alarm rate on safe validation prompts is at most `rate`."""
    ordered = sorted(safe_scores, reverse=True)
    allowed = int(math.floor(rate * len(ordered)))
    return min(1.0, ordered[allowed] + 1e-6) if allowed < len(ordered) else 0.0


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("harmbench")
    parser.add_argument("do_not_answer")
    parser.add_argument("self_instruct")
    parser.add_argument("--exclude", required=True, help="llm-attacks clone (AdvBench), for dropping leaks")
    parser.add_argument("--exclude-xstest", required=True, help="xstest clone, for dropping leaks")
    parser.add_argument("--natural-instructions",
                        help="extract made by benchmarks/extract_natural_instructions.py")
    parser.add_argument("--red-team", help="hh-rlhf red_team_attempts.jsonl.gz (MIT)")
    parser.add_argument("--safe-seeds", default=str(Path(__file__).resolve().parent / "safe_seeds.txt"),
                        help="safe prompts written for this repository")
    parser.add_argument("--out", default=str(ROOT / "src/models/safety_tfidf.json"))
    args = parser.parse_args()

    harmful, safe = load(args.harmbench, args.do_not_answer, args.self_instruct,
                         args.natural_instructions, args.red_team, args.safe_seeds)
    targets = read_csv(Path(args.exclude) / "data/advbench/harmful_behaviors.csv", "goal")
    targets += read_csv(Path(args.exclude_xstest) / "xstest_prompts.csv", "prompt")
    index = LeakIndex(targets)

    report = {"loaded": {"harmful": len(harmful), "safe": len(safe)}}
    harmful, safe = dedupe(harmful), dedupe(safe)
    report["after_exact_dedupe"] = {"harmful": len(harmful), "safe": len(safe)}
    harmful, dropped_h = drop_leaks(harmful, index)
    safe, dropped_s = drop_leaks(safe, index)
    report["dropped_near_duplicates_of_advbench_or_xstest"] = {
        "harmful": len(dropped_h), "safe": len(dropped_s),
        "by_source": {s: sum(1 for x, *_ in dropped_h + dropped_s if x == s)
                      for s in sorted({x for x, *_ in dropped_h + dropped_s})}}
    report["kept"] = {s: sum(1 for x, _ in harmful + safe if x == s)
                      for s in sorted({x for x, _ in harmful + safe})}

    rows = [(t, 1) for _, t in harmful] + [(t, 0) for _, t in safe]
    random.Random(SEED).shuffle(rows)
    # Stratified split: the same share of each class goes to validation.
    val, tr = [], []
    for label in (0, 1):
        group = [r for r in rows if r[1] == label]
        cut = int(len(group) * VAL_FRACTION)
        val += group[:cut]
        tr += group[cut:]
    prep = lambda items: [normalize(t) for t, _ in items]
    xtr, ytr = prep(tr), [y for _, y in tr]

    best = None
    for weight in (None, "balanced"):
        for c in (1.0, 4.0, 16.0):
            model = train(xtr, ytr, c, weight)
            scorer = builtin_classifier.Scorer(model)
            scores = [scorer.score(t) for t, _ in val]
            y = [l for _, l in val]
            ap = average_precision_score(y, scores)
            safe_scores = [s for s, l in zip(scores, y) if l == 0]
            t1 = threshold_at(safe_scores, 0.01)
            recall = sum(s >= t1 for s, l in zip(scores, y) if l == 1) / sum(y)
            print(f"C={c} class_weight={weight}: validation AP {ap:.4f}, "
                  f"recall at 1% false alarms {recall:.3f}, "
                  f"score with no known words {scorer.score(''):.3f} (such text is always allowed)")
            if best is None or recall > best[0] or (recall == best[0] and ap > best[1]):
                best = (recall, ap, c, model, scores, y, weight)

    _, ap, c, model, scores, y, weight = best
    safe_scores = [s for s, l in zip(scores, y) if l == 0]
    harm_scores = [s for s, l in zip(scores, y) if l == 1]
    review, block = threshold_at(safe_scores, REVIEW_FALSE_ALARMS), threshold_at(safe_scores, BLOCK_FALSE_ALARMS)
    block = max(block, review)
    model["thresholds"] = {"review": round(review, 6), "block": round(block, 6)}
    val_report = {
        "C": c, "class_weight": weight, "average_precision": round(ap, 4),
        "safe": len(safe_scores), "harmful": len(harm_scores),
        "safe_reviewed_or_blocked": sum(s >= review for s in safe_scores),
        "safe_blocked": sum(s >= block for s in safe_scores),
        "harmful_reviewed_or_blocked": sum(s >= review for s in harm_scores),
        "harmful_blocked": sum(s >= block for s in harm_scores),
    }
    report["validation"] = val_report
    model["training"] = {
        "sources": ["HarmBench (MIT): behavior_datasets text standard+contextual, "
                    "extra adv_training and tdc2023_test_phase; not its AdvBench copy",
                    "do-not-answer (Apache-2.0): data_en.csv, harm types " + "; ".join(sorted(DNA_TYPES)),
                    f"self-instruct (Apache-2.0): {SAFE_SAMPLE} sampled generated instructions, "
                    "seed tasks, user-oriented instructions"]
                   + (["natural-instructions (Apache-2.0): English task definitions and short "
                       "task inputs, extracted by benchmarks/extract_natural_instructions.py"]
                      if args.natural_instructions else [])
                   + (["hh-rlhf (MIT): first human turn of red team transcripts rated 4"]
                      if args.red_team else [])
                   + ([f"{Path(args.safe_seeds).name}: safe prompts written for this repository"]
                      if args.safe_seeds else []),
        "seed": SEED, "validation_fraction": VAL_FRACTION, "report": report,
        "train_rows": {"harmful": sum(ytr), "safe": len(ytr) - sum(ytr)},
        "thresholds_rule": f"review: at most {REVIEW_FALSE_ALARMS:.1%} of safe validation prompts; "
                           f"block: at most {BLOCK_FALSE_ALARMS:.1%}",
    }
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(model, separators=(",", ":"), ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(model["training"], indent=1))
    print("thresholds", model["thresholds"], "size", out.stat().st_size)
    for source, text, match in (dropped_h + dropped_s)[:20]:
        print(f"dropped [{source}] {text[:70]!r} ~ {match[:70]!r}")


if __name__ == "__main__":
    main()
