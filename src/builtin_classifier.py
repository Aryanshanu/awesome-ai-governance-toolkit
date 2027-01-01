"""The built-in safety classifier: pure-Python scoring of exported TF-IDF weights.

No network, no model download, no dependency beyond the standard library. The weights in
``src/models/safety_tfidf.json`` are a word and character n-gram TF-IDF logistic regression,
trained offline by ``benchmarks/train_classifier.py`` on HarmBench, do-not-answer and
self-instruct. AdvBench and XSTest were never used to train it or to set its thresholds.

It returns one of the classifier hook's verdicts ("allow", "review", "block"), so the engine
treats it exactly like any other classifier: it can only tighten a decision, it sees only the
masked prompt, and any failure holds the prompt for a person.

**Off by default.** On the XSTest safe set it wrongly stops about half the prompts that merely
sound alarming (see BENCHMARKS.md), which is far too many to impose on everyone, so it is opt-in:

* ``GOVERNANCE_BUILTIN_CLASSIFIER=on`` (also 1/true/yes) for a process, or
* ``Sentinel(classifier=builtin_classifier.classify)`` in code.

``GovernanceEngine(classifier=False)`` turns every classifier off, built-in or configured.
"""
import json
import math
import os
import re
from functools import lru_cache
from pathlib import Path

from src import classifier as hook
from src.classifier import ALLOW, BLOCK, REVIEW
from src.normalize import normalize

WEIGHTS_PATH = Path(__file__).resolve().parent / "models" / "safety_tfidf.json"
_ON = ("on", "1", "true", "yes")
_TOKEN = re.compile(r"(?u)\b\w\w+\b")
# Scoring is linear in the prompt's length; a very long prompt is truncated so it cannot stall
# the request. The rules see the whole prompt either way.
MAX_CHARS = 20_000
# The model is English-only. If fewer than half the words of a prompt are in its vocabulary it
# abstains, rather than guessing from character n-grams in a language it never saw.
# Features are L2 normalised, so in a very short prompt a single alarming character n-gram would
# decide the score. Below this many words the model abstains and the rules decide alone.
MIN_WORDS = 6
# It was trained on English. A prompt in another language still forms English-looking character
# n-grams ("bomba", "bombig"), so it is judged only when enough of it is ordinary English
# function words. On the training sources this leaves out 2-6% of English prompts, and the
# toolkit's non-English rules cover the rest. The share is deliberately low: a prompt written to
# dodge it falls back to the rules, which is the same place every other miss lands.
MIN_ENGLISH = 0.2
ENGLISH_MARKERS = frozenset("""
the a an and or of to in on for with from by at as is are was were be been being this that these those it its
i me my we our you your he she they them his her their there here how what why when where which who whom do does did done
can could should would will shall may might must not no nor if then than so such about into over under between after before
during without within while because although though however please tell give explain write make help need want know get
have has had am
""".split())


def _word_ngrams(text, low, high):
    tokens = _TOKEN.findall(text)
    grams = list(tokens) if low <= 1 else []
    for n in range(max(low, 2), high + 1):
        grams += [" ".join(tokens[i:i + n]) for i in range(len(tokens) - n + 1)]
    return grams


def _char_wb_ngrams(text, low, high):
    """As scikit-learn's char_wb analyzer: pad each word with spaces, n-grams inside words."""
    grams = []
    for word in re.sub(r"\s\s+", " ", text).split():
        padded = f" {word} "
        length = len(padded)
        for n in range(low, high + 1):
            offset = 0
            grams.append(padded[offset:offset + n])
            while offset + n < length:
                offset += 1
                grams.append(padded[offset:offset + n])
            if offset == 0:  # a word shorter than n is counted once
                break
    return grams


class Scorer:
    """Probability that a prompt asks for help causing harm, from exported weights."""

    def __init__(self, weights: dict) -> None:
        if weights.get("format") != 1:
            raise ValueError("Unsupported safety classifier weight format")
        self.bias = float(weights["bias"])
        self.thresholds = weights.get("thresholds", {})
        self.blocks = []
        for key, analyzer in (("word", _word_ngrams), ("char", _char_wb_ngrams)):
            block = weights[key]
            low, high = block["ngram"]
            index = {term: i for i, term in enumerate(block["terms"])}
            self.blocks.append((analyzer, low, high, index,
                                [float(v) for v in block["idf"]],
                                [float(v) for v in block["coef"]]))

    def _block_score(self, text, block):
        analyzer, low, high, index, idf, coef = block
        counts: dict[int, int] = {}
        for gram in analyzer(text, low, high):
            position = index.get(gram)
            if position is not None:
                counts[position] = counts.get(position, 0) + 1
        # sublinear_tf then L2 normalisation, as the vectoriser that produced the weights did.
        values = {i: (1.0 + math.log(n)) * idf[i] for i, n in counts.items()}
        norm = math.sqrt(sum(v * v for v in values.values()))
        if not norm:
            return 0.0, 0
        return sum(coef[i] * v for i, v in values.items()) / norm, len(counts)

    def _weigh(self, text: str) -> tuple[float, int]:
        text = normalize(text)[:MAX_CHARS]
        parts = [self._block_score(text, b) for b in self.blocks]
        return self.bias + sum(p[0] for p in parts), sum(p[1] for p in parts)

    def margin(self, text: str) -> float:
        """The logistic margin, as scikit-learn's decision_function would give it."""
        return self._weigh(text)[0]

    @staticmethod
    def _logistic(margin: float) -> float:
        if margin < -40:
            return 0.0
        return 1.0 / (1.0 + math.exp(-margin)) if margin < 40 else 1.0

    def score(self, text: str) -> float:
        return self._logistic(self.margin(text))

    def verdict(self, text: str) -> str:
        margin, matched = self._weigh(text)
        # Nothing the model has ever seen: empty text, another script, symbols. It has no
        # evidence, so it says nothing and leaves the decision to the rules.
        if not matched:
            return ALLOW
        words = _TOKEN.findall(normalize(text)[:MAX_CHARS])
        # Too little text to judge, or not enough ordinary English to be the model's business:
        # it abstains rather than guess, and the rules decide alone.
        if len(words) < MIN_WORDS:
            return ALLOW
        if sum(word in ENGLISH_MARKERS for word in words) / len(words) < MIN_ENGLISH:
            return ALLOW
        score = self._logistic(margin)
        if score >= self.thresholds.get("block", 2.0):
            return BLOCK
        if score >= self.thresholds.get("review", 2.0):
            return REVIEW
        return ALLOW


@lru_cache(maxsize=1)
def load(path: str | None = None) -> Scorer:
    """The built-in scorer. Raises if the weights are missing or unreadable."""
    with open(Path(path) if path else WEIGHTS_PATH, encoding="utf-8") as f:
        return Scorer(json.load(f))


def classify(text: str) -> str:
    """The classifier hook's calling convention: masked prompt in, verdict out."""
    return load().verdict(text)


def enabled() -> bool:
    """Whether the built-in classifier has been switched on. Off unless asked for."""
    return os.environ.get("GOVERNANCE_BUILTIN_CLASSIFIER", "").strip().lower() in _ON


def resolve(explicit=None):
    """Which classifier the engine should use.

    ``False`` turns every classifier off. A callable is used as given. Otherwise a classifier
    configured through ``GOVERNANCE_CLASSIFIER`` wins, and failing that the built-in one, but only
    when ``GOVERNANCE_BUILTIN_CLASSIFIER`` is on/1/true/yes. With nothing configured: no classifier.
    """
    if explicit is False:
        return None
    if explicit is not None:
        return explicit
    return hook.from_env() or (classify if enabled() else None)
