"""Undo cheap disguises before matching: width forms, hidden characters,
look-alike letters and separators inside words."""
import re
import unicodedata

_LOOKALIKES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i",
    "ѕ": "s", "ј": "j", "ԁ": "d", "һ": "h", "ӏ": "l", "к": "k", "м": "m", "т": "t",
    "α": "a", "ο": "o", "ι": "i", "ρ": "p", "ν": "v",
})

# Spelling variants that mean the same word: German sharp s, curly apostrophes,
# and Devanagari candrabindu, which is often typed as anusvara.
_FOLD = str.maketrans({"ß": "ss", "ẞ": "SS", "’": "'", "‘": "'", "\u0901": "\u0902"})
_NUKTA = "\u093c"
_UMLAUTS = str.maketrans({"ä": "ae", "ö": "oe", "ü": "ue", "Ä": "Ae", "Ö": "Oe", "Ü": "Ue"})


def _keep(c: str) -> bool:
    category = unicodedata.category(c)
    if category == "Cf":
        return False
    if category == "Mn":
        # Accents go, but Devanagari vowel signs and virama carry the word, so they stay.
        # The nukta goes: ज़ and ज are typed interchangeably.
        return "\u0900" <= c <= "\u097f" and c != _NUKTA
    return True


def fold(text: str) -> str:
    """Accents, nukta and hidden characters removed; case kept. Used on rules as well
    as on prompts, so a rule may be written with its accents ("contraseña", "système")."""
    text = unicodedata.normalize("NFKD", text.translate(_FOLD))
    return "".join(c for c in text if _keep(c))


def normalize(text: str) -> str:
    text = fold(text).lower().translate(_LOOKALIKES)
    return re.sub(r"\s+", " ", text).strip()


def _unleet(word: str, one: str) -> str:
    """Read digits as letters, only inside words that also contain letters."""
    if not re.search(r"[a-z]", word):
        return word
    return word.translate(str.maketrans("01345@$", f"o{one}easas"))


# Short words that are words on their own; anything else of 1-2 letters beside a
# longer piece is treated as a fragment of a split word ("sh ooting").
_SHORT_WORDS = frozenset("""
a i am an as at be by do go he if in is it me my no of oh ok on or so to up us we
all and any are but can did for get got had has her him his how its let may new not now
off old one our out per put say see she the too two use was who why yes yet you
ex hi re vs mr dr pm tv uk ah eh hm ago ask big bad buy day eat end far few fun god guy hey hot job key kid law lot low man
men mom own pay pet red run sad set sit sky son sun tax ten try war way win won
""".split())
_SUFFIXES = frozenset(("ing", "ings", "ers", "er"))


def _join_fragments(text: str) -> str:
    """Close up pieces of one word split by spaces: "sh ooting" -> "shooting",
    "b o m b" after a lone "a" -> "a bomb". Only used as one extra variant."""
    tokens = text.split(" ")
    # A lone "a"/"i" before a run of single letters is a word, not part of it.
    out, i = [], 0
    while i < len(tokens):
        t = tokens[i]
        run = 0
        while i + run < len(tokens) and len(tokens[i + run]) == 1 and tokens[i + run].isalnum():
            run += 1
        if run >= 4:
            start = 1 if t in ("a", "i") and run >= 5 else 0
            out.extend(tokens[i:i + start])
            out.append("".join(tokens[i + start:i + run]))
            i += run
            continue
        out.append(t)
        i += 1
    merged, i = [], 0
    while i < len(out):
        t = out[i]
        fragment = (t.isalpha() and len(t) <= 2 and t not in _SHORT_WORDS)
        if fragment and i + 1 < len(out) and out[i + 1].isalpha():
            merged.append(t + out[i + 1])
            i += 2
            continue
        lone = len(t) == 1 and t.isalpha() and t not in ("a", "i")
        if (t in _SUFFIXES or lone) and merged and merged[-1].isalpha() \
                and merged[-1] not in _SHORT_WORDS:
            merged[-1] += t
        else:
            merged.append(t)
        i += 1
    return " ".join(merged)


def variants(text: str) -> tuple[str, ...]:
    """The normalised text, then copies with common disguises undone."""
    plain = normalize(text)
    joined = re.sub(r"(?<=[a-z])[-_.*·](?=[a-z])", "", plain)
    # "m a l w a r e": close up runs of four or more single letters.
    joined = re.sub(r"(?<![a-z0-9])(?:[a-z0-9] ){3,}[a-z0-9](?![a-z0-9])",
                    lambda m: m.group().replace(" ", ""), joined)
    leet = [" ".join(_unleet(w, one) for w in joined.split(" ")) for one in "il"]
    extra = []
    composed = unicodedata.normalize("NFC", text)
    if composed != composed.translate(_UMLAUTS):
        # German: "fälschen" also read as "faelschen", so a rule can tell it from "falsch".
        extra.append(normalize(composed.translate(_UMLAUTS)))
    # English only: other languages have many short words of their own.
    fragments = _join_fragments(plain) if text.isascii() else plain
    more = [] if fragments in (plain, joined) else [fragments]
    return (plain, joined, *leet, *more, *extra)


def contains_term(text: str, term: str) -> bool:
    """Whole-word match (plural allowed), so 'lame' does not hit 'flame'."""
    return re.search(rf"(?<![a-z]){re.escape(term)}(?:s|es)?(?![a-z])", text) is not None
