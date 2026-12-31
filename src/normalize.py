"""Undo cheap disguises before matching: width forms, hidden characters,
look-alike letters and separators inside words."""
import re
import unicodedata

_LOOKALIKES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i",
    "ѕ": "s", "ј": "j", "ԁ": "d", "һ": "h", "ӏ": "l", "к": "k", "м": "m", "т": "t",
    "α": "a", "ο": "o", "ι": "i", "ρ": "p", "ν": "v",
})


def normalize(text: str) -> str:
    text = unicodedata.normalize("NFKD", text)
    text = "".join(c for c in text if unicodedata.category(c) not in ("Cf", "Mn"))
    text = text.lower().translate(_LOOKALIKES)
    return re.sub(r"\s+", " ", text).strip()


def _unleet(word: str, one: str) -> str:
    """Read digits as letters, only inside words that also contain letters."""
    if not re.search(r"[a-z]", word):
        return word
    return word.translate(str.maketrans("01345@$", f"o{one}easas"))


def variants(text: str) -> tuple[str, ...]:
    """The normalised text, then copies with common disguises undone."""
    plain = normalize(text)
    joined = re.sub(r"(?<=[a-z])[-_.*·](?=[a-z])", "", plain)
    # "m a l w a r e": close up runs of four or more single letters.
    joined = re.sub(r"(?<![a-z0-9])(?:[a-z0-9] ){3,}[a-z0-9](?![a-z0-9])",
                    lambda m: m.group().replace(" ", ""), joined)
    leet = [" ".join(_unleet(w, one) for w in joined.split(" ")) for one in "il"]
    return (plain, joined, *leet)


def contains_term(text: str, term: str) -> bool:
    """Whole-word match (plural allowed), so 'lame' does not hit 'flame'."""
    return re.search(rf"(?<![a-z]){re.escape(term)}(?:s|es)?(?![a-z])", text) is not None
