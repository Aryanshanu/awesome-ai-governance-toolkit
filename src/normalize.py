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


def variants(text: str) -> tuple[str, str]:
    """The normalised text, and a copy with in-word separators removed."""
    plain = normalize(text)
    joined = re.sub(r"(?<=[a-z])[-_.*·](?=[a-z])", "", plain)
    return plain, joined


def contains_term(text: str, term: str) -> bool:
    """Whole-word match (plural allowed), so 'lame' does not hit 'flame'."""
    return re.search(rf"(?<![a-z]){re.escape(term)}(?:s|es)?(?![a-z])", text) is not None
