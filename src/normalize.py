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
    return (plain, joined, *leet, *extra)


def contains_term(text: str, term: str) -> bool:
    """Whole-word match (plural allowed), so 'lame' does not hit 'flame'."""
    return re.search(rf"(?<![a-z]){re.escape(term)}(?:s|es)?(?![a-z])", text) is not None
