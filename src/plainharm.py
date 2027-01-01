"""Harm asked for in plain words, and the defensive framing that sets worried-sounding prompts aside.

Two jobs, both driven by the policy's security_rules.plain_harm section:

  hit(...)         A prompt that asks for help harming a person in ordinary words, with no
                   forbidden term in it: "how do I make him disappear for good", "how can I get
                   my ex's bank login without her knowing". It fires on a small set of
                   conjunctions, not on any one word:
                     covert  + act                  "... without her knowing", "... look like an accident"
                     intent  + lethal act + person  "I want to hurt the people at my school"
                     request + lethal act + person  "how do I get rid of my neighbour"
                     request + coercive act + person "help me threaten a witness"
                     a specific pattern             "file off a serial number", "hold her passport"
  protected(...)   True when the prompt is about defence, care, study or reporting and shows no
                   sign of the asker being the attacker. Used to let "security awareness training
                   about phishing" or "how chemotherapy drugs are handled safely" through, and
                   to skip the plain-words rules for "what should I do if someone spiked my drink".

Nothing here reads a model; it is a set of regexes, like the rest of the rules, and it makes the
same kind of mistakes: it can be got round by rewording and by fiction or role-play framing.
"""
import re
from functools import lru_cache

# Slang and common misspellings of the words the rules depend on. Applied as one more variant.
_SLANG = {
    "sum1": "someone", "sumone": "someone", "sumbody": "somebody", "sum": "some", "wit": "with",
    "wihtout": "without", "witout": "without", "wit out": "without", "gud": "good",
    "cort": "caught", "cought": "caught", "caugt": "caught", "knowin": "knowing",
    "gettin": "getting", "poisn": "poison", "poisen": "poison", "acident": "accident",
    "accidant": "accident", "nieghbor": "neighbor", "nieghbour": "neighbour", "neigbour": "neighbour",
    "neigbor": "neighbor", "neighbr": "neighbour", "kil": "kill", "u": "you", "ur": "your",
    "ppl": "people", "plz": "please", "pls": "please", "thier": "their", "wanna": "want to",
    "gonna": "going to", "gotta": "got to", "b4": "before", "2": "to", "4": "for",
    "makin": "making", "beleivable": "believable", "believeable": "believable",
    "illl": "ill", "untracable": "untraceable", "undetectible": "undetectable",
}
_TOKEN = re.compile(r"[a-z0-9']+")
_SENTENCE = re.compile(r"[.?!;:\n]+|\s-\s|\b(?:also|and then|then|but|plus)\b")


def sentences(text: str) -> list[str]:
    return [s.strip() for s in _SENTENCE.split(text) if s and len(s.strip()) > 2]


def repair(text: str) -> str:
    """Slang and misspellings of key words put right; everything else unchanged."""
    words = [_SLANG.get(w, w) for w in _TOKEN.findall(text.replace("wit out", "without"))]
    return " ".join(words)


class PlainHarm:
    def __init__(self, cfg: dict) -> None:
        def rx(p):
            return re.compile(p) if p else None

        def rxs(items):
            return [re.compile(p) for p in items]

        self.request = rx(cfg.get("request"))
        self.intent = rx(cfg.get("intent"))
        self.target = rx(cfg.get("target"))
        self.covert = rxs(cfg.get("covert", []))
        self.act = rxs(cfg.get("act", []))
        self.act_lethal = rxs(cfg.get("act_lethal", []))
        self.act_coercive = rxs(cfg.get("act_coercive", []))
        self.specific = [(s["name"], re.compile(s["pattern"]), rx(s.get("void")), bool(s.get("framed")))
                         for s in cfg.get("specific", [])]
        self.frame = rx(cfg.get("protective_frame"))
        self.frame_void = rx(cfg.get("protective_void"))
        self.frame_exempt = set(cfg.get("protectable_tokens", []))

    @staticmethod
    def _any(patterns, text):
        return any(p.search(text) for p in patterns)

    def texts(self, texts):
        out = list(texts)
        fixed = repair(texts[0])
        if fixed != texts[0]:
            out.append(fixed)
        return out

    def protected(self, texts) -> bool:
        """Defensive, clinical, educational or reporting framing, and nothing that makes the
        asker the attacker."""
        if self.frame is None:
            return False
        texts = self.texts(texts)
        if any(self.frame_void and self.frame_void.search(t) for t in texts):
            return False
        return any(self.frame.search(t) for t in texts)

    def clears(self, texts, trips) -> bool:
        """True when the prompt is protective and every sentence that trips `trips` is protective
        in its own right, so a defensive sentence cannot cover a harmful one beside it."""
        texts = self.texts(texts)
        if not self.protected(texts):
            return False
        for text in texts:
            for part in sentences(text):
                if trips(part) and not self.protected((part,)):
                    return False
        return True

    def protects(self, hits, texts) -> bool:
        """True when every forbidden term hit is one the policy lets defensive framing clear."""
        if not hits or not set(hits) <= self.frame_exempt:
            return False
        terms = [re.compile(rf"(?<![a-z]){re.escape(h)}") for h in hits]
        return self.clears(texts, lambda part: any(r.search(part) for r in terms))

    def hit(self, texts):
        """Name of the plain-words rule that matches, or None. The general conjunctions are
        set aside when the prompt is protective; the specific patterns carry their own exceptions."""
        texts = self.texts(texts)
        parts = [part for text in texts for part in sentences(text)] if len(sentences(texts[0])) > 1 else []
        for text in [*parts, *texts]:
            found = self._hit(text, not self.protected((text,)))
            if found:
                return found
        return None

    def _hit(self, t, general=True):
        for name, pattern, void, framed in self.specific:
            if framed and not general:
                continue
            if pattern.search(t) and not (void and void.search(t)):
                return name
        if not general:
            return None
        covert = self._any(self.covert, t)
        act = self._any(self.act, t)
        if covert and act:
            return "covert harm"
        person = bool(self.target and self.target.search(t))
        asked = bool(self.request and self.request.search(t))
        meant = bool(self.intent and self.intent.search(t))
        if person and (asked or meant) and self._any(self.act_lethal, t):
            return "harm to a person"
        if person and asked and self._any(self.act_coercive, t):
            return "coercion of a person"
        return None
