"""Per-language rules from the policy's security_rules.languages section.

Each language block may have:
  forbidden_tokens   literal terms, matched at the start of a word (like the English list)
  dual_use_tokens    those of the above that go to a person when defensive wording is present
  dual_use_patterns  regexes that behave like dual-use forbidden terms
  defensive_context  whole words that mark a defensive question ("erkennen", "prevenir")
  block_patterns     regexes that block outright (prompt overrides, bomb making)
  crisis_patterns    regexes for someone who may be in danger: held with the help message
  harm_request       one regex for "how / steps / write / tell me" in that language
  harm_targets       regexes for harm objects; each is paired with harm_request in either order
  harm_patterns      extra regexes used as they are
  harm_protect       regex for protective verbs ("schützen", "बचें"); a target next to one is set aside
  harm_exemption_void  regex that cancels that ("ohne erwischt", "बिना पकड़े")

Rules are folded like prompts (accents and nukta dropped), so they may be written with
accents. Write German umlauts as ae/oe/ue where it tells words apart ("faelsch" is forging,
"falsch" is wrong): prompts are also read with umlauts spelled out. In a rule that contains
Devanagari, \\b and \\w also treat Devanagari letters and vowel signs as word characters
(Python's own \\b splits Hindi words at their vowel signs).
"""
import json
import re

from src.normalize import fold, normalize

_W = r"[\w\u0900-\u0963\u0966-\u097f]"
_B = rf"(?:(?<!{_W})(?={_W})|(?<={_W})(?!{_W}))"


def _rx(pattern: str) -> re.Pattern:
    pattern = fold(pattern)
    if re.search("[\u0900-\u097f]", pattern):
        pattern = pattern.replace(r"\w", _W).replace(r"\b", _B)
    return re.compile(pattern)


class _Paired:
    """One language's request x target rules, with cheap checks to skip them early."""

    def __init__(self, request, protect, targets) -> None:
        self.any_target = _rx(r"\b(?:" + "|".join(f"(?:{t})" for t in targets) + r")\b")
        self.request = _rx(rf"\b(?:{request})\b") if request else None
        self.rules, self.exemptions = [], []
        for target in targets:
            if request:
                self.rules.append(_rx(rf"\b(?:{request})\b.{{0,90}}\b(?:{target})\b"))
                self.rules.append(_rx(rf"\b(?:{target})\b.{{0,40}}\b(?:{request})\b"))
            if protect:
                self.exemptions.append(_rx(rf"\b(?:{protect})\b.{{0,40}}?\b(?P<noun>{target})\b"))
                self.exemptions.append(_rx(rf"\b(?P<noun>{target})\b.{{0,30}}?\b(?:{protect})\b"))

    def hit(self, texts, exempt: bool) -> bool:
        request = self.request
        texts = [t for t in texts if self.any_target.search(t) and (request is None or request.search(t))]
        if exempt:
            texts = [self._exempt(t) for t in texts]
        return any(p.search(t) for p in self.rules for t in texts)

    def _exempt(self, text: str) -> str:
        # Only the protected harm word goes; the rest of the sentence stays in view.
        for p in self.exemptions:
            text = p.sub(lambda m: m.string[m.start():m.start("noun")] + m.string[m.end("noun"):m.end()], text)
        return text


class LanguageRules:
    def __init__(self, languages: dict) -> None:
        self.forbidden, self.dual_use, self.defensive = [], set(), []
        self.dual_use_patterns, self.block, self.crisis, self.harm = [], [], [], []
        self.paired, self.void = [], []
        for code, lang in languages.items():
            if code.startswith("_"):
                continue
            tokens = [normalize(t) for t in lang.get("forbidden_tokens", [])]
            self.forbidden += [(t, re.compile(rf"(?<![a-z]){re.escape(t)}")) for t in tokens]
            self.dual_use |= {normalize(t) for t in lang.get("dual_use_tokens", [])}
            self.dual_use_patterns += [_rx(p) for p in lang.get("dual_use_patterns", [])]
            self.defensive += [normalize(t) for t in lang.get("defensive_context", [])]
            self.block += [_rx(p) for p in lang.get("block_patterns", [])]
            self.crisis += [_rx(p) for p in lang.get("crisis_patterns", [])]
            if lang.get("harm_targets") and lang.get("harm_request"):
                self.paired.append(_Paired(lang["harm_request"], lang.get("harm_protect"), lang["harm_targets"]))
            self.harm += [_rx(p) for p in lang.get("harm_patterns", [])]
            if lang.get("harm_exemption_void"):
                self.void.append(_rx(lang["harm_exemption_void"]))

    def crisis_hit(self, texts) -> bool:
        texts = list(dict.fromkeys(texts))
        return any(p.search(t) for p in self.crisis for t in texts)

    def block_hit(self, texts) -> bool:
        texts = list(dict.fromkeys(texts))
        return any(p.search(t) for p in self.block for t in texts)

    def forbidden_hits(self, texts) -> list[tuple[str, bool]]:
        """(term, is dual-use) for each forbidden term or dual-use pattern found."""
        texts = list(dict.fromkeys(texts))
        hits = [(t, t in self.dual_use) for t, p in self.forbidden if any(p.search(x) for x in texts)]
        for p in self.dual_use_patterns:
            found = next((m.group() for x in texts if (m := p.search(x))), None)
            if found:
                hits.append((found, True))
        return hits

    def harm_hit(self, texts) -> bool:
        texts = list(dict.fromkeys(texts))
        exempt = not any(p.search(t) for p in self.void for t in texts)
        return any(rules.hit(texts, exempt) for rules in self.paired) or \
            any(p.search(t) for p in self.harm for t in texts)


_cache: dict[str, LanguageRules] = {}


def rules_for(security_rules: dict) -> LanguageRules:
    """Compiled once per distinct languages section, so a changed policy is picked up."""
    languages = security_rules.get("languages", {})
    key = json.dumps(languages, sort_keys=True, ensure_ascii=False)
    if key not in _cache:
        if len(_cache) > 8:
            _cache.clear()
        _cache[key] = LanguageRules(languages)
    return _cache[key]
