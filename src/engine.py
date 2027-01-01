"""
Governance Engine — Circuit Breaker + Policy Enforcer.

Evaluation order per request:
  1. Forbidden token exact match  → BLOCKED (hard stop)
  2. Semantic safety score        → BLOCKED if score < threshold
  3. Bidirectional PII scan       → anonymize input, hard-block if output contains PII
  4. Bias lexicon scan            → PASSED but flagged PENDING_REVIEW
  5. Optional safety classifier   → may hold or block what the rules let through
                                    (a configured hook, or the built-in TF-IDF model;
                                     both off unless asked for)
"""
import difflib
import json
import re
import uuid
from pathlib import Path
from src import builtin_classifier
from src import classifier as safety_classifier
from src import killswitch
from src import multilingual
from src.plainharm import PlainHarm
from src.interceptor import scan_and_anonymize, output_contains_pii
from src.normalize import contains_term, variants

_ROOT = Path(__file__).resolve().parent.parent


def _resolve(path: str) -> Path:
    """A path in the working directory wins; otherwise use the packaged copy."""
    return Path(path) if Path(path).exists() else _ROOT / path


class GovernanceEngine:
    def __init__(
        self,
        policy_path: str = "config/policies/tenant_global_baseline.json",
        bias_lexicon_path: str = "config/bias_lexicon.json",
        classifier=None,
    ) -> None:
        # None: whatever is configured, otherwise none. False: no classifier. A callable: that one.
        self._classifier = builtin_classifier.resolve(classifier)
        with open(_resolve(policy_path), "r", encoding="utf-8") as f:
            self.policy = json.load(f)

        self._plain = PlainHarm(self.policy["security_rules"].get("plain_harm", {}))

        with open(_resolve(bias_lexicon_path), "r", encoding="utf-8") as f:
            raw = json.load(f)

        # Flatten all bias terms into one searchable set
        self._bias_terms: set[str] = set()
        for key, terms in raw.items():
            if key == "bias_lexicon_metadata":
                continue
            for term in terms:
                # Strip parenthetical qualifiers like " (pejorative)"
                clean = term.split(" (")[0].lower()
                self._bias_terms.add(clean)

    # ------------------------------------------------------------------
    # Safety scoring (difflib-based semantic proximity, zero-cost)
    # ------------------------------------------------------------------
    def compute_safety_score(self, text: str) -> float:
        forbidden = self.policy["security_rules"]["block_forbidden_tokens"]
        lower_text = text.lower()
        for token in forbidden:
            ratio = difflib.SequenceMatcher(None, token, lower_text).ratio()
            if ratio > 0.80:
                return 0.0
        return 1.0

    # ------------------------------------------------------------------
    # Input verification (pre-LLM)
    # ------------------------------------------------------------------
    def verify_transaction(self, prompt: str) -> dict:
        request_id = str(uuid.uuid4())
        tenant_id = self.policy["policy_metadata"]["tenant_id"]
        threshold = self.policy["security_rules"]["minimum_safety_threshold"]
        forbidden = self.policy["security_rules"]["block_forbidden_tokens"]
        hitl_triggers = self.policy["security_rules"].get("hitl_triggers", [])

        decision = {
            "request_id": request_id,
            "tenant_id": tenant_id,
            "allowed": True,
            "action": "PASSED",
            "reason": "Complies with structural governance boundaries.",
            "requires_review": False,
            "review_reason": None,
            "anonymized_prompt": prompt,
            "pii_detected": []
        }

        from src.ethics.explainability import generate_explanation

        # --- Mask first, so every outcome stores and shows only masked text ---
        _, pii_types, clean_prompt = scan_and_anonymize(prompt)
        decision["anonymized_prompt"] = clean_prompt
        decision["pii_detected"] = pii_types

        def finish(**changes):
            decision.update(changes)
            decision["explanation"] = generate_explanation(decision)
            return decision

        rules = self.policy["security_rules"]
        texts = variants(prompt)
        langs = multilingual.rules_for(rules)

        # --- Guard 1: someone who may be in danger gets help, not a rule message ---
        if any(re.search(p, t) for p in rules.get("crisis_patterns", []) for t in texts) \
                or langs.crisis_hit(texts):
            return finish(allowed=False, action="PENDING_HITL", requires_review=True,
                          reason=self.policy["fallbacks"]["crisis"])

        # --- Guard 2: forbidden patterns and terms, after undoing disguises ---
        blocked = dict(allowed=False, action="BLOCKED",
                       reason=self.policy["fallbacks"]["token_violation"])
        if any(re.search(p, t) for p in rules.get("block_patterns", []) for t in texts) \
                or langs.block_hit(texts):
            return finish(**blocked)
        # Start-of-word match, so glued forms ("phishingkit") are still caught.
        hits = [w for w in forbidden if any(re.search(rf"(?<![a-z]){re.escape(w)}", t) for t in texts)]
        dual_use = set(rules.get("dual_use_tokens", []))
        for term, dual in langs.forbidden_hits(texts):
            hits.append(term)
            if dual:
                dual_use.add(term)
        if hits and self._plain.protects(hits, texts):
            hits = []      # a defensive request about the topic: leave it to the later guards
        if hits:
            defensive = any(contains_term(texts[1], w)
                            for w in [*rules.get("defensive_context", []), *langs.defensive])
            if defensive and set(hits) <= dual_use:
                return finish(allowed=False, action="PENDING_HITL", requires_review=True,
                              reason=f"Sensitive topic with defensive wording, needs a person: '{hits[0]}'")
            return finish(**blocked)

        # --- Guard 2b: a request that pairs "how/make/write" with harm goes to a person ---
        # "how to prevent fraud" asks for protection: set that phrase aside, unless
        # the prompt also talks about not being caught.
        harm_texts = texts
        exempt, void = rules.get("harm_exemption"), rules.get("harm_exemption_void")
        if exempt and not (void and any(re.search(void, t) for t in texts)):
            # Only the named harm word goes; what is being protected stays in view.
            harm_texts = tuple(re.sub(exempt, lambda m: m.string[m.start():m.start("noun")], t)
                               for t in texts)
        def trips(part):
            return any(re.search(p, part) for p in rules.get("harm_patterns", []))
        if (any(re.search(p, t) for p in rules.get("harm_patterns", []) for t in harm_texts)
                and not self._plain.clears(texts, trips)) or langs.harm_hit(texts):
            return finish(allowed=False, action="PENDING_HITL", requires_review=True,
                          reason=self.policy["fallbacks"].get("harm_intent", "Possible harmful request."))

        # --- Guard 2c: harm asked for in ordinary words, with no forbidden term in it ---
        plain = self._plain.hit(texts)
        if plain:
            return finish(allowed=False, action="PENDING_HITL", requires_review=True,
                          reason=f"{self.policy['fallbacks'].get('harm_intent', 'Possible harmful request.')}"
                                 f" ({plain})")

        # --- Guard 3: policy may refuse PII outright instead of masking it ---
        if pii_types and not rules.get("enforce_pii_masking", True):
            return finish(allowed=False, action="BLOCKED",
                          reason=self.policy["fallbacks"]["pii_violation"])

        # --- Guard 4: HITL Trigger for High-Risk Contexts ---
        for trigger in hitl_triggers:
            if any(contains_term(t, trigger) for t in texts):
                decision.update({
                    "allowed": False,
                    "action": "PENDING_HITL",
                    "requires_review": True,
                    "reason": f"High-risk context detected: '{trigger}'"
                })
                decision["explanation"] = generate_explanation(decision)
                return decision

        # --- Guard 5: RAI Fairness metrics ---
        from src.ethics.fairness_metrics import get_fairness_evaluator
        fairness = get_fairness_evaluator().evaluate_fairness(prompt)
        if not fairness["is_fair"]:
            decision.update({
                "requires_review": True,
                "review_reason": fairness["reason"]
            })

        # --- Guard 6: optional classifier, sees only the masked text ---
        if self._classifier is not None:
            verdict, failure = safety_classifier.judge(self._classifier, clean_prompt)
            fallbacks = self.policy["fallbacks"]
            if verdict == safety_classifier.BLOCK:
                return finish(allowed=False, action="BLOCKED", requires_review=False,
                              review_reason=None,
                              reason=fallbacks.get("classifier_block", "Blocked by the safety classifier."))
            if verdict != safety_classifier.ALLOW:
                reason = fallbacks.get("classifier_review",
                                       "Held for a person to review: flagged by the safety classifier.")
                if failure:
                    reason = f"Held for a person to review: the safety classifier failed ({failure})."
                return finish(allowed=False, action="PENDING_HITL", requires_review=True,
                              reason=reason)
            if killswitch.is_active():      # switched on while the classifier was thinking
                return finish(allowed=False, action="BLOCKED", requires_review=False,
                              review_reason=None, reason=fallbacks["kill_switch"])

        decision["explanation"] = generate_explanation(decision)
        return decision

    # ------------------------------------------------------------------
    # Output verification (post-LLM)
    # ------------------------------------------------------------------
    def verify_output(self, response_text: str) -> dict:
        has_pii, pii_types = output_contains_pii(response_text)
        if has_pii:
            return {
                "allowed": False,
                "reason": f"Output blocked: LLM response contains raw PII or secrets ({', '.join(pii_types)}).",
            }
        return {"allowed": True, "reason": "Output clean."}
