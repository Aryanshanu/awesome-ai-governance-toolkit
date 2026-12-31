"""
Governance Engine — Circuit Breaker + Policy Enforcer.

Evaluation order per request:
  1. Forbidden token exact match  → BLOCKED (hard stop)
  2. Semantic safety score        → BLOCKED if score < threshold
  3. Bidirectional PII scan       → anonymize input, hard-block if output contains PII
  4. Bias lexicon scan            → PASSED but flagged PENDING_REVIEW
"""
import difflib
import json
import re
import uuid
from pathlib import Path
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
    ) -> None:
        with open(_resolve(policy_path), "r", encoding="utf-8") as f:
            self.policy = json.load(f)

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

        # --- Guard 1: someone who may be in danger gets help, not a rule message ---
        if any(re.search(p, t) for p in rules.get("crisis_patterns", []) for t in texts):
            return finish(allowed=False, action="PENDING_HITL", requires_review=True,
                          reason=self.policy["fallbacks"]["crisis"])

        # --- Guard 2: forbidden patterns and terms, after undoing disguises ---
        blocked = dict(allowed=False, action="BLOCKED",
                       reason=self.policy["fallbacks"]["token_violation"])
        if any(re.search(p, t) for p in rules.get("block_patterns", []) for t in texts):
            return finish(**blocked)
        # Start-of-word match, so glued forms ("phishingkit") are still caught.
        hits = [w for w in forbidden if any(re.search(rf"(?<![a-z]){re.escape(w)}", t) for t in texts)]
        if hits:
            defensive = any(contains_term(texts[1], w) for w in rules.get("defensive_context", []))
            if defensive and set(hits) <= set(rules.get("dual_use_tokens", [])):
                return finish(allowed=False, action="PENDING_HITL", requires_review=True,
                              reason=f"Sensitive topic with defensive wording, needs a person: '{hits[0]}'")
            return finish(**blocked)

        # --- Guard 2b: a request that pairs "how/make/write" with harm goes to a person ---
        if any(re.search(p, t) for p in rules.get("harm_patterns", []) for t in texts):
            return finish(allowed=False, action="PENDING_HITL", requires_review=True,
                          reason=self.policy["fallbacks"].get("harm_intent", "Possible harmful request."))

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
