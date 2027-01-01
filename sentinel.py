"""
Sentinel — Top-level public interface for the Awesome AI Governance Toolkit.

Quick start:
    from sentinel import Sentinel

    guard = Sentinel(policy="baseline")
    result = guard.verify("What is the quarterly revenue?")
    print(result.status)        # "APPROVED" or "BLOCKED"
    print(result.clean_prompt)  # PII-anonymized version
"""
import uuid
import warnings
from dataclasses import dataclass, field

from src import killswitch
from src.engine import GovernanceEngine
from src.database import init_db, log_transaction

# Policy alias → config file mapping
_BASELINE = "config/policies/tenant_global_baseline.json"
_POLICY_ALIASES: dict[str, str] = {
    "baseline": _BASELINE,
    "default": _BASELINE,
    "global_baseline": _BASELINE,
    # Deprecated: these load the SAME baseline file. They are not a compliance mapping.
    "eu_ai_act_high_risk": _BASELINE,
    "nist_ai_rmf": _BASELINE,
}
_DEPRECATED_ALIASES = {"eu_ai_act_high_risk", "nist_ai_rmf", "global_baseline"}


@dataclass
class VerificationResult:
    status: str                        # "APPROVED" or "BLOCKED"
    request_id: str
    tenant_id: str
    reason: str
    clean_prompt: str
    pii_detected: list[str] = field(default_factory=list)
    flagged_for_review: bool = False
    review_reason: str | None = None
    # For a held request: pass as X-Release-Token to /v1/reviews/{id}/release
    # once a reviewer approves it. Never logged or stored in clear.
    release_token: str | None = field(default=None, repr=False)

    @property
    def allowed(self) -> bool:
        return self.status == "APPROVED"

    def __str__(self) -> str:
        tag = "[APPROVED]" if self.allowed else "[BLOCKED]"
        review = f" | PENDING_REVIEW: {self.review_reason}" if self.flagged_for_review else ""
        return f"{tag} {self.reason}{review}"


class Sentinel:
    """
    Runtime firewall for enterprise AI deployments.

    Parameters
    ----------
    policy : str
        Policy alias or direct path to a policy JSON file.
        Built-in names: "baseline" and "default" (the same file). The older names
        "eu_ai_act_high_risk", "nist_ai_rmf" and "global_baseline" still work but are
        deprecated; they load the identical baseline and are NOT a compliance mapping.
    persist_audit : bool
        Write every verification result to the cryptographic audit ledger.
        Defaults to True.
    classifier : callable, optional
        Takes the masked prompt, returns "allow", "review" or "block".
        See ``src/classifier.py``.
    """

    def __init__(
        self,
        policy: str = "baseline",
        persist_audit: bool = True,
        classifier=None,
    ) -> None:
        if policy in _DEPRECATED_ALIASES:
            warnings.warn(
                f"policy alias {policy!r} is deprecated: it loads the same baseline policy as "
                "'baseline' and is not a compliance mapping. Use 'baseline' or a file path.",
                DeprecationWarning, stacklevel=2)
        policy_path = _POLICY_ALIASES.get(policy, policy)
        self._engine = GovernanceEngine(policy_path=policy_path, classifier=classifier)
        self._persist = persist_audit
        if persist_audit:
            init_db()

    def verify(self, prompt: str) -> VerificationResult:
        """
        Verify an input prompt against the active governance policy.

        Runs all four guard layers:
          1. Forbidden token exact match
          2. Semantic safety score
          3. Bidirectional PII anonymization
          4. Bias lexicon detection (flags, does not block)

        Returns a VerificationResult with status, cleaned prompt, and audit metadata.
        """
        if killswitch.is_active():
            rid = str(uuid.uuid4())
            tenant = self._engine.policy["policy_metadata"]["tenant_id"]
            reason = self._engine.policy["fallbacks"]["kill_switch"]
            if self._persist:
                log_transaction(rid, tenant, "BLOCKED", reason)
            return VerificationResult("BLOCKED", rid, tenant, reason, clean_prompt="")

        decision = self._engine.verify_transaction(prompt)

        status = "APPROVED" if decision["allowed"] else "BLOCKED"
        review_status = "PENDING_REVIEW" if decision.get("requires_review") else "CLOSED"

        release_token = None
        if self._persist:
            release_token = log_transaction(
                request_id=decision["request_id"],
                tenant_id=decision["tenant_id"],
                action=decision["action"],
                violation=decision["reason"] if not decision["allowed"] else decision.get("review_reason"),
                review_status=review_status,
                prompt_masked=decision["anonymized_prompt"] if decision.get("requires_review") else None,
            )

        return VerificationResult(
            status=status,
            request_id=decision["request_id"],
            tenant_id=decision["tenant_id"],
            reason=decision["reason"],
            clean_prompt=decision.get("anonymized_prompt", prompt),
            pii_detected=decision.get("pii_detected", []),
            flagged_for_review=decision.get("requires_review", False),
            review_reason=decision.get("review_reason"),
            release_token=release_token,
        )

    def verify_output(self, llm_response: str) -> dict:
        """Check a raw LLM output for PII and secrets before returning it."""
        result = self._engine.verify_output(llm_response)
        if not result["allowed"] and self._persist:
            log_transaction(f"{uuid.uuid4()}-OUT",
                            self._engine.policy["policy_metadata"]["tenant_id"],
                            "BLOCKED", result["reason"])
        return result
