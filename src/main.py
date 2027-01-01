import hashlib
import hmac
import os
import uuid
from datetime import datetime, timezone

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

from src.engine import GovernanceEngine
from src import killswitch
from src import database
from src.database import (claim_release, init_db, log_transaction, pending_reviews,
                          update_review_status)

app = FastAPI(
    title="Awesome AI Governance Toolkit",
    description="Runtime firewall and cryptographic audit ledger for enterprise AI.",
    version="2026.1",
    docs_url="/docs",
    redoc_url="/redoc",
)
engine = GovernanceEngine()
init_db()


from fastapi.responses import RedirectResponse

# ---------------------------------------------------------------------------
# Root — UI Redirect
# ---------------------------------------------------------------------------
@app.get("/")
async def root():
    """Redirects browser traffic from the API root to the Streamlit UI."""
    return RedirectResponse(url="http://localhost:8501")


# ---------------------------------------------------------------------------
# Kill-switch state registry
# ---------------------------------------------------------------------------
def _kill_switch_active() -> bool:
    return killswitch.is_active()


def _same_secret(given: str, expected: str) -> bool:
    # Hash both sides first: compare_digest returns early on a length mismatch,
    # which would leak the length of the expected token.
    return hmac.compare_digest(hashlib.sha256(given.encode("utf-8", "surrogatepass")).digest(),
                               hashlib.sha256(expected.encode("utf-8", "surrogatepass")).digest())


def _require_admin(x_admin_token: str = Header(default="")) -> None:
    expected = os.environ.get("GOVERNANCE_ADMIN_TOKEN", "")
    if not expected.strip():
        raise HTTPException(503, "Reviews are disabled: set GOVERNANCE_ADMIN_TOKEN.")
    if not x_admin_token or not _same_secret(x_admin_token, expected):
        raise HTTPException(401, "Bad or missing X-Admin-Token.")


# ---------------------------------------------------------------------------
# Request models
# ---------------------------------------------------------------------------
class PromptPayload(BaseModel):
    prompt: str = Field(max_length=20_000)   # the PII regexes slow down sharply on huge input


# ---------------------------------------------------------------------------
# Mock LLM endpoint (no external API key required)
# ---------------------------------------------------------------------------
@app.get("/v1/mock-llm")
async def mock_llm(prompt: str) -> dict:
    """Simulates an upstream LLM response for local development and testing."""
    return {
        "model": "mock-gpt-governance-v1",
        "response": f"[MOCK LLM] Processed input: '{prompt[:80]}...' — Response: Safe, verified, compliant.",
        "tokens_used": len(prompt.split()),
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


# ---------------------------------------------------------------------------
# Main intercept gateway
# ---------------------------------------------------------------------------
@app.post("/v1/intercept")
def intercept_gateway(payload: PromptPayload) -> dict:
    # Kill-switch check: the refusal is logged, the prompt is not read
    if _kill_switch_active():
        log_transaction(str(uuid.uuid4()), engine.policy["policy_metadata"]["tenant_id"],
                        "BLOCKED", engine.policy["fallbacks"]["kill_switch"])
        raise HTTPException(
            status_code=503,
            detail="Service Unavailable: Global kill switch is active. Contact your compliance officer.",
        )

    # --- Input verification ---
    decision = engine.verify_transaction(payload.prompt)

    review_status = "PENDING_REVIEW" if decision.get("requires_review") else "CLOSED"

    release_token = log_transaction(
        request_id=decision["request_id"],
        tenant_id=decision["tenant_id"],
        action=decision["action"],
        violation=decision["reason"] if not decision["allowed"] else decision.get("review_reason"),
        review_status=review_status,
        prompt_masked=decision["anonymized_prompt"] if decision.get("requires_review") else None,
    )

    if not decision["allowed"]:
        headers = {"X-Request-ID": decision["request_id"]}
        if release_token:
            # Only this caller ever sees the token; the ledger keeps its hash.
            headers["X-Release-Token"] = release_token
            headers["Cache-Control"] = "no-store"
        raise HTTPException(
            status_code=403,
            detail=f'{decision.get("explanation", decision["reason"])} Request ID: {decision["request_id"]}',
            headers=headers,
        )

    # --- Forward anonymized prompt to mock LLM ---
    clean_prompt = decision.get("anonymized_prompt", payload.prompt)
    mock_response = f"[MOCK LLM] Governance-verified response for: '{clean_prompt[:60]}...'"

    # --- Output verification ---
    output_check = engine.verify_output(mock_response)
    if not output_check["allowed"]:
        log_transaction(
            request_id=f"{decision['request_id']}-OUT",
            tenant_id=decision["tenant_id"],
            action="BLOCKED",
            violation=output_check["reason"],
            review_status="CLOSED",
        )
        raise HTTPException(status_code=403, detail=output_check["reason"])

    return {
        "status": "APPROVED",
        "request_id": decision["request_id"],
        "tenant_id": decision["tenant_id"],
        "forwarded_prompt": clean_prompt,
        "llm_response": mock_response,
        "pii_redacted": decision.get("pii_detected", []),
        "flagged_for_review": decision.get("requires_review", False),
        "explanation": decision.get("explanation", "Explainability Report: The request passed all checks.")
    }


# ---------------------------------------------------------------------------
# Human review: list, decide, then release an approved prompt once
# ---------------------------------------------------------------------------
class Decision(BaseModel):
    approve: bool


@app.get("/v1/reviews", dependencies=[Depends(_require_admin)])
def list_reviews() -> list[dict]:
    return pending_reviews()


@app.post("/v1/reviews/{request_id}", dependencies=[Depends(_require_admin)])
def decide_review(request_id: str, decision: Decision) -> dict:
    status = "APPROVED" if decision.approve else "REJECTED"
    if not update_review_status(request_id, status):
        raise HTTPException(409, "Nothing is pending under that ID.")
    return {"request_id": request_id, "review_status": status}


@app.post("/v1/reviews/{request_id}/release")
def release(request_id: str, x_release_token: str = Header(default="")) -> dict:
    """Release an approved prompt once, to the caller holding its X-Release-Token."""
    if _kill_switch_active():
        raise HTTPException(503, "Service Unavailable: Global kill switch is active.")
    outcome, prompt = claim_release(request_id, x_release_token)
    if outcome in (database.DENIED, database.EXPIRED):
        # One answer for unknown IDs, missing and wrong tokens; expiry is only
        # reported to someone who already holds the right token.
        detail = ("Release token expired." if outcome == database.EXPIRED
                  else "Bad or missing X-Release-Token.")
        raise HTTPException(401, detail)
    if outcome != database.RELEASED_OK or prompt is None:
        raise HTTPException(409, "Not approved, or already released.")
    response = f"[MOCK LLM] Governance-verified response for: '{prompt[:60]}...'"
    check = engine.verify_output(response)
    if not check["allowed"]:
        raise HTTPException(403, check["reason"])
    return {"status": "RELEASED", "request_id": request_id, "llm_response": response}


# ---------------------------------------------------------------------------
# Health check
# ---------------------------------------------------------------------------
@app.get("/health")
async def health() -> dict:
    from src.database import recorded_repairs, verify_chain_integrity
    intact, broken_at = verify_chain_integrity()
    return {
        "status": "ok",
        "kill_switch": _kill_switch_active(),
        "ledger_integrity": "VERIFIED" if intact else f"BROKEN at row {broken_at}",
        "ledger_repairs": len(recorded_repairs()),
    }
