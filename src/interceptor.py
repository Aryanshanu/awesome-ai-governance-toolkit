"""
PII and secret interceptor (regex based).

Input  (pre-LLM):  mask matches in user prompts before forwarding.
Output (post-LLM): block responses that contain raw PII or secrets.

Regex cannot find names or street addresses. Add an NER tool for those.
"""
import re
from typing import Tuple

# Order matters: longer and more specific shapes run first.
PII_PATTERNS: dict[str, str] = {
    "PRIVATE_KEY": r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)",
    "API_KEY":     r"\b(?:github_pat_[A-Za-z0-9_]{30,}|AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9_\-]{20,}|gh[pousr]_[A-Za-z0-9]{30,}|AIza[0-9A-Za-z_\-]{35}|xox[abprs]-[A-Za-z0-9\-]{10,})",
    "JWT":         r"\beyJ[\w\-]{8,}\.[\w\-]{8,}\.[\w\-]{8,}",
    "SECRET":      r"""(?i)\b(?:api[_\-]?key|client[_\-]?secret|secret[_\-]?key|access[_\-]?token)\b["']?\s*[=:]\s*["']?[\w\-./+]{8,}["']?""",  # nosec B105 - detection pattern, not a credential
    "PASSWORD":    r"""(?i)\b(?:password|passwd|pwd)\b\s*(?:is|=|:)\s*(?:"[^"\n]*"|'[^'\n]*'|[^\s,;]+)""",  # nosec B105 - detection pattern, not a credential
    "EMAIL":       r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b",
    "CREDIT_CARD": r"\b(?:(?:\d{4}[\s.\-]?){3}\d{4}|3[47]\d{2}[\s.\-]?\d{6}[\s.\-]?\d{5})\b",
    "PHI_MRN":     r"\b(?:MRN|mrn|Patient ID)[\s:#\-]*\d{5,10}\b",
    "AADHAAR":     r"(?<![\d+])(?<!\+\d\d )[2-9]\d{3}[\s\-]?\d{4}[\s\-]?\d{4}(?!\d)",
    "PAN":         r"\b[A-Z]{3}[ABCFGHJLPT][A-Z]\d{4}[A-Z]\b",
    "SSN":         r"\b\d{3}[\- ]\d{2}[\- ]\d{4}\b|(?i:\bssn\b\D{0,10}\d{9}\b)",
    "PHONE":       r"(?:\+91[\s\-.]?)?(?<!\d)[6-9]\d{4}[\s\-.]?\d{5}(?!\d)|\+44[\s\-.]?\d{4}[\s\-.]?\d{6}\b|(?:\+\d{1,3}[\s\-.]?)?(?<!\d)\(?\d{3}\)?[\s\-.]?\d{3}[\s\-.]?\d{4}(?!\d)",
    "IP_ADDRESS":  r"\b(?:\d{1,3}\.){3}\d{1,3}\b|\b(?:[0-9a-fA-F]{1,4}:){3,7}[0-9a-fA-F]{1,4}\b",
    "PASSPORT":    r"\b[A-Z]{1,2}\d{6,9}\b",
}


def scan_and_anonymize(text: str) -> Tuple[bool, list[str], str]:
    """Return (found_any, type_names, text_with_<TYPE>_placeholders)."""
    detected: list[str] = []
    clean = text
    for pii_type, pattern in PII_PATTERNS.items():
        clean, hits = re.subn(pattern, f"<{pii_type}>", clean)
        if hits:
            detected.append(pii_type)
    return bool(detected), detected, clean


def output_contains_pii(text: str) -> Tuple[bool, list[str]]:
    """Return (found_any, type_names) without altering the text."""
    found, detected, _ = scan_and_anonymize(text)
    return found, detected
