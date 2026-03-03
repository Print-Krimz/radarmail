"""
PII Sanitization Service
─────────────────────────
Masks personally identifiable information (PII) from email text
before it is sent to external AI APIs (Gemini).

Uses lightweight regex patterns — no heavy NLP dependencies.
"""

from __future__ import annotations

import re

# ---------------------------------------------------------------------------
# PII Patterns
# ---------------------------------------------------------------------------

_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    # Social Security Numbers: 123-45-6789 or 123 45 6789
    (re.compile(r"\b\d{3}[-\s]\d{2}[-\s]\d{4}\b"), "[REDACTED_SSN]"),

    # Credit card numbers: 4 groups of 4 digits
    (re.compile(r"\b(?:\d{4}[-\s]){3}\d{4}\b"), "[REDACTED_CC]"),

    # Phone numbers (simplified to avoid regex DOS)
    # Matches +X (XXX) XXX-XXXX or XXX-XXX-XXXX
    (re.compile(
        r"\b(?:\+?\d{1,3}[-\s]?)?\(?\d{3}\)?[-\s]?\d{3}[-\s]?\d{4}\b"
    ), "[REDACTED_PHONE]"),

    # Bank account numbers (strict 8-17 digits)
    (re.compile(r"\b\d{8,17}\b"), "[REDACTED_ACCOUNT]"),

    # Email addresses (mask the local part, keep domain for trust checks)
    (re.compile(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Z|a-z]{2,})\b"),
     r"[REDACTED_EMAIL]@\1"),
]

# Order matters: longer patterns first to avoid partial matches
# SSN before phone, CC before account

# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def sanitize_pii(text: str) -> str:
    """
    Mask PII in the given text using regex patterns.

    Replaces phone numbers, SSNs, credit cards, bank accounts,
    and email local parts with [REDACTED_*] tokens.

    The email domain is preserved so the trust service can still
    verify sender domain alignment downstream.
    """
    if not text:
        return text or ""

    result = text
    for pattern, replacement in _PATTERNS:
        result = pattern.sub(replacement, result)

    return result
