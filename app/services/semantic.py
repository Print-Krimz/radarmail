"""
Semantic Analysis Service
─────────────────────────
Scans email body text for urgency keywords, psychological triggers,
and social-engineering patterns commonly found in phishing emails.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any


# ---------------------------------------------------------------------------
# Keyword / pattern banks
# ---------------------------------------------------------------------------

URGENCY_PHRASES: list[str] = [
    r"verify\s+(?:your\s+)?(?:account|identity|information)\s*(?:now|immediately)?",
    r"immediate(?:ly)?\s+action\s+required",
    r"your\s+account\s+(?:has\s+been|will\s+be)\s+(?:suspended|closed|locked|disabled)",
    r"urgent\s*(?:action|notice|update|request)",
    r"act\s+now",
    r"respond\s+(?:immediately|within\s+\d+\s+hours?)",
    r"failure\s+to\s+(?:respond|verify|update)",
    r"limited\s+time\s+(?:offer|remaining)",
    r"click\s+(?:here|below)\s+(?:to\s+)?(?:verify|confirm|update|secure)",
    r"confirm\s+your\s+(?:identity|password|details)",
    r"unauthorized\s+(?:access|activity|login|transaction)",
    r"suspicious\s+(?:activity|login|sign[- ]?in)",
    r"security\s+(?:alert|warning|notice|update)",
]

PSYCHOLOGICAL_TRIGGERS: dict[str, list[str]] = {
    "fear": [
        r"your\s+(?:data|information|files)\s+(?:may|will)\s+be\s+(?:lost|deleted|compromised)",
        r"we\s+detected\s+(?:unusual|suspicious)\s+(?:activity|sign[- ]?in)",
        r"someone\s+(?:accessed|tried\s+to\s+access)\s+your\s+account",
        r"malware\s+(?:detected|found)",
    ],
    "authority": [
        r"(?:IT\s+department|security\s+team|admin(?:istrator)?|helpdesk|support\s+team)",
        r"(?:CEO|CFO|director|president|manager)\s+(?:has\s+)?(?:requested|asked)",
        r"official\s+(?:notice|communication|update)",
        r"compliance\s+(?:requirement|update|notice)",
    ],
    "greed": [
        r"(?:you\s+have\s+)?won\s+(?:a\s+)?(?:prize|reward|lottery|gift\s+card)",
        r"(?:free|complimentary)\s+(?:gift|reward|prize|offer)",
        r"claim\s+your\s+(?:reward|prize|bonus|refund)",
        r"(?:cash|money|bitcoin|crypto)\s+(?:waiting|for\s+you)",
    ],
    "curiosity": [
        r"(?:see|view|check)\s+(?:the\s+)?(?:attached|enclosed)\s+(?:document|file|invoice|receipt)",
        r"you\s+(?:have|received)\s+(?:a\s+)?(?:new\s+)?(?:document|fax|voicemail|message)",
        r"tracking\s+(?:number|information|details)",
    ],
}

# Simple word-level red flags (case-insensitive exact or substring)
RED_FLAG_WORDS: list[str] = [
    "password", "credentials", "social security", "ssn", "credit card",
    "bank account", "wire transfer", "bitcoin", "cryptocurrency",
    "western union", "moneygram", "gift card",
]


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

async def analyze(body_text: str) -> list[dict[str, Any]]:
    """
    Run semantic analysis on the provided email body text.

    Returns a list of flag dicts matching the SemanticFlag schema shape:
        { description, severity, confidence, details }
    """
    if not body_text or not body_text.strip():
        return []

    flags: list[dict[str, Any]] = []
    text_lower = body_text.lower()

    # --- Urgency phrases ---------------------------------------------------
    for pattern in URGENCY_PHRASES:
        matches = re.findall(pattern, text_lower)
        if matches:
            matched_text = matches[0] if isinstance(matches[0], str) else matches[0][0]
            flags.append({
                "description": "Urgency keyword detected",
                "severity": "high",
                "confidence": 0.85,
                "details": f"Matched pattern: \"{matched_text.strip()}\"",
            })

    # --- Psychological triggers --------------------------------------------
    for trigger_type, patterns in PSYCHOLOGICAL_TRIGGERS.items():
        for pattern in patterns:
            matches = re.findall(pattern, text_lower)
            if matches:
                matched_text = matches[0] if isinstance(matches[0], str) else matches[0][0]
                severity = "high" if trigger_type in ("fear", "authority") else "medium"
                flags.append({
                    "description": f"Psychological trigger ({trigger_type})",
                    "severity": severity,
                    "confidence": 0.75,
                    "details": f"Matched: \"{matched_text.strip()}\"",
                })

    # --- Red-flag sensitive keywords ---------------------------------------
    for word in RED_FLAG_WORDS:
        if word in text_lower:
            flags.append({
                "description": "Sensitive keyword detected",
                "severity": "medium",
                "confidence": 0.65,
                "details": f"Found reference to \"{word}\"",
            })

    # De-duplicate by description + details
    seen: set[str] = set()
    unique_flags: list[dict[str, Any]] = []
    for f in flags:
        key = f"{f['description']}|{f['details']}"
        if key not in seen:
            seen.add(key)
            unique_flags.append(f)

    return unique_flags
