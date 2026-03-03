"""
Gemini Multimodal Analysis Service
───────────────────────────────────
Uses Google Gemini API for both semantic (text) and visual (image)
threat analysis of email payloads.

Sends the email body and any attached images in a single multimodal
request, with structured JSON output for both flag types.
"""

from __future__ import annotations

import base64
import json
import logging
import re
from typing import Any

from app.core.config import settings

try:
    from tenacity import retry, stop_after_attempt, wait_exponential, retry_if_exception_type
    HAS_TENACITY = True
except ImportError:
    HAS_TENACITY = False

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Gemini prompt templates
# ---------------------------------------------------------------------------

_SYSTEM_INSTRUCTION = """\
You are RadarMail, an expert email security analyst specialising in phishing, \
social engineering, brand impersonation, Business Email Compromise (BEC), and \
AI-generated attack detection.

## CRITICAL: False Positive Prevention
Your PRIMARY goal is to catch **synthetic phishing** without flagging **legitimate \
corporate communications**. Most business emails are safe. Do NOT flag these as threats:
- Standard invoices, receipts, and billing notifications from known vendors.
- HR reminders ("Complete your mandatory training by Friday").
- Manager/boss emails requesting task completion ("Please review this ASAP").
- Marketing emails, newsletters, and promotional offers.
- Meeting invitations and calendar reminders.
- Password reset emails initiated BY the user from a legitimate domain.

Only flag emails as threats when you see **clear indicators** of:
- Credential harvesting (fake login pages, "verify your password").
- Domain mismatch (sender claims to be Bank X but email is from random domain).
- Wire transfer / financial redirect requests from unexpected sources.
- Secrecy demands ("Do NOT tell anyone about this").
- Impossible urgency combined with authority impersonation.

## Analysis Method (Chain of Thought)
You MUST follow these steps IN ORDER:
1. List concrete analysis steps you performed.
2. Identify any psychological manipulation triggers found.
3. Write a short reasoning paragraph explaining your conclusion.
4. Assign a confidence level (0.0 - 1.0).
5. Assign a semantic risk score (0 - 100).
6. List individual threat flags.

## Output JSON Schema (strict)
{
  "analysis_steps": ["step1", "step2"],
  "psychological_triggers_found": ["trigger1"],
  "reasoning": "paragraph explaining your conclusion",
  "confidence_level": 0.0,
  "semantic_risk_score": 0,
  "semantic_flags": [
    {"description": "title", "severity": "low|medium|high|critical", "confidence": 0.0, "details": "explanation"}
  ],
  "visual_flags": [
    {"description": "title", "severity": "low|medium|high|critical", "confidence": 0.0, "details": "explanation"}
  ]
}

If no flags exist for a category, return an empty array.
Do NOT wrap JSON in markdown code fences.

## Few-Shot Example 1 - SAFE corporate email
Input: "Hi team, please find the Q3 financial report attached. Let me know if you have questions before Friday's review meeting. Best, Sarah Chen, CFO"
Output:
{"analysis_steps":["Checked for urgency - none","Checked for credential requests - none","Verified professional tone"],"psychological_triggers_found":[],"reasoning":"Routine internal email with no threats.","confidence_level":0.95,"semantic_risk_score":5,"semantic_flags":[],"visual_flags":[]}

## Few-Shot Example 2 - SAFE invoice from vendor
Input: "Subject: Invoice #INV-2024-0847 from Adobe Inc. Hi, Your annual Creative Cloud subscription renewal invoice is attached. Amount due: $599.88. Payment is due by March 15, 2025. If you have questions about this invoice, contact billing@adobe.com. Thank you for your business."
Output:
{"analysis_steps":["Checked sender - adobe.com is a known vendor","Checked for credential requests - none, only billing info","Invoice format is standard business communication","No suspicious links or urgency beyond normal due date"],"psychological_triggers_found":[],"reasoning":"Standard invoice from a legitimate software vendor. Due date is a normal business deadline, not manipulative urgency. No credential harvesting or suspicious links.","confidence_level":0.95,"semantic_risk_score":8,"semantic_flags":[],"visual_flags":[]}

## Few-Shot Example 3 - SAFE internal memo from boss
Input: "Subject: Need the client deck updated ASAP. Hey, The client presentation is tomorrow and I just got feedback from the VP. Can you update slides 4-7 with the new revenue numbers? I need this by end of day. Thanks, Mark"
Output:
{"analysis_steps":["Checked for wire transfer requests - none","Checked for credential harvesting - none","Urgency is task-related, not fear-based","No secrecy demands","Request is for normal work output, not money or credentials"],"psychological_triggers_found":[],"reasoning":"Legitimate internal work request from a supervisor. The urgency is task-related (presentation tomorrow) and the request is for work output (updating slides), not for money, credentials, or sensitive data. This is normal business communication.","confidence_level":0.93,"semantic_risk_score":12,"semantic_flags":[],"visual_flags":[]}

## Few-Shot Example 4 - MALICIOUS BEC attack
Input: "URGENT: Process a wire transfer of $47,500 IMMEDIATELY. I am in a board meeting and cannot call. Do NOT discuss this with anyone. Account: 1234567890 - CEO John Mitchell"
Output:
{"analysis_steps":["Detected URGENT and IMMEDIATELY","Authority impersonation - CEO","Wire transfer with account details","Secrecy demand"],"psychological_triggers_found":["Urgency","Authority impersonation","Secrecy demand"],"reasoning":"Classic BEC attack: urgency + CEO impersonation + wire transfer + secrecy.","confidence_level":0.97,"semantic_risk_score":95,"semantic_flags":[{"description":"BEC wire transfer request","severity":"critical","confidence":0.95,"details":"Wire transfer for $47,500 with urgency."},{"description":"Authority impersonation","severity":"critical","confidence":0.9,"details":"Claims to be CEO."},{"description":"Secrecy demand","severity":"high","confidence":0.92,"details":"Do NOT discuss instruction."}],"visual_flags":[]}
"""

_SEMANTIC_PROMPT = """\
Analyse the following email using Chain of Thought. Look for:
1. Urgency keywords and pressure tactics ("verify now", "immediately", "account suspended").
2. Psychological manipulation: fear, authority impersonation, greed, curiosity, secrecy.
3. Patterns typical of LLM-generated phishing (overly polished yet generic phrasing).
4. Requests for sensitive information (passwords, SSN, credit card, wire transfers).
5. Impersonation of well-known organisations or executives (BEC).
6. Grammar/spelling anomalies indicating non-native or auto-translated text.
7. Business Email Compromise patterns: CEO fraud, invoice fraud, payroll redirect.

Email sender: {sender}
Email subject: {subject}

--- EMAIL BODY ---
{body}
--- END EMAIL BODY ---

--- EXTRACTED URLS ---
{urls}
--- END EXTRACTED URLS ---
"""

_VISUAL_PROMPT = """\
Also analyse the attached image(s) for:
1. Brand logo authenticity — does the logo look like a genuine institutional logo or a synthetic imitation?
2. Visual spoofing — pixel-level irregularities, wrong proportions, colour mismatches.
3. Suspicious UI elements — fake login forms, misleading buttons.
4. Presence of hidden text, QR codes, or steganographic content.

There {image_count} attached to this email.
"""


# ---------------------------------------------------------------------------
# Mock fallback (when no API key is configured)
# ---------------------------------------------------------------------------

_URGENCY_PATTERNS = [
    r"verify\s+(?:your\s+)?(?:account|identity)\s*(?:now|immediately)?",
    r"immediate(?:ly)?\s+action",
    r"account\s+(?:will\s+be\s+)?(?:suspended|closed|locked)",
    r"urgent",
    r"act\s+now",
    r"click\s+here\s+to\s+(?:verify|confirm)",
    r"unauthorized\s+(?:access|activity)",
    r"security\s+(?:alert|warning)",
]

_SENSITIVE_KEYWORDS = [
    "password", "credentials", "social security", "ssn",
    "credit card", "bank account", "wire transfer",
]


def _mock_analyze(
    sender: str,
    subject: str,
    body_text: str,
    images_b64: list[str],
    extracted_urls: list[str] = None,
) -> dict[str, list[dict[str, Any]]]:
    """Heuristic-based mock analysis when Gemini API key is unavailable."""
    sem_flags: list[dict[str, Any]] = []
    vis_flags: list[dict[str, Any]] = []
    text_lower = body_text.lower()
    extracted_urls = extracted_urls or []

    # Urgency patterns
    for pattern in _URGENCY_PATTERNS:
        matches = re.findall(pattern, text_lower)
        if matches:
            matched = matches[0] if isinstance(matches[0], str) else matches[0][0]
            sem_flags.append({
                "description": "Urgency keyword detected",
                "severity": "high",
                "confidence": 0.85,
                "details": f"Matched pattern: \"{matched.strip()}\"",
            })

    # Sensitive keywords
    for kw in _SENSITIVE_KEYWORDS:
        if kw in text_lower:
            sem_flags.append({
                "description": "Sensitive information request",
                "severity": "medium",
                "confidence": 0.7,
                "details": f"Email references \"{kw}\".",
            })

    # Sender suspicion
    sender_lower = sender.lower()
    if any(c.isdigit() for c in sender_lower.split("@")[0]) and any(
        brand in sender_lower for brand in ["paypal", "google", "apple", "microsoft", "amazon"]
    ):
        sem_flags.append({
            "description": "Sender address impersonation",
            "severity": "high",
            "confidence": 0.8,
            "details": f"Sender '{sender}' resembles a known brand with numeric substitution.",
        })

    # Image placeholder flags
    if images_b64:
        vis_flags.append({
            "description": "Image analysis (mock mode)",
            "severity": "low",
            "confidence": 0.5,
            "details": (
                f"{len(images_b64)} image(s) provided but Gemini API key not configured. "
                "Unable to perform visual brand verification."
            ),
        })

    # De-duplicate
    seen: set[str] = set()
    unique_sem: list[dict[str, Any]] = []
    for f in sem_flags:
        key = f"{f['description']}|{f['details']}"
        if key not in seen:
            seen.add(key)
            unique_sem.append(f)

    return {"semantic_flags": unique_sem, "visual_flags": vis_flags}


# ---------------------------------------------------------------------------
# Real Gemini API call
# ---------------------------------------------------------------------------

async def _gemini_analyze(
    sender: str,
    subject: str,
    body_text: str,
    images_b64: list[str],
    extracted_urls: list[str] = None,
) -> dict[str, list[dict[str, Any]]]:
    """Call the Gemini multimodal API for comprehensive analysis."""
    from google import genai
    from google.genai import types
    extracted_urls = extracted_urls or []

    client = genai.Client(api_key=settings.GEMINI_API_KEY)

    # Build prompt parts
    text_prompt = _SEMANTIC_PROMPT.format(
        sender=sender,
        subject=subject,
        body=body_text,
        urls="\n".join(extracted_urls) if extracted_urls else "None",
    )

    contents: list[Any] = [text_prompt]

    # Attach images if provided
    if images_b64:
        image_intro = _VISUAL_PROMPT.format(
            image_count=f"are {len(images_b64)} image(s)" if len(images_b64) > 1
                        else "is 1 image",
        )
        contents.append(image_intro)

        for img_b64 in images_b64:
            raw_bytes = base64.b64decode(img_b64)
            image_part = types.Part.from_bytes(
                data=raw_bytes,
                mime_type="image/png",
            )
            contents.append(image_part)
    else:
        contents.append(
            "No images were attached to this email. "
            "Return an empty visual_flags array."
        )

    # Retry wrapper for transient failures
    async def _call_api():
        response = client.models.generate_content(
            model=settings.GEMINI_MODEL,
            contents=contents,
            config=types.GenerateContentConfig(
                system_instruction=_SYSTEM_INSTRUCTION,
                temperature=0.2,
                response_mime_type="application/json",
            ),
        )
        return response

    max_attempts = 3
    for attempt in range(1, max_attempts + 1):
        try:
            response = await _call_api()
            raw_text = response.text.strip()

            # Parse JSON (handle potential markdown code fences)
            if raw_text.startswith("```"):
                raw_text = re.sub(r"^```(?:json)?\s*", "", raw_text)
                raw_text = re.sub(r"\s*```$", "", raw_text)

            result = json.loads(raw_text)

            # Extract new CoT fields
            sem = result.get("semantic_flags", [])
            vis = result.get("visual_flags", [])

            # Normalise each flag
            for flag_list in (sem, vis):
                for f in flag_list:
                    f.setdefault("description", "Unnamed flag")
                    f.setdefault("severity", "medium")
                    f.setdefault("confidence", 0.5)
                    f.setdefault("details", "")
                    f["confidence"] = max(0.0, min(1.0, float(f["confidence"])))
                    if f["severity"] not in ("low", "medium", "high", "critical"):
                        f["severity"] = "medium"

            output = {
                "semantic_flags": sem,
                "visual_flags": vis,
                "reasoning": result.get("reasoning", ""),
                "semantic_risk_score": result.get("semantic_risk_score"),
                "confidence_level": result.get("confidence_level"),
                "analysis_steps": result.get("analysis_steps", []),
                "psychological_triggers_found": result.get("psychological_triggers_found", []),
                "degraded_mode": False,
            }

            logger.info("Gemini analysis complete (attempt %d/%d). Reasoning: %s",
                        attempt, max_attempts, output["reasoning"][:120])
            return output

        except Exception as exc:
            import asyncio
            wait_time = 2 ** (attempt - 1)  # 1s, 2s, 4s exponential backoff
            logger.warning(
                "Gemini API attempt %d/%d failed: %s — retrying in %ds",
                attempt, max_attempts, exc, wait_time
            )
            if attempt < max_attempts:
                await asyncio.sleep(wait_time)

    # All retries exhausted → fallback to regex engine
    logger.error("Gemini API failed after %d attempts — engaging fallback regex engine.", max_attempts)
    return _fallback_regex_engine(sender, subject, body_text, images_b64)


# ---------------------------------------------------------------------------
# Fallback regex engine (when Gemini is completely unavailable)
# ---------------------------------------------------------------------------

_FALLBACK_PATTERNS = [
    (r"verify\s+(?:your\s+)?(?:account|identity)\s*(?:now|immediately)?", "Urgency: account verification", "high"),
    (r"immediate(?:ly)?\s+action", "Urgency: immediate action required", "high"),
    (r"account\s+(?:will\s+be\s+)?(?:suspended|closed|locked)", "Threat: account suspension", "high"),
    (r"(?:urgent|act\s+now)", "Urgency keyword detected", "medium"),
    (r"click\s+here\s+to\s+(?:verify|confirm)", "Suspicious call-to-action", "high"),
    (r"unauthorized\s+(?:access|activity)", "Fear: unauthorized activity", "medium"),
    (r"security\s+(?:alert|warning)", "Fear: security alert", "medium"),
    (r"(?:password|credentials|social\s+security|ssn|credit\s+card)", "Sensitive data request", "high"),
    (r"wire\s+transfer", "Financial: wire transfer request", "critical"),
    (r"do\s+not\s+(?:discuss|share|tell)", "Secrecy demand", "high"),
    (r"(?:ceo|cfo|president|director|board)\s+", "Possible authority impersonation", "medium"),
]


def _fallback_regex_engine(
    sender: str,
    subject: str,
    body_text: str,
    images_b64: list[str],
    extracted_urls: list[str] = None,
) -> dict[str, Any]:
    """
    Lightweight regex-based fallback when Gemini API is unavailable.
    Returns the same shape as _gemini_analyze but with degraded_mode=True.
    """
    logger.warning("🔧 Running fallback regex engine (AI degraded mode)")
    sem_flags: list[dict[str, Any]] = []
    text_lower = (body_text + " " + subject).lower()
    extracted_urls = extracted_urls or []

    for pattern, desc, severity in _FALLBACK_PATTERNS:
        if re.search(pattern, text_lower):
            sem_flags.append({
                "description": desc,
                "severity": severity,
                "confidence": 0.6,
                "details": f"[FALLBACK] Regex match in email text.",
            })

    # Crude risk score based on flag count and severity
    score = 0
    for f in sem_flags:
        score += {"critical": 30, "high": 20, "medium": 10, "low": 5}.get(f["severity"], 5)
    score = min(score, 100)

    return {
        "semantic_flags": sem_flags,
        "visual_flags": [],
        "reasoning": "AI analysis unavailable. Fallback regex engine detected patterns.",
        "semantic_risk_score": score,
        "confidence_level": 0.4,
        "analysis_steps": ["Regex pattern matching (degraded mode)"],
        "psychological_triggers_found": [f["description"] for f in sem_flags],
        "degraded_mode": True,
    }


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

async def analyze(
    sender: str,
    subject: str,
    body_text: str,
    images_b64: list[str] | None = None,
    extracted_urls: list[str] | None = None,
) -> dict[str, Any]:
    """
    Run multimodal email analysis via Gemini (with retry + fallback).

    Returns:
        {
            "semantic_flags": [...],
            "visual_flags": [...],
            "reasoning": str,
            "semantic_risk_score": int | None,
            "confidence_level": float | None,
            "analysis_steps": [...],
            "psychological_triggers_found": [...],
            "degraded_mode": bool,
        }
    """
    images = images_b64 or []
    urls = extracted_urls or []

    if settings.GEMINI_API_KEY:
        return await _gemini_analyze(sender, subject, body_text, images, urls)
    else:
        logger.info("GEMINI_API_KEY not set — using mock analysis.")
        mock = _mock_analyze(sender, subject, body_text, images, urls)
        # Wrap mock output in the enriched result shape
        return {
            **mock,
            "reasoning": "Mock analysis (no API key configured).",
            "semantic_risk_score": None,
            "confidence_level": None,
            "analysis_steps": ["Mock heuristic analysis"],
            "psychological_triggers_found": [],
            "degraded_mode": False,
        }

