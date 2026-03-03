"""
Threat Scoring Engine v2
────────────────────────
Deterministic weighted scoring algorithm with escalation matrix.

Aggregates flags from all four analysis modules into a single
Threat Risk Score (0-100) and a human-readable verdict.

Escalation Rules:
  CRITICAL : CheckPhish/Sandbox flags malicious URL → 95+
  HIGH     : Visual mismatch AND Semantic urgency   → 80-94
  MEDIUM   : Only Semantic flags, links are safe    → 40-79
  SAFE     : No flags from any module               → 0-10
"""

from __future__ import annotations

import logging
from typing import Any

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Severity → numeric score mapping
# ---------------------------------------------------------------------------

_SEVERITY_SCORES: dict[str, float] = {
    "critical": 100.0,
    "high":      80.0,
    "medium":    50.0,
    "low":       20.0,
}

# Module weights (must sum to 1.0)
WEIGHTS: dict[str, float] = {
    "semantic": 0.30,
    "visual":   0.20,
    "url":      0.35,
    "sandbox":  0.15,
}


# ---------------------------------------------------------------------------
# Escalation detectors
# ---------------------------------------------------------------------------

def _has_malicious_url(url_flags: list[dict[str, Any]]) -> bool:
    """Check if CheckPhish flagged any URL as phishing/malicious."""
    for f in url_flags:
        desc = (f.get("description") or "").lower()
        severity = (f.get("severity") or "").lower()
        # VT >= 2 vendors malicious handled separately via _has_vt_consensus_malicious
        # CheckPhish phrasing
        if "checkphish: phishing" in desc or "checkphish: malicious" in desc:
            return True
        if severity == "critical" and "checkphish" in desc:
            return True
    return False


def _has_malicious_sandbox(sandbox_results: list[dict[str, Any]]) -> bool:
    """Check if sandbox detected dangerous redirects or phishing pages."""
    for r in sandbox_results:
        redirects = r.get("redirect_count", 0)
        final_url = r.get("final_url", "")
        original_url = r.get("url", "")
        title = (r.get("page_title") or "").lower()

        # Heavy redirect chain → likely malicious
        if redirects >= 4:
            return True
        # Final URL on a completely different domain
        if final_url and original_url and _different_domain(original_url, final_url):
            if any(kw in title for kw in ("login", "verify", "secure", "signin", "password")):
                return True
    return False


def _has_visual_mismatch(visual_flags: list[dict[str, Any]]) -> bool:
    """Check if visual analysis flagged logo or brand mismatch."""
    for f in visual_flags:
        sev = (f.get("severity") or "").lower()
        if sev in ("high", "critical"):
            return True
    return False


def _has_semantic_urgency(semantic_flags: list[dict[str, Any]]) -> bool:
    """Check if semantic analysis flagged urgency or manipulation tactics."""
    urgency_keywords = {"urgency", "urgent", "immediately", "pressure", "bec", "impersonation", "wire transfer"}
    for f in semantic_flags:
        desc = (f.get("description") or "").lower()
        details = (f.get("details") or "").lower()
        combined = desc + " " + details
        if any(kw in combined for kw in urgency_keywords):
            return True
        sev = (f.get("severity") or "").lower()
        if sev in ("high", "critical"):
            return True
    return False


def _different_domain(url1: str, url2: str) -> bool:
    """Return True if two URLs have different registered domains."""
    from urllib.parse import urlparse
    try:
        d1 = urlparse(url1).hostname or ""
        d2 = urlparse(url2).hostname or ""
        # Compare last two domain parts (e.g., example.com)
        parts1 = d1.rsplit(".", 2)[-2:]
        parts2 = d2.rsplit(".", 2)[-2:]
        return parts1 != parts2
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Module-level scoring
# ---------------------------------------------------------------------------

def _module_score(flags: list[dict[str, Any]]) -> float:
    """
    Compute a 0-100 score for a single module from its flags.
    Each flag contributes severity_score x confidence.
    """
    if not flags:
        return 0.0

    total = 0.0
    for f in flags:
        sev = _SEVERITY_SCORES.get(f.get("severity", "low"), 20.0)
        conf = float(f.get("confidence", 0.5))
        total += sev * conf

    # Normalise: 2 max-severity/max-confidence flags = ceiling
    ceiling = 2 * _SEVERITY_SCORES["critical"] * 1.0
    score = min(total / ceiling * 100, 100.0)
    return round(score, 2)


def _sandbox_penalty(sandbox_results: list[dict[str, Any]]) -> float:
    """
    Derive a 0-100 penalty from sandbox observations.

    Heuristics:
    - multiple redirects      → +25 per chain
    - final URL != original   → +20
    - suspicious page titles  → +15
    """
    if not sandbox_results:
        return 0.0

    penalty = 0.0
    for r in sandbox_results:
        redirects = r.get("redirect_count", 0)
        if redirects > 2:
            penalty += min(redirects * 10, 40)
        if r.get("final_url") and r.get("url") and r["final_url"] != r["url"]:
            penalty += 20
        title = (r.get("page_title") or "").lower()
        if any(kw in title for kw in ("login", "verify", "secure", "update", "confirm")):
            penalty += 15

    return min(penalty, 100.0)


# ---------------------------------------------------------------------------
# VirusTotal Consensus Helpers
# ---------------------------------------------------------------------------

def _has_vt_consensus_malicious(url_flags: list[dict[str, Any]]) -> bool:
    """Return True if VirusTotal reports >= 2 vendors flagging a URL as malicious."""
    for f in url_flags:
        vt_mal = f.get("vt_malicious_count")
        if vt_mal is not None and vt_mal >= 2:
            return True
    return False


def _get_vt_safe_consensus(url_flags: list[dict[str, Any]]) -> bool:
    """Return True if VT reports > 50 harmless, 0 malicious for ALL VT-scanned URLs."""
    vt_flags = [f for f in url_flags if f.get("vt_harmless_count") is not None]
    if not vt_flags:
        return False
    return all(
        f.get("vt_harmless_count", 0) > 50 and f.get("vt_malicious_count", 0) == 0
        for f in vt_flags
    )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def calculate(
    semantic_flags: list[dict[str, Any]],
    visual_flags: list[dict[str, Any]],
    url_flags: list[dict[str, Any]],
    sandbox_results: list[dict[str, Any]],
    gemini_risk_score: int | None = None,
    sender_trusted: bool = False,
    trust_modifier: float = 1.0,
    domain_alignment_modifier: float = 1.0,
) -> tuple[float, str]:
    """
    Calculate the final Threat Risk Score and verdict using a
    deterministic escalation matrix with contextual trust modifiers
    and VirusTotal vendor consensus overrides.

    Returns:
        (score, verdict) where score in [0, 100] and
        verdict in {"safe", "suspicious", "malicious"}.
    """
    # ── CRITICAL ESCALATION ──────────────────────────────────────────
    # VT consensus (>= 2 vendors) OR CheckPhish/Sandbox malicious → auto 95+
    # Trust NEVER overrides critical URL findings
    if (
        _has_malicious_url(url_flags)
        or _has_malicious_sandbox(sandbox_results)
        or _has_vt_consensus_malicious(url_flags)
    ):
        logger.info("🚨 CRITICAL escalation: malicious URL detected")
        return 95.0, "malicious"

    # ── HIGH ESCALATION ──────────────────────────────────────────────
    # Visual brand mismatch AND semantic urgency/manipulation → 80-94
    # Trust does NOT override visual mismatch (likely spoofing)
    if _has_visual_mismatch(visual_flags) and _has_semantic_urgency(semantic_flags):
        logger.info("⚠️ HIGH escalation: visual mismatch + semantic urgency")
        sem_score = _module_score(semantic_flags)
        vis_score = _module_score(visual_flags)
        combo = (sem_score * 0.6) + (vis_score * 0.4)
        escalated = 80.0 + (combo / 100.0) * 14.0  # maps to 80-94
        return round(min(escalated, 94.0), 2), "malicious"

    # ── WEIGHTED CALCULATION ─────────────────────────────────────────
    # Standard weighted average for non-escalated cases
    sem_score = _module_score(semantic_flags)
    vis_score = _module_score(visual_flags)
    url_score = _module_score(url_flags)
    sbx_score = _sandbox_penalty(sandbox_results)

    weighted = (
        WEIGHTS["semantic"] * sem_score
        + WEIGHTS["visual"]  * vis_score
        + WEIGHTS["url"]     * url_score
        + WEIGHTS["sandbox"] * sbx_score
    )

    # Blend in Gemini's own risk score if available (20% influence)
    if gemini_risk_score is not None:
        weighted = (weighted * 0.80) + (float(gemini_risk_score) * 0.20)

    # ── VT SAFE OVERRIDE ──────────────────────────────────────────────
    # If VT says harmless > 50 & malicious == 0 for all scanned URLs,
    # the consensus of 50+ vendors outweighs AI textual suspicion.
    if _get_vt_safe_consensus(url_flags):
        logger.info("🟢 VT safe consensus: 50+ vendors say harmless. Applying 0.3x modifier.")
        weighted *= 0.3

    # ── TRUST MODIFIER ───────────────────────────────────────────────
    # If sender is from a trusted domain AND links aren't malicious,
    # apply the domain alignment modifier to reduce the score.
    if sender_trusted and not _has_malicious_url(url_flags):
        effective_modifier = min(trust_modifier, domain_alignment_modifier)
        logger.info("🛡️ Trust modifier applied: %.2f (trusted=%s, alignment=%.2f)",
                    effective_modifier, sender_trusted, domain_alignment_modifier)
        weighted *= effective_modifier

    score = round(min(weighted, 100.0), 2)

    # ── VERDICT (Phase 10 thresholds) ────────────────────────────────
    if score >= 75:
        verdict = "malicious"
    elif score >= 40:
        verdict = "suspicious"
    else:
        verdict = "safe"

    logger.info("📊 Score: %.2f, Verdict: %s (sem=%.1f vis=%.1f url=%.1f sbx=%.1f gemini=%s trusted=%s)",
                score, verdict, sem_score, vis_score, url_score, sbx_score, gemini_risk_score, sender_trusted)

    return score, verdict
