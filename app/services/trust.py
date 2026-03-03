"""
Trust & Domain Verification Service
────────────────────────────────────
Provides sender domain whitelisting, domain↔brand alignment
checking, and trust-level modifiers for the scoring engine.
"""

from __future__ import annotations

import logging
import re
from typing import Any
from urllib.parse import urlparse

from sqlmodel import Session, select

from app.models.trusted_domain import TrustedDomain

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Seed data — loaded once by seed_trusted_domains()
# ---------------------------------------------------------------------------

SEED_DOMAINS: list[dict[str, Any]] = [
    # Philippine institutions
    {"domain": "bpi.com.ph", "category": "financial", "trust_level": 0.9},
    {"domain": "bdo.com.ph", "category": "financial", "trust_level": 0.9},
    {"domain": "up.edu.ph", "category": "edu", "trust_level": 0.85},
    {"domain": "dlsu.edu.ph", "category": "edu", "trust_level": 0.85},
    {"domain": "ust.edu.ph", "category": "edu", "trust_level": 0.85},
    {"domain": "gov.ph", "category": "gov", "trust_level": 0.85},
    {"domain": "globe.com.ph", "category": "corporate", "trust_level": 0.8},
    {"domain": "smart.com.ph", "category": "corporate", "trust_level": 0.8},
    # Global tech
    {"domain": "microsoft.com", "category": "tech", "trust_level": 0.9},
    {"domain": "google.com", "category": "tech", "trust_level": 0.9},
    {"domain": "github.com", "category": "tech", "trust_level": 0.85},
    {"domain": "apple.com", "category": "tech", "trust_level": 0.9},
    {"domain": "amazon.com", "category": "corporate", "trust_level": 0.85},
    {"domain": "linkedin.com", "category": "tech", "trust_level": 0.8},
    {"domain": "zoom.us", "category": "tech", "trust_level": 0.8},
    {"domain": "slack.com", "category": "tech", "trust_level": 0.8},
    {"domain": "notion.so", "category": "tech", "trust_level": 0.8},
    {"domain": "stripe.com", "category": "financial", "trust_level": 0.85},
    {"domain": "paypal.com", "category": "financial", "trust_level": 0.85},
]


# ---------------------------------------------------------------------------
# Domain extraction helper
# ---------------------------------------------------------------------------

def _extract_domain(email_or_url: str) -> str:
    """Extract the registrable domain from an email address or URL."""
    email_or_url = email_or_url.strip().lower()
    # Email address
    if "@" in email_or_url:
        return email_or_url.split("@")[-1]
    # URL
    try:
        hostname = urlparse(email_or_url).hostname or ""
        return hostname
    except Exception:
        return email_or_url


def _domain_matches(domain: str, trusted_domain: str) -> bool:
    """
    Check if domain matches or is a subdomain of trusted_domain.
    e.g. 'mail.google.com' matches trusted 'google.com'.
    """
    domain = domain.lower().strip()
    trusted_domain = trusted_domain.lower().strip()
    return domain == trusted_domain or domain.endswith("." + trusted_domain)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def seed_trusted_domains(session: Session) -> None:
    """Insert seed domains if the table is empty."""
    count = session.exec(
        select(TrustedDomain).limit(1)
    ).first()
    if count is not None:
        return  # Already seeded

    for entry in SEED_DOMAINS:
        session.add(TrustedDomain(**entry))
    session.commit()
    logger.info("Seeded %d trusted domains", len(SEED_DOMAINS))


def is_trusted_sender(
    sender_email: str,
    session: Session,
) -> tuple[bool, float]:
    """
    Check if the sender's domain is in the trusted whitelist.

    Returns:
        (is_trusted, trust_level)  — e.g. (True, 0.9) or (False, 0.0)
    """
    sender_domain = _extract_domain(sender_email)
    if not sender_domain:
        return False, 0.0

    # Load all trusted domains (small table, can cache later)
    trusted_rows = session.exec(select(TrustedDomain)).all()

    for row in trusted_rows:
        if _domain_matches(sender_domain, row.domain):
            logger.info("✅ Trusted sender: %s (domain=%s, level=%.2f)",
                        sender_email, row.domain, row.trust_level)
            return True, row.trust_level

    return False, 0.0


def check_domain_alignment(
    sender_email: str,
    extracted_links: list[str],
    visual_brand: str | None = None,
) -> float:
    """
    Cross-reference sender domain ↔ link domains ↔ visual brand.

    Returns a trust modifier:
        0.2  → full alignment (massive score reduction)
        0.5  → partial alignment
        1.0  → no alignment or mismatch (no reduction)
    """
    sender_domain = _extract_domain(sender_email)
    if not sender_domain:
        return 1.0

    # --- Link alignment ---
    link_domains = [_extract_domain(url) for url in extracted_links if url]
    # Filter to non-empty, non-generic domains
    link_domains = [d for d in link_domains if d and d != sender_domain]

    # If there are links, check how many match the sender domain
    links_aligned = True
    if link_domains:
        mismatched = [
            d for d in link_domains
            if not _domain_matches(d, sender_domain)
            and not _is_common_infra_domain(d)
        ]
        if mismatched:
            links_aligned = False
            logger.info("⚠️ Domain mismatch: sender=%s, mismatched_links=%s",
                        sender_domain, mismatched[:3])

    # --- Visual brand alignment ---
    brand_aligned: bool | None = None  # None = no brand info available
    if visual_brand:
        # Simple heuristic: check if the brand name is part of the sender domain
        brand_lower = visual_brand.lower().replace(" ", "")
        # Extract meaningful part of domain (e.g. 'bpi' from 'bpi.com.ph')
        domain_parts = sender_domain.split(".")
        domain_name = domain_parts[0] if domain_parts else ""

        brand_aligned = (
            domain_name in brand_lower
            or brand_lower in domain_name
            or any(part in brand_lower for part in domain_parts if len(part) > 2)
        )

    # --- Compute modifier ---
    if not links_aligned:
        # Links mismatch is a strong signal — no trust reduction
        return 1.0
    if brand_aligned is True:
        return 0.2  # Full alignment → 80% reduction
    elif brand_aligned is None and links_aligned:
        return 0.2  # No brand info but links match → still trust
    else:
        return 0.5  # Brand mismatch but links ok → partial


def _is_common_infra_domain(domain: str) -> bool:
    """Check if a domain is a known CDN/infra domain that shouldn't trigger mismatch."""
    infra_domains = {
        "googleapis.com", "cloudflare.com", "amazonaws.com",
        "cloudfront.net", "gstatic.com", "cdn.jsdelivr.net",
        "fbcdn.net", "akamaized.net", "fastly.net",
        "googleusercontent.com", "outlook.com", "office.com",
        "microsoftonline.com", "sharepoint.com",
    }
    for infra in infra_domains:
        if _domain_matches(domain, infra):
            return True
    return False
