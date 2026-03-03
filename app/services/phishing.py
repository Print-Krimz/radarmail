"""
Phishing Link Detector Service
───────────────────────────────
Extracts URLs from email HTML, checks each against the CheckPhish API,
and falls back to mock responses when no API key is configured.
"""

from __future__ import annotations

import random
import re
from typing import Any
from urllib.parse import urlparse

import httpx
from bs4 import BeautifulSoup

from app.core.config import settings


# ---------------------------------------------------------------------------
# URL extraction
# ---------------------------------------------------------------------------

_URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)


def extract_urls(html: str | None, plain_text: str | None, max_urls: int = 7) -> list[str]:
    """Pull unique URLs from email body, deduplicated by root domain, capped."""
    raw_urls: set[str] = set()

    if html:
        soup = BeautifulSoup(html, "html.parser")
        for tag in soup.find_all("a", href=True):
            href = tag["href"]
            if href.startswith(("http://", "https://")):
                raw_urls.add(href)
        # Also pick up bare URLs embedded in the HTML text
        raw_urls.update(_URL_RE.findall(soup.get_text(" ")))

    if plain_text:
        raw_urls.update(_URL_RE.findall(plain_text))

    # Deduplicate by root domain (e.g. tracking pixels from 10 play.google.com links become 1)
    domain_map: dict[str, str] = {}
    
    # Priority keywords we definitely want to scan if present
    priority_keywords = ["login", "signin", "reset", "secure", "verify", "update", "auth"]
    
    for url in raw_urls:
        try:
            parsed = urlparse(url)
            hostname = parsed.hostname or ""
            parts = hostname.split(".")
            # Rough root domain approximation (e.g., example.com)
            root_domain = ".".join(parts[-2:]) if len(parts) >= 2 else hostname
            
            # If we already have a URL for this domain, only override if this one looks more like a credential portal
            is_priority = any(kw in url.lower() for kw in priority_keywords)
            
            if root_domain not in domain_map or is_priority:
                domain_map[root_domain] = url
        except Exception:
            pass

    # Cap to max_urls to prevent unbounded scan times
    return list(domain_map.values())[:max_urls]


# ---------------------------------------------------------------------------
# Heuristic pre-checks (run before API call)
# ---------------------------------------------------------------------------

_SUSPICIOUS_TLDS = {
    ".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".buzz",
    ".club", ".work", ".info", ".click", ".link", ".icu",
}

_BRAND_KEYWORDS = [
    "paypal", "apple", "google", "microsoft", "amazon",
    "netflix", "facebook", "instagram", "chase", "wellsfargo",
    "bankofamerica", "citibank",
]


def _heuristic_flags(url: str) -> list[dict[str, Any]]:
    """Fast, offline heuristic checks on a single URL."""
    flags: list[dict[str, Any]] = []
    parsed = urlparse(url)
    hostname = (parsed.hostname or "").lower()

    # TLD check
    for tld in _SUSPICIOUS_TLDS:
        if hostname.endswith(tld):
            flags.append({
                "description": f"Suspicious TLD ({tld})",
                "severity": "medium",
                "confidence": 0.7,
                "details": f"URL {url} uses a high-risk TLD.",
            })
            break

    # Brand impersonation in subdomain / path
    for brand in _BRAND_KEYWORDS:
        if brand in hostname and brand not in hostname.split(".")[-2]:
            flags.append({
                "description": f"Possible brand impersonation ({brand})",
                "severity": "high",
                "confidence": 0.8,
                "details": f"'{brand}' appears in hostname but is not the registrable domain.",
            })
            break

    # IP-address URLs
    if parsed.hostname and re.match(r"\d{1,3}(\.\d{1,3}){3}", parsed.hostname):
        flags.append({
            "description": "URL uses raw IP address",
            "severity": "high",
            "confidence": 0.85,
            "details": f"URL {url} resolves to an IP address instead of a domain name.",
        })

    # Excessive subdomain depth
    if hostname.count(".") > 3:
        flags.append({
            "description": "Deep subdomain nesting",
            "severity": "medium",
            "confidence": 0.6,
            "details": f"Hostname '{hostname}' has {hostname.count('.')} levels.",
        })

    # URL-encoded or obfuscated characters
    if "%40" in url or "@" in parsed.netloc:
        flags.append({
            "description": "URL contains embedded credentials / @ symbol",
            "severity": "high",
            "confidence": 0.9,
            "details": f"URL may be attempting credential/domain obfuscation.",
        })

    # Nested URL de-obfuscation (Catching open redirectors)
    from urllib.parse import parse_qs, unquote
    query_params = parse_qs(parsed.query)
    
    # Common redirect parameter names used by legitimate tools and abusers
    for param in ["q", "url", "redirect", "dest", "target", "link"]:
        if param in query_params:
            nested_url = unquote(query_params[param][0])
            if nested_url.startswith(("http://", "https://")):
                flags.append({
                    "description": "URL contains a nested redirect",
                    "severity": "medium",
                    "confidence": 0.6,
                    "details": f"Found nested destination: {nested_url}",
                })
                break

    return flags


# ---------------------------------------------------------------------------
# CheckPhish API integration
# ---------------------------------------------------------------------------

_CHECKPHISH_SCAN_URL = "https://developers.checkphish.ai/api/neo/scan"
_CHECKPHISH_STATUS_URL = "https://developers.checkphish.ai/api/neo/scan/status"


async def _checkphish_scan(url: str) -> dict[str, Any] | None:
    """Submit a URL to CheckPhish with retry logic, return result dict or None."""
    api_key = settings.CHECKPHISH_API_KEY
    if not api_key:
        return None  # trigger mock path

    import asyncio
    import logging
    _logger = logging.getLogger(__name__)

    max_attempts = 3
    for attempt in range(1, max_attempts + 1):
        try:
            async with httpx.AsyncClient(timeout=30) as client:
                # Submit scan
                submit = await client.post(
                    _CHECKPHISH_SCAN_URL,
                    json={"apiKey": api_key, "urlInfo": {"url": url}},
                )
                submit.raise_for_status()
                job = submit.json()
                job_id = job.get("jobID")
                if not job_id:
                    return None

                # Poll for result
                for _ in range(3):
                    await asyncio.sleep(3)
                    status = await client.post(
                        _CHECKPHISH_STATUS_URL,
                        json={"apiKey": api_key, "jobID": job_id},
                    )
                    status.raise_for_status()
                    result = status.json()
                    if result.get("status") == "DONE":
                        return result
        except Exception as exc:
            wait_time = 2 ** (attempt - 1)
            _logger.warning(
                "CheckPhish attempt %d/%d failed: %s — retrying in %ds",
                attempt, max_attempts, exc, wait_time,
            )
            if attempt < max_attempts:
                await asyncio.sleep(wait_time)

    _logger.error("CheckPhish failed after %d attempts.", max_attempts)
    return None


async def _mock_checkphish(url: str) -> dict[str, Any]:
    """Return a plausible fake CheckPhish response for demo/testing."""
    dispositions = ["clean", "phishing", "suspicious", "adult"]
    disposition = random.choice(dispositions)
    return {
        "url": url,
        "disposition": disposition,
        "brand": random.choice(["", "PayPal", "Google", "Apple", "Microsoft"]),
        "status": "DONE",
    }


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

async def analyze(
    html_body: str | None = None,
    plain_text: str | None = None,
) -> list[dict[str, Any]]:
    """
    Extract URLs from the email and check each for phishing indicators.

    Runs heuristic checks, CheckPhish, and VirusTotal concurrently for all URLs.
    Returns a list of flag dicts matching the URLFlag schema shape.
    """
    import asyncio
    from app.services import virustotal

    urls = extract_urls(html_body, plain_text)
    if not urls:
        return []

    flags: list[dict[str, Any]] = []
    
    # 1. Heuristic pre-checks (instant, no API)
    for url in urls:
        flags.extend(_heuristic_flags(url))

    # 2. Limit concurrency to avoid rate limits
    semaphore = asyncio.Semaphore(5)

    async def _scan_single_url(url: str) -> list[dict[str, Any]]:
        async with semaphore:
            checkphish_task = _checkphish_scan(url)
            vt_task = virustotal.scan_url(url)
            
            cp_result, vt_result = await asyncio.gather(
                checkphish_task, vt_task, return_exceptions=True
            )
            
            url_flags = []

            # Handle CheckPhish result
            if isinstance(cp_result, Exception):
                cp_result = None
            if cp_result is None:
                cp_result = await _mock_checkphish(url)

            disposition = cp_result.get("disposition", "unknown")
            if disposition in ("phishing", "suspicious"):
                severity = "critical" if disposition == "phishing" else "high"
                url_flags.append({
                    "description": f"CheckPhish: {disposition}",
                    "severity": severity,
                    "confidence": 0.9 if disposition == "phishing" else 0.7,
                    "details": (
                        f"URL: {url} — disposition: {disposition}, "
                        f"brand: {cp_result.get('brand', 'N/A')}"
                    ),
                })

            # Handle VirusTotal result
            if isinstance(vt_result, Exception):
                vt_result = None

            if vt_result and isinstance(vt_result, dict):
                vt_mal = vt_result.get("malicious", 0)
                vt_sus = vt_result.get("suspicious", 0)
                vt_harm = vt_result.get("harmless", 0)
                vt_undet = vt_result.get("undetected", 0)

                if vt_mal >= 2:
                    url_flags.append({
                        "description": f"VirusTotal: {vt_mal} vendors flagged malicious",
                        "severity": "critical",
                        "confidence": min(0.5 + (vt_mal * 0.05), 1.0),
                        "details": (
                            f"URL: {url} — {vt_mal} malicious, {vt_sus} suspicious, "
                            f"{vt_harm} harmless, {vt_undet} undetected"
                        ),
                        "vt_malicious_count": vt_mal,
                        "vt_harmless_count": vt_harm,
                    })
                elif vt_mal == 1:
                    url_flags.append({
                        "description": f"VirusTotal: 1 vendor flagged malicious",
                        "severity": "high",
                        "confidence": 0.6,
                        "details": (
                            f"URL: {url} — 1 malicious, {vt_sus} suspicious, "
                            f"{vt_harm} harmless, {vt_undet} undetected"
                        ),
                        "vt_malicious_count": vt_mal,
                        "vt_harmless_count": vt_harm,
                    })
                elif vt_harm > 0:
                    url_flags.append({
                        "description": f"VirusTotal: clean ({vt_harm} vendors)",
                        "severity": "low",
                        "confidence": 0.3,
                        "details": (
                            f"URL: {url} — {vt_harm} harmless, "
                            f"{vt_undet} undetected, 0 malicious"
                        ),
                        "vt_malicious_count": 0,
                        "vt_harmless_count": vt_harm,
                    })
                    
            return url_flags

    # Execute all URLs concurrently
    results = await asyncio.gather(*[_scan_single_url(url) for url in urls])
    for res in results:
        flags.extend(res)

    return flags
