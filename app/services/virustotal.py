"""
VirusTotal v3 API Service
─────────────────────────
Two-step async URL scanning via the VirusTotal REST API.

1. POST /urls → submit URL for analysis → get analysis ID
2. GET /analyses/{id} → retrieve vendor consensus stats

Returns aggregated stats: malicious, suspicious, harmless, undetected counts.
Falls back to None gracefully if no API key or on error.
"""

from __future__ import annotations

import asyncio
import base64
import logging
from typing import Any

import httpx

from app.core.config import settings

logger = logging.getLogger(__name__)

_VT_BASE = "https://www.virustotal.com/api/v3"


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

async def scan_url(url: str) -> dict[str, Any] | None:
    """
    Submit a URL to VirusTotal and return consensus stats.

    Returns:
        {
            "url": str,
            "malicious": int,
            "suspicious": int,
            "harmless": int,
            "undetected": int,
        }
        or None on error / no API key.
    """
    api_key = settings.VIRUSTOTAL_API_KEY
    if not api_key:
        return None

    headers = {"x-apikey": api_key}

    try:
        async with httpx.AsyncClient(timeout=30) as client:
            # Step 1: Submit URL for analysis
            submit_resp = await client.post(
                f"{_VT_BASE}/urls",
                headers=headers,
                data={"url": url},
            )
            submit_resp.raise_for_status()
            submit_data = submit_resp.json()

            analysis_id = submit_data.get("data", {}).get("id")
            if not analysis_id:
                # Fallback: use URL-safe base64 ID for lookup
                url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
                analysis_id = None
                # Try direct URL lookup instead
                url_resp = await client.get(
                    f"{_VT_BASE}/urls/{url_id}",
                    headers=headers,
                )
                if url_resp.status_code == 200:
                    url_data = url_resp.json()
                    stats = url_data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                    return _build_result(url, stats)
                return None

            # Step 2: Poll for analysis results (max 3 attempts)
            for attempt in range(4):
                await asyncio.sleep(3 if attempt > 0 else 1)

                analysis_resp = await client.get(
                    f"{_VT_BASE}/analyses/{analysis_id}",
                    headers=headers,
                )
                analysis_resp.raise_for_status()
                analysis_data = analysis_resp.json()

                status = analysis_data.get("data", {}).get("attributes", {}).get("status")
                if status == "completed":
                    stats = analysis_data.get("data", {}).get("attributes", {}).get("stats", {})
                    return _build_result(url, stats)

            logger.warning("VirusTotal analysis timed out for: %s", url)
            return None

    except httpx.HTTPStatusError as exc:
        logger.warning("VirusTotal HTTP error for %s: %s", url, exc.response.status_code)
        return None
    except Exception as exc:
        logger.warning("VirusTotal error for %s: %s", url, exc)
        return None


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _build_result(url: str, stats: dict) -> dict[str, Any]:
    """Normalise VT stats into our standard format."""
    return {
        "url": url,
        "malicious": stats.get("malicious", 0),
        "suspicious": stats.get("suspicious", 0),
        "harmless": stats.get("harmless", 0),
        "undetected": stats.get("undetected", 0),
    }


async def scan_urls_batch(urls: list[str], max_concurrent: int = 3) -> list[dict[str, Any] | None]:
    """
    Scan multiple URLs concurrently (throttled to max_concurrent).

    Returns a list of results in the same order as input URLs.
    """
    semaphore = asyncio.Semaphore(max_concurrent)

    async def _limited_scan(url: str) -> dict[str, Any] | None:
        async with semaphore:
            return await scan_url(url)

    return await asyncio.gather(*[_limited_scan(u) for u in urls])
