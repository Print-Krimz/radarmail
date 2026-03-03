"""
URL Sandboxing Service
──────────────────────
In Docker mode: forwards URLs to the isolated sandbox microservice
over the sandbox_network (http://sandbox:8001/scan).

In local dev mode: falls back to running Playwright in-process or
returning mock results if Playwright is not installed.
"""

from __future__ import annotations

import base64
import logging
import os
from typing import Any

import httpx

logger = logging.getLogger(__name__)

# Internal Docker hostname for the sandbox microservice
SANDBOX_URL = os.getenv("SANDBOX_URL", "")

# Flag to track if Playwright is available (local dev only)
_PLAYWRIGHT_AVAILABLE: bool | None = None


# ── Docker mode: HTTP call to isolated sandbox container ──────────────────

async def _sandbox_urls_remote(urls: list[str]) -> list[dict[str, Any]]:
    """Send URLs to the isolated sandbox microservice."""
    async with httpx.AsyncClient(timeout=30.0) as client:
        resp = await client.post(
            f"{SANDBOX_URL}/scan",
            json={"urls": urls},
        )
        resp.raise_for_status()
        return resp.json()["results"]


# ── Local dev mode: in-process Playwright ─────────────────────────────────

async def _check_playwright() -> bool:
    """Lazy-check whether Playwright + Chromium are installed."""
    global _PLAYWRIGHT_AVAILABLE
    if _PLAYWRIGHT_AVAILABLE is not None:
        return _PLAYWRIGHT_AVAILABLE
    try:
        from playwright.async_api import async_playwright
        async with async_playwright() as p:
            browser = await p.chromium.launch(headless=True)
            await browser.close()
        _PLAYWRIGHT_AVAILABLE = True
    except Exception as exc:
        logger.warning("Playwright not available (%s) — sandbox will use mock mode.", exc)
        _PLAYWRIGHT_AVAILABLE = False
    return _PLAYWRIGHT_AVAILABLE


async def _sandbox_url_real(url: str) -> dict[str, Any]:
    """Visit *url* in headless Chromium, capture metadata + screenshot."""
    from playwright.async_api import async_playwright

    redirects: list[str] = []

    async with async_playwright() as p:
        browser = await p.chromium.launch(headless=True)
        context = await browser.new_context(
            ignore_https_errors=True,
            user_agent=(
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) "
                "Chrome/120.0.0.0 Safari/537.36"
            ),
        )
        page = await context.new_page()

        # Track redirects
        page.on("response", lambda resp: redirects.append(resp.url))

        try:
            response = await page.goto(url, wait_until="domcontentloaded", timeout=15000)
            final_url = page.url
            title = await page.title()
            status = response.status if response else None

            # Capture screenshot as base64
            screenshot_bytes = await page.screenshot(type="png", full_page=False)
            screenshot_b64 = base64.b64encode(screenshot_bytes).decode()

        except Exception as exc:
            final_url = url
            title = None
            status = None
            screenshot_b64 = None
            redirects.append(f"Error: {exc}")

        await browser.close()

    return {
        "url": url,
        "final_url": final_url,
        "redirect_chain": redirects[:20],
        "redirect_count": len(redirects),
        "page_title": title,
        "status_code": status,
        "screenshot_b64": screenshot_b64,
    }


async def _sandbox_url_mock(url: str) -> dict[str, Any]:
    """Return a plausible mock sandbox result when Playwright is unavailable."""
    return {
        "url": url,
        "final_url": url,
        "redirect_chain": [url],
        "redirect_count": 1,
        "page_title": "Mock Sandbox Result (Playwright not installed)",
        "status_code": 200,
        "screenshot_b64": None,
    }


# ── Public API ────────────────────────────────────────────────────────────

async def analyze(urls: list[str]) -> list[dict[str, Any]]:
    """
    Sandbox each URL.

    If SANDBOX_URL is set (Docker mode), delegates to the isolated container.
    Otherwise falls back to local Playwright or mock mode.
    """
    if not urls:
        return []

    # Docker mode — delegate to the isolated microservice
    if SANDBOX_URL:
        try:
            return await _sandbox_urls_remote(urls)
        except Exception as exc:
            logger.error("Remote sandbox call failed: %s — falling back to local", exc)

    # Local dev mode
    available = await _check_playwright()
    results: list[dict[str, Any]] = []

    for url in urls:
        try:
            if available:
                result = await _sandbox_url_real(url)
            else:
                result = await _sandbox_url_mock(url)
            results.append(result)
        except Exception as exc:
            logger.error("Sandbox error for %s: %s", url, exc)
            results.append({
                "url": url,
                "final_url": url,
                "redirect_chain": [],
                "redirect_count": 0,
                "page_title": None,
                "status_code": None,
                "screenshot_b64": None,
                "error": str(exc),
            })

    return results
