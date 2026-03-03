"""
RadarMail — Isolated Sandbox Microservice
──────────────────────────────────────────
A minimal FastAPI app that runs inside the air-gapped sandbox container.
It accepts a URL, launches headless Chromium via Playwright, captures
redirect chains + screenshots, and returns JSON.

This service has ZERO access to the database or any AI SDKs.
"""

from __future__ import annotations

import base64
import logging
from typing import Any

from fastapi import FastAPI
from pydantic import BaseModel

logger = logging.getLogger(__name__)

app = FastAPI(
    title="RadarMail Sandbox",
    version="1.0.0",
    description="Isolated Playwright URL scanner — no database access.",
)


# ── Request / Response schemas ────────────────────────────────────────────

class ScanRequest(BaseModel):
    urls: list[str]


class SandboxResult(BaseModel):
    url: str
    final_url: str
    redirect_chain: list[str]
    redirect_count: int
    page_title: str | None
    status_code: int | None
    screenshot_b64: str | None
    error: str | None = None


class ScanResponse(BaseModel):
    results: list[SandboxResult]


# ── Core scanning logic ──────────────────────────────────────────────────

async def _scan_url(url: str) -> dict[str, Any]:
    """Visit a URL in headless Chromium, capture forensic metadata."""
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
        page.on("response", lambda resp: redirects.append(resp.url))

        try:
            response = await page.goto(
                url, wait_until="domcontentloaded", timeout=15000,
            )
            final_url = page.url
            title = await page.title()
            status = response.status if response else None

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


# ── Endpoints ─────────────────────────────────────────────────────────────

@app.get("/health")
def health():
    return {"status": "online", "service": "sandbox"}


@app.post("/scan", response_model=ScanResponse)
async def scan_urls(req: ScanRequest):
    """Scan one or more URLs in isolated headless Chromium."""
    results: list[dict[str, Any]] = []

    for url in req.urls:
        try:
            result = await _scan_url(url)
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

    return ScanResponse(results=results)
