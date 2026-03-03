"""
Caching Service
───────────────
Provides a Redis-backed caching layer to avoid redundant API calls
(Gemini, CheckPhish) for identical emails within a 10-minute window.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
from datetime import datetime, timezone
from typing import Any

import redis

logger = logging.getLogger(__name__)

# Defaults to localhost if not running in Docker
REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6379/0")

# 10 minutes TTL
CACHE_TTL_SECONDS = 600

# Initialize Redis client lazily
_redis_client: redis.Redis | None = None


def get_redis() -> redis.Redis | None:
    """Return the global Redis client, connecting if necessary. Returns None if unreachable."""
    global _redis_client
    if _redis_client is not None:
        return _redis_client

    try:
        client = redis.from_url(REDIS_URL, decode_responses=True)
        client.ping()
        _redis_client = client
        logger.info("Connected to Redis at %s", REDIS_URL)
        return client
    except redis.ConnectionError as exc:
        logger.warning("Redis is unreachable, caching disabled. Error: %s", exc)
        return None


def generate_hash(body_text: str, body_html: str, extracted_urls: list[str]) -> str:
    """
    Generate a highly collision-resistant SHA256 hash representing the
    semantic content and attack vectors of the email.
    """
    hasher = hashlib.sha256()
    
    # 1. Base content
    hasher.update(body_text.encode("utf-8"))
    
    # 2. Add raw HTML just in case visual tricks are embedded but text is identical
    if body_html:
        hasher.update(body_html.encode("utf-8"))
        
    # 3. Explicitly hash the URLs to ensure tiny link changes bust the cache
    for url in sorted(extracted_urls):
        hasher.update(url.encode("utf-8"))
        
    return f"scan:sha256:{hasher.hexdigest()}"


def get_cached_scan(payload_hash: str) -> dict[str, Any] | None:
    """
    Retrieve a previously completed scan from Redis.
    """
    r = get_redis()
    if not r:
        return None
        
    try:
        cached_data = r.get(payload_hash)
        if cached_data:
            logger.info("🟢 CACHE HIT: Payload hash %s", payload_hash)
            return json.loads(cached_data)
        
        logger.info("🔴 CACHE MISS: Payload hash %s", payload_hash)
    except Exception as exc:
        logger.error("Failed to read from cache: %s", exc)
        
    return None


def set_cached_scan(payload_hash: str, scan_results: dict[str, Any]) -> None:
    """
    Save the scan results to Redis with a 10-minute TTL.
    """
    r = get_redis()
    if not r:
        return
        
    # Add a cache timestamp for debugging/auditing
    scan_results["_cached_at"] = datetime.now(timezone.utc).isoformat()
    
    try:
        # Provide a default encoder for Pydantic models and datetimes
        def _json_serial(obj):
            if hasattr(obj, 'model_dump'):
                return obj.model_dump()
            if hasattr(obj, 'dict'):
                return obj.dict()
            if isinstance(obj, datetime):
                return obj.isoformat()
            if hasattr(obj, '__str__'):
                return str(obj)
            raise TypeError(f"Type {type(obj)} not serializable")

        r.setex(
            name=payload_hash,
            time=CACHE_TTL_SECONDS,
            value=json.dumps(scan_results, default=_json_serial)
        )
        logger.info(
            "💾 CACHE SAVED: Payload hash %s (TTL: %ds)", 
            payload_hash, 
            CACHE_TTL_SECONDS
        )
    except Exception as exc:
        logger.error("Failed to write to cache: %s", exc)
