from datetime import datetime
from typing import Optional, List

from sqlmodel import SQLModel


# ---------------------------------------------------------------------------
# Request
# ---------------------------------------------------------------------------

class ScanRequest(SQLModel):
    """Payload submitted to the unified /api/v1/scan endpoint."""

    email_subject: str
    email_sender: str
    email_body_text: Optional[str] = None
    email_body_html: Optional[str] = None
    images: List[str] = []          # base64-encoded image data
    user_id: Optional[int] = None


# ---------------------------------------------------------------------------
# Nested response models
# ---------------------------------------------------------------------------

class FlagOut(SQLModel):
    """A single flag raised by any analysis module."""

    id: Optional[int] = None
    description: str
    severity: str
    confidence: float
    details: Optional[str] = None
    flagged_at: Optional[datetime] = None


class SandboxResult(SQLModel):
    """Result from the URL sandbox module."""

    url: str
    final_url: str
    redirect_chain: List[str] = []
    redirect_count: int = 0
    page_title: Optional[str] = None
    status_code: Optional[int] = None
    screenshot_b64: Optional[str] = None
    error: Optional[str] = None


# ---------------------------------------------------------------------------
# Response
# ---------------------------------------------------------------------------

class ScanResponse(SQLModel):
    """Full response returned by the /api/v1/scan endpoint."""

    analysis_id: int
    threat_risk_score: float
    verdict: str
    trust_note: Optional[str] = None
    semantic_flags: List[FlagOut] = []
    visual_flags: List[FlagOut] = []
    url_flags: List[FlagOut] = []
    sandbox_results: List[SandboxResult] = []
