from datetime import datetime
from typing import Optional, List

from sqlmodel import SQLModel


# ---------------------------------------------------------------------------
# Request schemas
# ---------------------------------------------------------------------------

class EmailAnalysisCreate(SQLModel):
    """Schema for creating a new email analysis."""

    sender: str
    subject: str
    received_at: datetime
    threat_risk_score: float = 0.0
    verdict: str = "safe"
    user_id: Optional[int] = None


class EmailAnalysisUpdate(SQLModel):
    """Schema for partially updating an email analysis."""

    sender: Optional[str] = None
    subject: Optional[str] = None
    received_at: Optional[datetime] = None
    threat_risk_score: Optional[float] = None
    verdict: Optional[str] = None


# ---------------------------------------------------------------------------
# Response schemas
# ---------------------------------------------------------------------------

class FlagRead(SQLModel):
    """Shared response schema for any flag type."""

    id: int
    description: str
    severity: str
    confidence: float
    details: Optional[str] = None
    flagged_at: datetime


class EmailAnalysisRead(SQLModel):
    """Response schema for a single email analysis (no nested flags)."""

    id: int
    sender: str
    subject: str
    received_at: datetime
    threat_risk_score: float
    verdict: str
    analyzed_at: datetime
    user_id: Optional[int] = None


class EmailAnalysisReadWithFlags(EmailAnalysisRead):
    """Response schema that includes the related flags."""

    visual_flags: List[FlagRead] = []
    semantic_flags: List[FlagRead] = []
    url_flags: List[FlagRead] = []
