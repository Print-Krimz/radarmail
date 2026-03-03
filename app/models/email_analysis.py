from datetime import datetime, timezone
from typing import Optional, List, TYPE_CHECKING

from sqlmodel import SQLModel, Field, Relationship

if TYPE_CHECKING:
    from app.models.user import User
    from app.models.flags import VisualFlag, SemanticFlag, URLFlag
    from app.models.report_log import ReportLog


class EmailAnalysis(SQLModel, table=True):
    """Stores metadata of scanned emails and their overall threat risk score."""

    __tablename__ = "email_analyses"

    id: Optional[int] = Field(default=None, primary_key=True)
    sender: str = Field(max_length=255)
    subject: str = Field(max_length=500)
    received_at: datetime
    threat_risk_score: float = Field(default=0.0, ge=0.0, le=100.0)
    verdict: str = Field(default="safe", max_length=20)
    analyzed_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    # Foreign key
    user_id: Optional[int] = Field(default=None, foreign_key="users.id")

    # Relationships
    user: Optional["User"] = Relationship(back_populates="email_analyses")
    visual_flags: List["VisualFlag"] = Relationship(back_populates="email_analysis")
    semantic_flags: List["SemanticFlag"] = Relationship(back_populates="email_analysis")
    url_flags: List["URLFlag"] = Relationship(back_populates="email_analysis")
    report_logs: List["ReportLog"] = Relationship(back_populates="email_analysis")
