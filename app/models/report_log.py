from datetime import datetime, timezone
from typing import Optional, TYPE_CHECKING

from sqlmodel import SQLModel, Field, Relationship

if TYPE_CHECKING:
    from app.models.email_analysis import EmailAnalysis
    from app.models.user import User


class ReportLog(SQLModel, table=True):
    """Historical audit log entries for email analyses."""

    __tablename__ = "report_logs"

    id: Optional[int] = Field(default=None, primary_key=True)
    email_analysis_id: int = Field(foreign_key="email_analyses.id")
    action: str = Field(max_length=50)  # created | reviewed | escalated
    performed_by: Optional[int] = Field(default=None, foreign_key="users.id")
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    notes: Optional[str] = Field(default=None, max_length=2000)

    # Relationships
    email_analysis: Optional["EmailAnalysis"] = Relationship(
        back_populates="report_logs"
    )
    performed_by_user: Optional["User"] = Relationship(
        back_populates="report_logs"
    )
