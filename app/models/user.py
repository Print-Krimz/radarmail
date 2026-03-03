from datetime import datetime, timezone
from typing import Optional, List, TYPE_CHECKING

from sqlmodel import SQLModel, Field, Relationship

if TYPE_CHECKING:
    from app.models.email_analysis import EmailAnalysis
    from app.models.report_log import ReportLog


class User(SQLModel, table=True):
    """User model for authentication and ownership of analyses."""

    __tablename__ = "users"

    id: Optional[int] = Field(default=None, primary_key=True)
    username: str = Field(index=True, unique=True, max_length=50)
    email: str = Field(index=True, unique=True, max_length=255)
    hashed_password: str = Field(max_length=255)
    is_active: bool = Field(default=True)
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    # Relationships
    email_analyses: List["EmailAnalysis"] = Relationship(back_populates="user")
    report_logs: List["ReportLog"] = Relationship(back_populates="performed_by_user")
