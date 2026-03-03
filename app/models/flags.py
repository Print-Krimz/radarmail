from datetime import datetime, timezone
from typing import Optional, TYPE_CHECKING

from sqlmodel import SQLModel, Field, Relationship

if TYPE_CHECKING:
    from app.models.email_analysis import EmailAnalysis


# ---------------------------------------------------------------------------
# Base mixin with shared columns for all flag types
# ---------------------------------------------------------------------------

class _FlagBase(SQLModel):
    """Shared fields for VisualFlag, SemanticFlag, and URLFlag."""

    description: str = Field(max_length=500)
    severity: str = Field(max_length=20)  # low | medium | high | critical
    confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    details: Optional[str] = Field(default=None, max_length=2000)
    flagged_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


# ---------------------------------------------------------------------------
# Concrete flag models
# ---------------------------------------------------------------------------

class VisualFlag(_FlagBase, table=True):
    """Flags raised by the visual-heuristic analysis module."""

    __tablename__ = "visual_flags"

    id: Optional[int] = Field(default=None, primary_key=True)
    email_analysis_id: int = Field(foreign_key="email_analyses.id")

    email_analysis: Optional["EmailAnalysis"] = Relationship(
        back_populates="visual_flags"
    )


class SemanticFlag(_FlagBase, table=True):
    """Flags raised by the semantic / NLP analysis module."""

    __tablename__ = "semantic_flags"

    id: Optional[int] = Field(default=None, primary_key=True)
    email_analysis_id: int = Field(foreign_key="email_analyses.id")

    email_analysis: Optional["EmailAnalysis"] = Relationship(
        back_populates="semantic_flags"
    )


class URLFlag(_FlagBase, table=True):
    """Flags raised by the URL / link analysis module."""

    __tablename__ = "url_flags"

    id: Optional[int] = Field(default=None, primary_key=True)
    email_analysis_id: int = Field(foreign_key="email_analyses.id")

    # VirusTotal vendor consensus stats
    vt_malicious_count: Optional[int] = Field(default=None)
    vt_harmless_count: Optional[int] = Field(default=None)

    email_analysis: Optional["EmailAnalysis"] = Relationship(
        back_populates="url_flags"
    )
