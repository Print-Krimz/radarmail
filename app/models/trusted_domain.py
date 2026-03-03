"""
Trusted Domain Model
────────────────────
Stores a whitelist of known-safe sender domains, along with a
category label and a numeric trust_level used as a score modifier.
"""

from __future__ import annotations

from typing import Optional

from sqlmodel import SQLModel, Field


class TrustedDomain(SQLModel, table=True):
    """A sender domain that is pre-approved as trustworthy."""

    __tablename__ = "trusted_domains"

    id: Optional[int] = Field(default=None, primary_key=True)
    domain: str = Field(max_length=255, unique=True, index=True)
    category: str = Field(
        max_length=50,
        default="corporate",
    )  # corporate | edu | gov | financial | tech
    trust_level: float = Field(
        default=0.8,
        ge=0.0,
        le=1.0,
    )
