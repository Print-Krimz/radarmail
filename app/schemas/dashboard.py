"""Pydantic schemas for the dashboard stats endpoint."""

from __future__ import annotations

from datetime import datetime
from typing import Optional

from sqlmodel import SQLModel


class RecentScan(SQLModel):
    """A single recent scan summary."""
    id: int
    sender: str
    subject: str
    threat_risk_score: float
    verdict: str
    analyzed_at: datetime


class ScoreTrendPoint(SQLModel):
    """One data point on the daily score trend chart."""
    date: str
    avg_score: float
    count: int


class VerdictCounts(SQLModel):
    safe: int = 0
    suspicious: int = 0
    malicious: int = 0


class FlagBreakdown(SQLModel):
    semantic: int = 0
    visual: int = 0
    url: int = 0


class DashboardStats(SQLModel):
    """Full dashboard statistics response."""
    total_scans: int
    verdict_counts: VerdictCounts
    avg_score: float
    recent_scans: list[RecentScan]
    flag_breakdown: FlagBreakdown
    score_trend: list[ScoreTrendPoint]
