"""
Dashboard Router
────────────────
GET /api/v1/dashboard/stats

Returns aggregated scan statistics for the extension dashboard:
verdict counts, flag breakdown, score trends, and recent scans.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone

from fastapi import APIRouter, Depends
from sqlmodel import Session, select, func

from app.core.database import get_session
from app.models.email_analysis import EmailAnalysis
from app.models.flags import SemanticFlag, VisualFlag, URLFlag
from app.schemas.dashboard import (
    DashboardStats,
    VerdictCounts,
    FlagBreakdown,
    ScoreTrendPoint,
    RecentScan,
)

router = APIRouter(
    prefix="/api/v1/dashboard",
    tags=["Dashboard"],
)


@router.get("/stats", response_model=DashboardStats)
def get_dashboard_stats(session: Session = Depends(get_session)):
    """Return aggregated statistics for the dashboard."""

    # --- Total scans & average score --------------------------------------
    total_scans = session.exec(
        select(func.count()).select_from(EmailAnalysis)
    ).one()

    avg_score_raw = session.exec(
        select(func.avg(EmailAnalysis.threat_risk_score))
    ).one()
    avg_score = round(float(avg_score_raw or 0), 2)

    # --- Verdict counts ---------------------------------------------------
    verdicts = session.exec(
        select(EmailAnalysis.verdict, func.count())
        .group_by(EmailAnalysis.verdict)
    ).all()
    vc = VerdictCounts()
    for verdict, count in verdicts:
        if verdict == "safe":
            vc.safe = count
        elif verdict == "suspicious":
            vc.suspicious = count
        elif verdict == "malicious":
            vc.malicious = count

    # --- Flag breakdown ---------------------------------------------------
    sem_count = session.exec(
        select(func.count()).select_from(SemanticFlag)
    ).one()
    vis_count = session.exec(
        select(func.count()).select_from(VisualFlag)
    ).one()
    url_count = session.exec(
        select(func.count()).select_from(URLFlag)
    ).one()

    fb = FlagBreakdown(
        semantic=sem_count or 0,
        visual=vis_count or 0,
        url=url_count or 0,
    )

    # --- Recent scans (last 20) -------------------------------------------
    recent_rows = session.exec(
        select(EmailAnalysis)
        .order_by(EmailAnalysis.analyzed_at.desc())  # type: ignore
        .limit(20)
    ).all()

    recent_scans = [
        RecentScan(
            id=r.id,  # type: ignore
            sender=r.sender,
            subject=r.subject,
            threat_risk_score=r.threat_risk_score,
            verdict=r.verdict,
            analyzed_at=r.analyzed_at,
        )
        for r in recent_rows
    ]

    # --- Score trend (daily averages) -------------------------------------
    trend_rows = session.exec(
        select(EmailAnalysis.analyzed_at, EmailAnalysis.threat_risk_score)
        .order_by(EmailAnalysis.analyzed_at.asc())  # type: ignore
    ).all()

    daily: dict[str, list[float]] = defaultdict(list)
    for analyzed_at, score in trend_rows:
        day = analyzed_at.strftime("%Y-%m-%d")
        daily[day].append(score)

    score_trend = [
        ScoreTrendPoint(
            date=day,
            avg_score=round(sum(scores) / len(scores), 2),
            count=len(scores),
        )
        for day, scores in sorted(daily.items())
    ]

    return DashboardStats(
        total_scans=total_scans or 0,
        verdict_counts=vc,
        avg_score=avg_score,
        recent_scans=recent_scans,
        flag_breakdown=fb,
        score_trend=score_trend,
    )
