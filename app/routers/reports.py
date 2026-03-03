"""
Reports Router
──────────────
GET /api/v1/reports/csv  — Download CSV of all scan data
GET /api/v1/reports/pdf  — Download styled PDF incident report
"""

from __future__ import annotations

import csv
import io
from datetime import datetime, timezone

from fastapi import APIRouter, Depends
from fastapi.responses import StreamingResponse
from sqlmodel import Session, select

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable,
)

from app.core.database import get_session
from app.models.email_analysis import EmailAnalysis
from app.models.flags import SemanticFlag, VisualFlag, URLFlag

router = APIRouter(
    prefix="/api/v1/reports",
    tags=["Reports"],
)


# ── helpers ──────────────────────────────────────────────────────────────────

def _load_analyses(session: Session) -> list[EmailAnalysis]:
    """Load all analyses with their flags, ordered newest-first."""
    stmt = select(EmailAnalysis).order_by(
        EmailAnalysis.analyzed_at.desc()  # type: ignore
    )
    return list(session.exec(stmt).all())


def _flag_summary(flags: list) -> str:
    """Summarise a list of flag objects into a semicolon-delimited string."""
    if not flags:
        return ""
    return "; ".join(
        f"[{f.severity}] {f.description}" for f in flags
    )


# ═════════════════════════════════════════════════════════════════════════════
# CSV EXPORT
# ═════════════════════════════════════════════════════════════════════════════

@router.get("/csv")
def export_csv(session: Session = Depends(get_session)):
    """Download a CSV of all email analyses and their flags."""

    analyses = _load_analyses(session)
    buf = io.StringIO()
    writer = csv.writer(buf)

    # Header
    writer.writerow([
        "ID", "Sender", "Subject", "Received At",
        "Threat Score", "Verdict", "Analyzed At",
        "Semantic Flags", "Visual Flags", "URL Flags",
    ])

    for a in analyses:
        writer.writerow([
            a.id,
            a.sender,
            a.subject,
            a.received_at.isoformat() if a.received_at else "",
            a.threat_risk_score,
            a.verdict,
            a.analyzed_at.isoformat() if a.analyzed_at else "",
            _flag_summary(a.semantic_flags),
            _flag_summary(a.visual_flags),
            _flag_summary(a.url_flags),
        ])

    buf.seek(0)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    filename = f"radarmail_report_{stamp}.csv"

    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


# ═════════════════════════════════════════════════════════════════════════════
# PDF EXPORT
# ═════════════════════════════════════════════════════════════════════════════

# Colour palette
_INDIGO = colors.HexColor("#6366f1")
_DARK   = colors.HexColor("#0f172a")
_SAFE   = colors.HexColor("#34d399")
_WARN   = colors.HexColor("#fbbf24")
_DANGER = colors.HexColor("#f87171")
_MUTED  = colors.HexColor("#94a3b8")
_WHITE  = colors.white


def _verdict_color(verdict: str) -> colors.Color:
    return {"safe": _SAFE, "suspicious": _WARN, "malicious": _DANGER}.get(
        verdict, _MUTED
    )


@router.get("/pdf")
def export_pdf(session: Session = Depends(get_session)):
    """Generate and download a styled PDF threat report."""

    analyses = _load_analyses(session)
    buf = io.BytesIO()

    doc = SimpleDocTemplate(
        buf, pagesize=A4,
        leftMargin=20 * mm, rightMargin=20 * mm,
        topMargin=20 * mm, bottomMargin=20 * mm,
    )

    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(
        "RMTitle", parent=styles["Title"],
        fontSize=24, textColor=_INDIGO, spaceAfter=4,
    ))
    styles.add(ParagraphStyle(
        "RMSubtitle", parent=styles["Normal"],
        fontSize=10, textColor=_MUTED, spaceAfter=16,
    ))
    styles.add(ParagraphStyle(
        "RMSection", parent=styles["Heading2"],
        fontSize=14, textColor=_INDIGO, spaceBefore=16, spaceAfter=8,
    ))
    styles.add(ParagraphStyle(
        "RMBody", parent=styles["Normal"],
        fontSize=9, textColor=_DARK, leading=13,
    ))
    styles.add(ParagraphStyle(
        "RMFlag", parent=styles["Normal"],
        fontSize=8, textColor=_DARK, leading=11, leftIndent=12,
    ))

    elements: list = []

    # ── Cover / header ────────────────────────────────────────────────────
    elements.append(Paragraph("RadarMail — Threat Report", styles["RMTitle"]))
    stamp = datetime.now(timezone.utc).strftime("%B %d, %Y  %H:%M UTC")
    elements.append(Paragraph(
        f"AI-Driven Visual Heuristic Email Security &nbsp;|&nbsp; Generated {stamp}",
        styles["RMSubtitle"],
    ))
    elements.append(HRFlowable(
        width="100%", thickness=1, color=_INDIGO, spaceAfter=12,
    ))

    # ── Executive summary ─────────────────────────────────────────────────
    total = len(analyses)
    safe = sum(1 for a in analyses if a.verdict == "safe")
    susp = sum(1 for a in analyses if a.verdict == "suspicious")
    mal  = sum(1 for a in analyses if a.verdict == "malicious")
    avg  = round(sum(a.threat_risk_score for a in analyses) / total, 1) if total else 0

    elements.append(Paragraph("Executive Summary", styles["RMSection"]))
    summary_data = [
        ["Total Scans", str(total)],
        ["Average Threat Score", str(avg)],
        ["Safe", str(safe)],
        ["Suspicious", str(susp)],
        ["Malicious", str(mal)],
    ]
    summary_table = Table(summary_data, colWidths=[120, 80])
    summary_table.setStyle(TableStyle([
        ("FONTNAME",   (0, 0), (-1, -1), "Helvetica"),
        ("FONTSIZE",   (0, 0), (-1, -1), 9),
        ("TEXTCOLOR",  (0, 0), (0, -1),  _MUTED),
        ("TEXTCOLOR",  (1, 0), (1, -1),  _DARK),
        ("FONTNAME",   (1, 0), (1, -1),  "Helvetica-Bold"),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))
    elements.append(summary_table)
    elements.append(Spacer(1, 12))

    # ── Scan overview table ───────────────────────────────────────────────
    elements.append(Paragraph("All Scans", styles["RMSection"]))

    overview_header = ["#", "Sender", "Subject", "Score", "Verdict", "Date"]
    overview_rows = [overview_header]
    for a in analyses:
        overview_rows.append([
            str(a.id),
            (a.sender[:28] + "…") if len(a.sender) > 30 else a.sender,
            (a.subject[:30] + "…") if len(a.subject) > 32 else a.subject,
            str(a.threat_risk_score),
            a.verdict.upper(),
            a.analyzed_at.strftime("%Y-%m-%d %H:%M") if a.analyzed_at else "",
        ])

    overview_table = Table(
        overview_rows,
        colWidths=[25, 110, 130, 40, 60, 90],
        repeatRows=1,
    )
    overview_style = [
        # Header
        ("BACKGROUND",    (0, 0), (-1, 0), _INDIGO),
        ("TEXTCOLOR",     (0, 0), (-1, 0), _WHITE),
        ("FONTNAME",      (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE",      (0, 0), (-1, 0), 8),
        # Body
        ("FONTNAME",      (0, 1), (-1, -1), "Helvetica"),
        ("FONTSIZE",      (0, 1), (-1, -1), 8),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING",    (0, 0), (-1, -1), 4),
        ("GRID",          (0, 0), (-1, -1), 0.5, colors.HexColor("#e2e8f0")),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [_WHITE, colors.HexColor("#f8fafc")]),
    ]
    # Colour-code verdict cells
    for i, a in enumerate(analyses, start=1):
        vc = _verdict_color(a.verdict)
        overview_style.append(("TEXTCOLOR", (4, i), (4, i), vc))
        overview_style.append(("FONTNAME",  (4, i), (4, i), "Helvetica-Bold"))

    overview_table.setStyle(TableStyle(overview_style))
    elements.append(overview_table)
    elements.append(Spacer(1, 16))

    # ── Per-analysis detail ───────────────────────────────────────────────
    elements.append(Paragraph("Detailed Flag Analysis", styles["RMSection"]))

    for a in analyses:
        all_flags = (
            [("Semantic", f) for f in a.semantic_flags] +
            [("Visual",   f) for f in a.visual_flags] +
            [("URL",      f) for f in a.url_flags]
        )
        if not all_flags:
            continue

        vc = _verdict_color(a.verdict)
        elements.append(Paragraph(
            f'<font color="{vc.hexval()}">[{a.verdict.upper()}]</font> '
            f'<b>#{a.id}</b> — {a.subject}',
            styles["RMBody"],
        ))
        elements.append(Spacer(1, 4))

        for module, flag in all_flags:
            sev_color = {
                "critical": "#f87171", "high": "#fb923c",
                "medium": "#fbbf24", "low": "#34d399",
            }.get(flag.severity, "#94a3b8")
            elements.append(Paragraph(
                f'<font color="{sev_color}">●</font> '
                f'<b>[{module} · {flag.severity}]</b> {flag.description}'
                + (f' — <i>{flag.details}</i>' if flag.details else ""),
                styles["RMFlag"],
            ))

        elements.append(Spacer(1, 10))
        elements.append(HRFlowable(
            width="100%", thickness=0.5, color=colors.HexColor("#e2e8f0"),
            spaceAfter=6,
        ))

    # ── Footer ────────────────────────────────────────────────────────────
    elements.append(Spacer(1, 20))
    elements.append(Paragraph(
        "This report was auto-generated by RadarMail. "
        "AI analysis powered by Google Gemini.",
        ParagraphStyle("footer", fontSize=7, textColor=_MUTED, alignment=1),
    ))

    doc.build(elements)
    buf.seek(0)

    stamp_file = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    filename = f"radarmail_report_{stamp_file}.pdf"

    return StreamingResponse(
        buf,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
