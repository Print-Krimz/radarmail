"""
Unified Scan Router
───────────────────
POST /api/v1/scan

Orchestrates Gemini multimodal analysis, phishing link detection,
and URL sandboxing. Computes the Threat Risk Score, persists
everything to PostgreSQL, and returns a comprehensive result.
"""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends
from sqlmodel import Session

from app.core.database import get_session
from app.models.email_analysis import EmailAnalysis
from app.models.flags import SemanticFlag, VisualFlag, URLFlag
from app.models.report_log import ReportLog
from app.schemas.scan import ScanRequest, ScanResponse, FlagOut, SandboxResult
from app.services import gemini, phishing, sandbox, scoring, cache, sanitizer, trust, pii
from app.services.phishing import extract_urls

router = APIRouter(
    prefix="/api/v1",
    tags=["Scan"],
)


# ---------------------------------------------------------------------------
# POST /api/v1/scan
# ---------------------------------------------------------------------------

@router.post("/scan", response_model=ScanResponse, status_code=201)
async def run_scan(
    payload: ScanRequest,
    session: Session = Depends(get_session),
):
    """
    Full-pipeline email scan.

    1. Gemini multimodal analysis (semantic + visual).
    2. Phishing link detection (CheckPhish + heuristics).
    3. URL sandboxing (Playwright headless).
    4. Threat scoring and persistence.
    """
    try:
    
        # --- 0. Pre-processing & Caching --------------------------------------
    
        # Anti-evasion: strip hidden HTML and zero-width characters
        clean_html = sanitizer.strip_hidden_html(payload.email_body_html or "")
        clean_text = sanitizer.sanitize_text(payload.email_body_text or "")
    
        extracted_urls = extract_urls(clean_html, clean_text)

        # --- Sender trust verification ---
        trust.seed_trusted_domains(session)
        sender_trusted, trust_level = trust.is_trusted_sender(
            payload.email_sender, session
        )
        
        # Generate unique signature for this email
        payload_hash = cache.generate_hash(
            body_text=clean_text,
            body_html=clean_html,
            extracted_urls=extracted_urls,
        )
        
        cached_result = cache.get_cached_scan(payload_hash)
        
        if cached_result:
            # CACHE HIT: Skip heavy API calls
            score = cached_result["threat_risk_score"]
            verdict = cached_result["verdict"]
            sem_flags = cached_result["semantic_flags"]
            vis_flags = cached_result["visual_flags"]
            url_flags = cached_result["url_flags"]
            sbx_results = cached_result["sandbox_results"]
            domain_alignment = 1.0  # default for cached path
            notes = f"Automated scan (CACHE HIT) — score {score}, verdict {verdict}"
        else:
            # CACHE MISS: Run full analysis pipeline
            
            # --- 1. PII sanitization (privacy: mask before external AI) -----------
            pii_safe_text = pii.sanitize_pii(clean_text)

            # --- 2. Gemini multimodal analysis ------------------------------------
            gemini_result = await gemini.analyze(
                sender=payload.email_sender,
                subject=payload.email_subject,
                body_text=pii_safe_text,
                images_b64=payload.images,
                extracted_urls=extracted_urls,
            )
            sem_flags = gemini_result["semantic_flags"]
            vis_flags = gemini_result["visual_flags"]
            gemini_risk_score = gemini_result.get("semantic_risk_score")
    
            # --- 2. Phishing link detection ---------------------------------------
            url_flags = await phishing.analyze(
                html_body=clean_html,
                plain_text=payload.email_body_text,
            )
    
            # --- 3. URL sandboxing ------------------------------------------------
            sbx_results = await sandbox.analyze(extracted_urls[:5])  # cap to 5 URLs
    
            # --- 4. Domain alignment check ----------------------------------------
            visual_brand = None
            for vf in vis_flags:
                desc = (vf.get("description") or "").lower()
                if "logo" in desc or "brand" in desc:
                    visual_brand = vf.get("details", "")
                    break

            domain_alignment = trust.check_domain_alignment(
                sender_email=payload.email_sender,
                extracted_links=extracted_urls,
                visual_brand=visual_brand,
            )

            # --- 5. Compute score -------------------------------------------------
            score, verdict = scoring.calculate(
                semantic_flags=sem_flags,
                visual_flags=vis_flags,
                url_flags=url_flags,
                sandbox_results=sbx_results,
                gemini_risk_score=gemini_risk_score,
                sender_trusted=sender_trusted,
                trust_modifier=1.0 - trust_level,  # 0.9 trust → 0.1 modifier
                domain_alignment_modifier=domain_alignment,
            )
            notes = f"Automated scan — score {score}, verdict {verdict}"
            
            # --- 6. Save to Cache -------------------------------------------------
            cache.set_cached_scan(payload_hash, {
                "threat_risk_score": score,
                "verdict": verdict,
                "semantic_flags": sem_flags,
                "visual_flags": vis_flags,
                "url_flags": url_flags,
                "sandbox_results": sbx_results,
            })
    
        # --- 6. Persist to database -------------------------------------------
    
        analysis = EmailAnalysis(
            sender=payload.email_sender,
            subject=payload.email_subject,
            received_at=datetime.now(timezone.utc),
            threat_risk_score=score,
            verdict=verdict,
            analyzed_at=datetime.now(timezone.utc),
            user_id=payload.user_id,
        )
        session.add(analysis)
        session.commit()
        session.refresh(analysis)
    
        # Persist individual flags
        _persist_flags(session, analysis.id, "semantic", sem_flags)
        _persist_flags(session, analysis.id, "visual", vis_flags)
        _persist_flags(session, analysis.id, "url", url_flags)
    
        # Audit log
        log = ReportLog(
            email_analysis_id=analysis.id,
            action="created",
            performed_by=payload.user_id,
            notes=notes,
        )
        session.add(log)
        session.commit()
    
        # --- 7. Build response ------------------------------------------------
    
        session.refresh(analysis)
    
        # Build trust note for the frontend
        trust_note = None
        if sender_trusted and verdict == "safe":
            sender_domain = payload.email_sender.split("@")[-1] if "@" in payload.email_sender else ""
            trust_note = f"Sender domain verified: {sender_domain}"
            if domain_alignment < 0.5:
                trust_note += " — domain matches email branding"

        return ScanResponse(
            analysis_id=analysis.id,
            threat_risk_score=score,
            verdict=verdict,
            trust_note=trust_note,
            semantic_flags=[
                FlagOut(**_flag_to_dict(f)) for f in analysis.semantic_flags
            ],
            visual_flags=[
                FlagOut(**_flag_to_dict(f)) for f in analysis.visual_flags
            ],
            url_flags=[
                FlagOut(**_flag_to_dict(f)) for f in analysis.url_flags
            ],
            sandbox_results=[SandboxResult(**r) for r in sbx_results],
        )
    except Exception as e:
        import traceback
        from fastapi.responses import JSONResponse
        return JSONResponse(status_code=400, content={'detail': traceback.format_exc()})


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_FLAG_MODEL_MAP = {
    "semantic": SemanticFlag,
    "visual":   VisualFlag,
    "url":      URLFlag,
}


def _persist_flags(
    session: Session,
    analysis_id: int,
    module: str,
    flags: list[dict],
) -> None:
    """Bulk-insert flag dicts as ORM rows."""
    model_cls = _FLAG_MODEL_MAP[module]
    for f in flags:
        # Normalize to dict whether it's a Pydantic model (live) or dict (cached JSON)
        f_dict = f.model_dump() if hasattr(f, 'model_dump') else (f.dict() if hasattr(f, 'dict') else f)
        
        row = model_cls(
            email_analysis_id=analysis_id,
            description=f_dict["description"],
            severity=f_dict["severity"],
            confidence=f_dict["confidence"],
            details=f_dict.get("details"),
        )
        # Attach VirusTotal counts for URL flags
        if module == "url" and hasattr(row, "vt_malicious_count"):
            row.vt_malicious_count = f_dict.get("vt_malicious_count")
            row.vt_harmless_count = f_dict.get("vt_harmless_count")
        session.add(row)
    session.commit()


def _flag_to_dict(flag) -> dict:
    """Convert a flag ORM object to a dict suitable for FlagOut."""
    return {
        "id": flag.id,
        "description": flag.description,
        "severity": flag.severity,
        "confidence": flag.confidence,
        "details": flag.details,
        "flagged_at": flag.flagged_at,
    }
