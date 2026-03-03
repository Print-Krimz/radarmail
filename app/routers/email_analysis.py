from fastapi import APIRouter, Depends, HTTPException, Query
from sqlmodel import Session, select

from app.core.database import get_session
from app.models.email_analysis import EmailAnalysis
from app.schemas.email_analysis import (
    EmailAnalysisCreate,
    EmailAnalysisUpdate,
    EmailAnalysisRead,
    EmailAnalysisReadWithFlags,
)

router = APIRouter(
    prefix="/api/v1/email-analyses",
    tags=["Email Analyses"],
)


# ---------------------------------------------------------------------------
# CREATE
# ---------------------------------------------------------------------------

@router.post("/", response_model=EmailAnalysisRead, status_code=201)
def create_email_analysis(
    payload: EmailAnalysisCreate,
    session: Session = Depends(get_session),
):
    """Create a new email analysis record."""
    analysis = EmailAnalysis.model_validate(payload)
    session.add(analysis)
    session.commit()
    session.refresh(analysis)
    return analysis


# ---------------------------------------------------------------------------
# READ (list)
# ---------------------------------------------------------------------------

@router.get("/", response_model=list[EmailAnalysisRead])
def list_email_analyses(
    skip: int = Query(0, ge=0),
    limit: int = Query(20, ge=1, le=100),
    session: Session = Depends(get_session),
):
    """Return a paginated list of email analyses."""
    statement = select(EmailAnalysis).offset(skip).limit(limit)
    results = session.exec(statement).all()
    return results


# ---------------------------------------------------------------------------
# READ (single, with flags)
# ---------------------------------------------------------------------------

@router.get("/{analysis_id}", response_model=EmailAnalysisReadWithFlags)
def get_email_analysis(
    analysis_id: int,
    session: Session = Depends(get_session),
):
    """Return a single email analysis with its related flags."""
    analysis = session.get(EmailAnalysis, analysis_id)
    if not analysis:
        raise HTTPException(status_code=404, detail="Email analysis not found")
    return analysis


# ---------------------------------------------------------------------------
# UPDATE (partial)
# ---------------------------------------------------------------------------

@router.patch("/{analysis_id}", response_model=EmailAnalysisRead)
def update_email_analysis(
    analysis_id: int,
    payload: EmailAnalysisUpdate,
    session: Session = Depends(get_session),
):
    """Partially update an existing email analysis."""
    analysis = session.get(EmailAnalysis, analysis_id)
    if not analysis:
        raise HTTPException(status_code=404, detail="Email analysis not found")

    update_data = payload.model_dump(exclude_unset=True)
    for key, value in update_data.items():
        setattr(analysis, key, value)

    session.add(analysis)
    session.commit()
    session.refresh(analysis)
    return analysis


# ---------------------------------------------------------------------------
# DELETE
# ---------------------------------------------------------------------------

@router.delete("/{analysis_id}", status_code=204)
def delete_email_analysis(
    analysis_id: int,
    session: Session = Depends(get_session),
):
    """Delete an email analysis record."""
    analysis = session.get(EmailAnalysis, analysis_id)
    if not analysis:
        raise HTTPException(status_code=404, detail="Email analysis not found")

    session.delete(analysis)
    session.commit()
    return None
