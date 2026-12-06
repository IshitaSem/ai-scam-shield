"""Health check endpoint."""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import get_db
from app.schemas import HealthResponse

router = APIRouter(tags=["Health"])


@router.get("/health", response_model=HealthResponse, summary="Check API, database, and AI engine readiness")
def health_check(db: Session = Depends(get_db)) -> HealthResponse:
    """Return service health, DB connectivity, and whether Gemini AI key is configured."""
    settings = get_settings()
    db_status = "connected"
    overall_status = "ok"
    try:
        db.execute(text("SELECT 1"))
    except SQLAlchemyError:
        db_status = "error"
        overall_status = "degraded"

    ai_status = "available" if (settings.ai_provider.lower() == "gemini" and settings.ai_configured) else "unavailable"

    return HealthResponse(
        status=overall_status,  # type: ignore[arg-type]
        service=settings.app_name,
        version=settings.app_version,
        database=db_status,  # type: ignore[arg-type]
        aiProvider=settings.ai_provider,
        aiModel=settings.ai_model,
        aiStatus=ai_status,  # type: ignore[arg-type]
        demoMode=True,
        timestamp=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    )
