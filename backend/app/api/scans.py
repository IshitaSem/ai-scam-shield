"""Scanning, scan history, detail lookup, deletion, and export endpoints."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from math import ceil
from typing import Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy import Select, desc, func, or_, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.api.deps import enforce_rate_limit, get_current_active_user, get_risk_engine
from app.config import get_settings
from app.database import ensure_utc, get_db
from app.models import Notification, Scan, User
from app.schemas import (
    DeleteScanResponse,
    EmailScanRequest,
    HistoryListItem,
    MessageScanRequest,
    PaginationMeta,
    ScanHistoryResponse,
    ScanResult,
    ThreatSignal,
    WebsiteScanRequest,
)
from app.security.input_validation import InputValidationError, validate_text_input
from app.security.ssrf_blocker import SSRFError
from app.services.export_service import export_scans_csv, export_scans_json
from app.services.risk_engine import HybridRiskEngine

router = APIRouter(tags=["Scans & History"])


def format_relative_time(dt: datetime) -> str:
    """Format timestamps cleanly to match the frontend HistoryList display."""
    target = ensure_utc(dt)
    now = datetime.now(timezone.utc)
    delta = now - target
    seconds = int(delta.total_seconds())
    if seconds < 60:
        return "Just now"
    minutes = seconds // 60
    if minutes < 60:
        return f"{minutes} min ago"
    hours = minutes // 60
    if hours < 24 and target.date() == now.date():
        return f"{hours} hr ago"
    if (now.date() - target.date()).days == 1:
        return "Yesterday"
    return target.strftime("%d %b").lstrip("0")


def scan_model_to_history_item(scan: Scan) -> HistoryListItem:
    dt = ensure_utc(scan.created_at)
    return HistoryListItem(
        id=scan.id,
        source=scan.source_preview,
        type=scan.scan_type,  # type: ignore[arg-type]
        riskLevel=scan.risk_level,  # type: ignore[arg-type]
        riskScore=scan.risk_score,
        verificationStatus=scan.verification_status,  # type: ignore[arg-type]
        scamCategory=scan.scam_category,
        isDemo=scan.is_demo,
        createdAt=dt.isoformat().replace("+00:00", "Z"),
        relativeTime=format_relative_time(dt),
    )


def scan_model_to_result(scan: Scan) -> ScanResult:
    dt = ensure_utc(scan.created_at)
    rec = scan.recommendations_json or {}
    tech = scan.technical_metadata_json or {}
    extracted_urls = tech.get("extractedUrls", []) if isinstance(tech, dict) else []
    signals = [ThreatSignal(**sig) for sig in (scan.signals_json or [])]

    advisory = (
        "Sample demo record preloaded for demonstration."
        if scan.is_demo
        else (
            "Persisted redacted scan summary. Unverified items are never marked SAFE."
            if scan.verification_status == "unverified"
            else "Persisted redacted scan summary. SAFE is not an absolute guarantee."
        )
    )

    return ScanResult(
        id=scan.id,
        type=scan.scan_type,  # type: ignore[arg-type]
        sourcePreview=scan.source_preview,
        riskScore=scan.risk_score,
        riskLevel=scan.risk_level,  # type: ignore[arg-type]
        verificationStatus=scan.verification_status,  # type: ignore[arg-type]
        confidence=scan.confidence,
        scamCategory=scan.scam_category,
        headline=scan.headline,
        explanation=scan.explanation,
        signals=signals,
        recommendationTitle=str(rec.get("title") or "What you should do"),
        recommendationSummary=str(rec.get("summary") or ""),
        actionSteps=list(rec.get("actionSteps") or []),
        extractedUrls=list(extracted_urls) if isinstance(extracted_urls, list) else [],
        technicalMetadata=tech if isinstance(tech, dict) else None,
        aiStatus=scan.ai_status,  # type: ignore[arg-type]
        analysisMode="hybrid_ai" if scan.analysis_mode == "hybrid_ai" else "rule_based_only",
        analysisStages=list(scan.analysis_stages_json or []),
        advisoryNote=advisory,
        isDemo=scan.is_demo,
        persisted=True,
        createdAt=dt.isoformat().replace("+00:00", "Z"),
    )


def _persist_scan_if_enabled(
    *,
    db: Session,
    user: User,
    result: ScanResult,
    save_override: Optional[bool],
) -> ScanResult:
    prefs = user.preferences
    should_save = save_override if save_override is not None else (prefs.save_scan_history if prefs else True)
    if not should_save:
        result.persisted = False
        return result

    tech_payload = dict(result.technicalMetadata or {})
    content_hash = str(tech_payload.get("contentHash") or "")
    tech_payload["extractedUrls"] = result.extractedUrls

    record = Scan(
        id=result.id,
        user_id=user.id,
        scan_type=result.type,
        source_preview=result.sourcePreview[:160],
        content_hash=content_hash[:64] if content_hash else "0" * 64,
        risk_score=result.riskScore,
        risk_level=result.riskLevel,
        verification_status=result.verificationStatus,
        confidence=result.confidence,
        scam_category=result.scamCategory,
        headline=result.headline[:220],
        explanation=result.explanation,
        signals_json=[sig.model_dump() for sig in result.signals],
        recommendations_json={
            "title": result.recommendationTitle,
            "summary": result.recommendationSummary,
            "actionSteps": result.actionSteps,
        },
        technical_metadata_json=tech_payload,
        ai_status=result.aiStatus,
        analysis_mode=result.analysisMode,
        analysis_stages_json=result.analysisStages,
        is_demo=False,
    )
    try:
        db.add(record)
        if result.riskLevel == "HIGH RISK" and (prefs is None or prefs.real_time_alerts):
            db.add(
                Notification(
                    id=f"ntf_{uuid.uuid4().hex[:12]}",
                    user_id=user.id,
                    title=f"High-risk {result.type} detected ({result.riskScore}/100)",
                    body=f"Flagged '{result.sourcePreview}': {result.headline}",
                    severity="high",
                    is_read=False,
                    is_demo=False,
                )
            )
        db.commit()
    except SQLAlchemyError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={
                "code": "DATABASE_ERROR",
                "message": "Failed to save scan result to database.",
            },
        ) from exc

    result.persisted = True
    return result


def _build_history_query(
    *,
    user: User,
    q: Optional[str],
    scan_type: str,
    risk: str,
    include_demo: bool,
) -> Select[tuple[Scan]]:
    stmt = select(Scan).where(Scan.user_id == user.id)

    # Real authenticated users NEVER see seeded demo records; demo mode may optionally toggle them
    if not user.is_demo or not include_demo:
        stmt = stmt.where(Scan.is_demo.is_(False))

    normalized_type = (scan_type or "all").strip().lower()
    if normalized_type != "all":
        if normalized_type not in ("message", "website", "email"):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail={"code": "INVALID_FILTER", "message": "Invalid scan type filter."},
            )
        stmt = stmt.where(Scan.scan_type == normalized_type)

    normalized_risk = (risk or "all").strip().upper()
    if normalized_risk == "CRITICAL":
        normalized_risk = "HIGH RISK"
    if normalized_risk != "ALL":
        if normalized_risk not in ("SAFE", "SUSPICIOUS", "HIGH RISK"):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail={"code": "INVALID_FILTER", "message": "Invalid risk level filter."},
            )
        stmt = stmt.where(Scan.risk_level == normalized_risk)

    if q and q.strip():
        escaped_q = (
            q.strip()
            .replace("\\", "\\\\")
            .replace("%", "\\%")
            .replace("_", "\\_")
        )
        pattern = f"%{escaped_q}%"
        stmt = stmt.where(
            or_(
                Scan.source_preview.ilike(pattern, escape="\\"),
                Scan.headline.ilike(pattern, escape="\\"),
                Scan.scam_category.ilike(pattern, escape="\\"),
            )
        )

    return stmt.order_by(desc(Scan.created_at))


@router.post(
    "/scans/message",
    response_model=ScanResult,
    summary="Analyze a suspicious SMS, chat, or social DM message",
    dependencies=[Depends(enforce_rate_limit)],
)
async def scan_message(
    payload: MessageScanRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_active_user),
    engine: HybridRiskEngine = Depends(get_risk_engine),
) -> ScanResult:
    settings = get_settings()
    try:
        cleaned = validate_text_input(
            payload.content,
            field="content",
            min_length=5,
            max_length=settings.max_message_length,
            label="Message content",
        )
    except InputValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"code": exc.code, "message": exc.message, "details": {"field": exc.field}},
        ) from exc

    prefs = user.preferences
    redacted_only = prefs.store_redacted_only if prefs else True
    result = await engine.scan_message(
        content=cleaned,
        channel_hint=payload.channelHint,
        store_redacted_only=redacted_only,
    )
    return _persist_scan_if_enabled(
        db=db,
        user=user,
        result=result,
        save_override=payload.saveToHistory,
    )


@router.post(
    "/scans/website",
    response_model=ScanResult,
    summary="Inspect a website URL safely with SSRF protection and AI analysis",
    dependencies=[Depends(enforce_rate_limit)],
)
async def scan_website(
    payload: WebsiteScanRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_active_user),
    engine: HybridRiskEngine = Depends(get_risk_engine),
) -> ScanResult:
    try:
        result = await engine.scan_website(raw_url=payload.url)
    except SSRFError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"code": exc.code, "message": exc.message, "details": {"field": "url"}},
        ) from exc

    return _persist_scan_if_enabled(
        db=db,
        user=user,
        result=result,
        save_override=payload.saveToHistory,
    )


@router.post(
    "/scans/email",
    response_model=ScanResult,
    summary="Analyze pasted email sender, subject, headers, and body for phishing",
    dependencies=[Depends(enforce_rate_limit)],
)
async def scan_email(
    payload: EmailScanRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_active_user),
    engine: HybridRiskEngine = Depends(get_risk_engine),
) -> ScanResult:
    settings = get_settings()
    try:
        cleaned = validate_text_input(
            payload.content,
            field="content",
            min_length=10,
            max_length=settings.max_email_length,
            label="Email content",
        )
    except InputValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"code": exc.code, "message": exc.message, "details": {"field": exc.field}},
        ) from exc

    prefs = user.preferences
    redacted_only = prefs.store_redacted_only if prefs else True
    result = await engine.scan_email(
        content=cleaned,
        sender=payload.sender,
        subject=payload.subject,
        store_redacted_only=redacted_only,
    )
    return _persist_scan_if_enabled(
        db=db,
        user=user,
        result=result,
        save_override=payload.saveToHistory,
    )


@router.get(
    "/scans/export",
    summary="Export scan history report as CSV (formula-injection safe) or JSON",
)
def export_scans(
    format: Literal["csv", "json"] = Query(default="csv"),
    q: Optional[str] = Query(default=None, max_length=120),
    type: str = Query(default="all"),
    risk: str = Query(default="all"),
    include_demo: bool = Query(default=True),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_active_user),
) -> Response:
    stmt = _build_history_query(
        user=user,
        q=q,
        scan_type=type,
        risk=risk,
        include_demo=include_demo,
    )
    scans = list(db.execute(stmt.limit(500)).scalars().all())
    date_slug = datetime.now(timezone.utc).strftime("%Y-%m-%d")

    if format == "json":
        body = export_scans_json(scans)
        return Response(
            content=body,
            media_type="application/json; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="ai-scam-shield-report-{date_slug}.json"',
            },
        )

    csv_body = export_scans_csv(scans)
    return Response(
        content=csv_body,
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="ai-scam-shield-report-{date_slug}.csv"',
        },
    )


@router.get("/scans", response_model=ScanHistoryResponse, summary="List, search, and filter scan history")
def list_scans(
    q: Optional[str] = Query(default=None, max_length=120),
    type: str = Query(default="all"),
    risk: str = Query(default="all"),
    include_demo: bool = Query(default=True),
    page: int = Query(default=1, ge=1, le=1000),
    limit: int = Query(default=20, ge=1, le=50),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_active_user),
) -> ScanHistoryResponse:
    base_stmt = _build_history_query(
        user=user,
        q=q,
        scan_type=type,
        risk=risk,
        include_demo=include_demo,
    )

    total = db.execute(select(func.count()).select_from(base_stmt.subquery())).scalar_one()
    offset = (page - 1) * limit
    rows = list(db.execute(base_stmt.offset(offset).limit(limit)).scalars().all())

    demo_included = sum(1 for r in rows if r.is_demo)
    total_pages = max(1, ceil(total / limit)) if total > 0 else 1

    return ScanHistoryResponse(
        items=[scan_model_to_history_item(r) for r in rows],
        pagination=PaginationMeta(
            page=page,
            limit=limit,
            total=total,
            totalPages=total_pages,
        ),
        demoRecordsIncluded=demo_included,
    )


@router.get("/scans/{scan_id}", response_model=ScanResult, summary="Fetch full scan details by ID")
def get_scan_detail(
    scan_id: str,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_active_user),
) -> ScanResult:
    scan = db.execute(
        select(Scan).where(Scan.id == scan_id, Scan.user_id == user.id)
    ).scalar_one_or_none()
    if scan is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "SCAN_NOT_FOUND", "message": "Scan record not found."},
        )
    return scan_model_to_result(scan)


@router.delete("/scans/{scan_id}", response_model=DeleteScanResponse, summary="Delete a scan record")
def delete_scan(
    scan_id: str,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_active_user),
) -> DeleteScanResponse:
    scan = db.execute(
        select(Scan).where(Scan.id == scan_id, Scan.user_id == user.id)
    ).scalar_one_or_none()
    if scan is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "SCAN_NOT_FOUND", "message": "Scan record not found."},
        )
    if scan.is_demo:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "code": "DEMO_SAMPLE_READONLY",
                "message": "Seeded demo example scans are read-only and cannot be deleted.",
            },
        )
    db.delete(scan)
    db.commit()
    return DeleteScanResponse(deleted=True, id=scan_id)
