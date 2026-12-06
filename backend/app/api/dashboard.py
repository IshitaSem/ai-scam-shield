"""Dashboard summary metrics endpoint (strictly user-isolated and demo-separated)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Query
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.api.deps import get_current_active_user
from app.api.scans import scan_model_to_history_item
from app.database import ensure_utc, get_db
from app.models import Scan, User
from app.schemas import DashboardSummaryResponse, DemoStatsSummary, WeeklyTip

router = APIRouter(tags=["Dashboard"])


@router.get("/dashboard/summary", response_model=DashboardSummaryResponse, summary="Get dashboard KPIs and recent scans")
def dashboard_summary(
    include_demo: bool = Query(default=True, description="Include labeled demo sample records when in Demo Mode"),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_active_user),
) -> DashboardSummaryResponse:
    now = datetime.now(timezone.utc)
    week_ago = now - timedelta(days=7)

    # Always query ONLY the authenticated user's real scans
    real_scans = list(
        db.execute(
            select(Scan)
            .where(Scan.user_id == user.id, Scan.is_demo.is_(False))
            .order_by(desc(Scan.created_at))
        ).scalars().all()
    )

    # Real authenticated accounts never see demo sample records
    demo_scans = (
        list(
            db.execute(
                select(Scan)
                .where(Scan.user_id == user.id, Scan.is_demo.is_(True))
                .order_by(desc(Scan.created_at))
            ).scalars().all()
        )
        if user.is_demo
        else []
    )

    total_real = len(real_scans)
    scans_this_week = sum(1 for s in real_scans if ensure_utc(s.created_at) >= week_ago)
    threats_blocked = sum(1 for s in real_scans if s.risk_level == "HIGH RISK")
    threats_pct = round((threats_blocked / total_real) * 100) if total_real > 0 else 0

    prefs = user.preferences
    alerts_on = prefs.real_time_alerts if prefs else True
    if total_real == 0:
        protection_score = 95 if alerts_on else 80
        protection_label = "Ready (No user scans yet)"
    else:
        exposure_penalty = min(35, round((threats_blocked / total_real) * 20))
        protection_score = max(45, (98 if alerts_on else 84) - exposure_penalty)
        if protection_score >= 85:
            protection_label = "Excellent"
        elif protection_score >= 70:
            protection_label = "Good"
        else:
            protection_label = "Needs Attention"

    recent_pool = real_scans + (demo_scans if (user.is_demo and include_demo) else [])
    recent_items = [scan_model_to_history_item(s) for s in recent_pool[:4]]

    demo_note = (
        "Demo sample records are excluded from real user statistics and tagged with isDemo=true."
        if user.is_demo
        else "Private account workspace — demo sample records are excluded."
    )

    return DashboardSummaryResponse(
        totalScans=total_real,
        scansThisWeek=scans_this_week,
        threatsBlocked=threats_blocked,
        threatsPercentage=threats_pct,
        protectionScore=protection_score,
        protectionLabel=protection_label,
        statsScope="real_user_scans_only",
        recentScans=recent_items,
        weeklyTip=WeeklyTip(
            title="Pause before you act",
            body="Scammers create urgency to stop you thinking clearly. Take a moment and verify the request independently.",
        ),
        demoStats=DemoStatsSummary(
            demoRecordsCount=len(demo_scans),
            demoTotalScans=len(demo_scans),
            demoThreatsBlocked=sum(1 for s in demo_scans if s.risk_level == "HIGH RISK"),
            note=demo_note,
        ),
        user={
            "id": user.id,
            "fullName": user.full_name,
            "initials": user.initials,
            "planTier": user.plan_tier,
            "isDemo": user.is_demo,
        },
    )
