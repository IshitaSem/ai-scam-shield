"""User settings and privacy retention preference endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.api.deps import get_current_active_user
from app.database import ensure_utc, get_db
from app.models import User, UserPreference
from app.schemas import SettingsPatchRequest, SettingsResponse, UserProfileInfo
from app.security.auth_security import compute_initials

router = APIRouter(tags=["Settings"])


def _compute_initials(full_name: str) -> str:
    parts = [p for p in full_name.strip().split() if p]
    if len(parts) >= 2:
        return (parts[0][0] + parts[-1][0]).upper()
    if parts:
        return parts[0][:2].upper()
    return "U"


def _build_settings_response(user: User, prefs: UserPreference) -> SettingsResponse:
    return SettingsResponse(
        user=UserProfileInfo(
            id=user.id,
            fullName=user.full_name,
            email=user.email,
            initials=user.initials,
            planTier=user.plan_tier,
            isDemo=user.is_demo,
        ),
        saveScanHistory=prefs.save_scan_history,
        storeRedactedOnly=prefs.store_redacted_only,
        realTimeAlerts=prefs.real_time_alerts,
        privacyPolicySummary=(
            "Raw message and email bodies are never stored in full. When history saving is enabled, "
            "only redacted previews, SHA-256 content hashes, and structured risk findings are persisted."
        ),
        updatedAt=ensure_utc(prefs.updated_at).isoformat().replace("+00:00", "Z"),
    )


@router.get("/settings", response_model=SettingsResponse, summary="Get user profile and privacy preferences")
def get_settings_endpoint(user: User = Depends(get_current_active_user)) -> SettingsResponse:
    prefs = user.preferences
    assert prefs is not None
    return _build_settings_response(user, prefs)


@router.patch("/settings", response_model=SettingsResponse, summary="Update user privacy or display settings")
def update_settings_endpoint(
    payload: SettingsPatchRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_active_user),
) -> SettingsResponse:
    prefs = user.preferences
    assert prefs is not None

    if payload.saveScanHistory is not None:
        prefs.save_scan_history = payload.saveScanHistory
    if payload.storeRedactedOnly is not None:
        prefs.store_redacted_only = payload.storeRedactedOnly
    if payload.realTimeAlerts is not None:
        prefs.real_time_alerts = payload.realTimeAlerts
    if payload.fullName is not None and payload.fullName.strip():
        cleaned_name = payload.fullName.strip()
        user.full_name = cleaned_name
        user.initials = compute_initials(cleaned_name)

    db.commit()
    db.refresh(user)
    db.refresh(prefs)
    return _build_settings_response(user, prefs)
