"""Pydantic v2 request, response, and error schemas aligned with API contracts."""

from __future__ import annotations

import re
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator

ScanType = Literal["message", "website", "email"]
RiskLevel = Literal["SAFE", "SUSPICIOUS", "HIGH RISK"]
VerificationStatus = Literal["verified", "partial", "unverified"]
SignalSeverity = Literal["low", "medium", "high"]
SignalIcon = Literal["clock", "link", "card", "alert", "shield", "mail", "globe", "spark", "check"]
AIStatus = Literal["available", "unavailable", "failed"]
AnalysisMode = Literal["hybrid_ai", "rule_based_only"]
NotificationSeverity = Literal["info", "warning", "high"]


class ErrorDetail(BaseModel):
    code: str
    message: str
    details: Optional[Dict[str, Any]] = None
    requestId: str


class ErrorResponse(BaseModel):
    error: ErrorDetail


class ThreatSignal(BaseModel):
    id: str
    icon: SignalIcon
    title: str
    description: str
    severity: SignalSeverity


class MessageScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=False)

    content: str = Field(..., description="Suspicious SMS, chat, or social media DM text.")
    channelHint: Optional[Literal["sms", "whatsapp", "social_dm", "other"]] = None
    saveToHistory: Optional[bool] = None


class WebsiteScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=False)

    url: str = Field(..., description="Website URL or domain to inspect.")
    saveToHistory: Optional[bool] = None


class EmailScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=False)

    content: str = Field(..., description="Pasted email subject, sender, headers, and body.")
    sender: Optional[str] = Field(default=None, max_length=320)
    subject: Optional[str] = Field(default=None, max_length=500)
    saveToHistory: Optional[bool] = None


class ScanResult(BaseModel):
    id: str
    type: ScanType
    sourcePreview: str
    riskScore: int = Field(..., ge=0, le=100)
    riskLevel: RiskLevel
    verificationStatus: VerificationStatus
    confidence: float = Field(..., ge=0.0, le=1.0)
    scamCategory: str
    headline: str
    explanation: str
    signals: List[ThreatSignal]
    recommendationTitle: str = "What you should do"
    recommendationSummary: str
    actionSteps: List[str]
    extractedUrls: List[str] = Field(default_factory=list)
    technicalMetadata: Optional[Dict[str, Any]] = None
    aiStatus: AIStatus
    analysisMode: AnalysisMode
    analysisStages: List[str]
    advisoryNote: str
    isDemo: bool = False
    persisted: bool = True
    createdAt: str


class HistoryListItem(BaseModel):
    id: str
    source: str
    type: ScanType
    riskLevel: RiskLevel
    riskScore: int = Field(..., ge=0, le=100)
    verificationStatus: VerificationStatus
    scamCategory: str
    isDemo: bool
    createdAt: str
    relativeTime: str


class PaginationMeta(BaseModel):
    page: int
    limit: int
    total: int
    totalPages: int


class ScanHistoryResponse(BaseModel):
    items: List[HistoryListItem]
    pagination: PaginationMeta
    demoRecordsIncluded: int


class DeleteScanResponse(BaseModel):
    deleted: bool
    id: str


class WeeklyTip(BaseModel):
    title: str
    body: str


class DemoStatsSummary(BaseModel):
    demoRecordsCount: int
    demoTotalScans: int
    demoThreatsBlocked: int
    note: str


class DashboardSummaryResponse(BaseModel):
    totalScans: int
    scansThisWeek: int
    threatsBlocked: int
    threatsPercentage: int
    protectionScore: int
    protectionLabel: str
    statsScope: Literal["real_user_scans_only"] = "real_user_scans_only"
    recentScans: List[HistoryListItem]
    weeklyTip: WeeklyTip
    demoStats: DemoStatsSummary
    user: Dict[str, Any]


class HealthResponse(BaseModel):
    status: Literal["ok", "degraded"]
    service: str
    version: str
    database: Literal["connected", "error"]
    aiProvider: str
    aiModel: str
    aiStatus: Literal["available", "unavailable"]
    demoMode: bool = True
    timestamp: str


class SafetyArticleSummary(BaseModel):
    slug: str
    tag: str
    title: str
    readTime: str
    color: str
    icon: str
    summary: str


class SafetyArticleSection(BaseModel):
    heading: str
    body: str
    checklist: List[str] = Field(default_factory=list)


class SafetyArticleDetail(SafetyArticleSummary):
    sections: List[SafetyArticleSection]


class SafetyArticlesResponse(BaseModel):
    articles: List[SafetyArticleSummary]


class EmergencyStep(BaseModel):
    step: int
    title: str
    description: str
    priority: Literal["immediate", "high", "follow_up"]


class EmergencyHelpline(BaseModel):
    region: str
    channel: str
    contact: str
    url: str


class SafetyEmergencyResponse(BaseModel):
    headline: str
    summary: str
    steps: List[EmergencyStep]
    helplines: List[EmergencyHelpline]


class NotificationItem(BaseModel):
    id: str
    title: str
    body: str
    severity: NotificationSeverity
    read: bool
    isDemo: bool
    createdAt: str


class NotificationsResponse(BaseModel):
    unreadCount: int
    items: List[NotificationItem]


class NotificationReadResponse(BaseModel):
    id: str
    read: bool


class UserProfileInfo(BaseModel):
    id: str
    fullName: str
    email: str
    initials: str
    planTier: str
    isDemo: bool


class SettingsResponse(BaseModel):
    user: UserProfileInfo
    saveScanHistory: bool
    storeRedactedOnly: bool
    realTimeAlerts: bool
    privacyPolicySummary: str
    updatedAt: str


class SettingsPatchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    saveScanHistory: Optional[bool] = None
    storeRedactedOnly: Optional[bool] = None
    realTimeAlerts: Optional[bool] = None
    fullName: Optional[str] = Field(default=None, min_length=2, max_length=120)


_EMAIL_RE = re.compile(r"^[^@\s<>()\[\]\\,;:\"]+@[^@\s<>()\[\]\\,;:\"]+\.[^@\s<>()\[\]\\,;:\"]+$")


def _validate_email_syntax(value: str) -> str:
    """Validate and normalize email syntax (supports `.local` reserved address checks)."""
    normalized = value.strip().lower()
    if len(normalized) > 254 or ".." in normalized or not _EMAIL_RE.match(normalized):
        raise ValueError("Please enter a valid email address.")
    local_part, domain = normalized.rsplit("@", 1)
    if len(local_part) > 64 or domain.startswith((".", "-")) or domain.endswith((".", "-")):
        raise ValueError("Please enter a valid email address.")
    return normalized


class RegisterRequest(BaseModel):
    """Strict user registration schema (forbids extra fields to block mass assignment)."""

    model_config = ConfigDict(extra="forbid")

    fullName: str = Field(..., min_length=2, max_length=120)
    email: str = Field(..., min_length=3, max_length=254)
    password: str = Field(..., min_length=8, max_length=128)

    @field_validator("email")
    @classmethod
    def validate_email(cls, value: str) -> str:
        return _validate_email_syntax(value)


class LoginRequest(BaseModel):
    """User login credentials."""

    model_config = ConfigDict(extra="forbid")

    email: str = Field(..., min_length=3, max_length=254)
    password: str = Field(..., min_length=1, max_length=128)

    @field_validator("email")
    @classmethod
    def validate_email(cls, value: str) -> str:
        return _validate_email_syntax(value)


class AuthUserResponse(BaseModel):
    """Authenticated user profile returned to frontend (never exposes password hashes or internal flags)."""

    id: str
    fullName: str
    email: str
    initials: str
    planTier: str
    isDemo: bool
    isActive: bool
    createdAt: str


class AuthTokenResponse(BaseModel):
    """Short-lived access token response (refresh token stays strictly in HttpOnly cookie)."""

    accessToken: str
    tokenType: Literal["bearer"] = "bearer"
    expiresIn: int
    csrfToken: str
    user: AuthUserResponse


class LogoutResponse(BaseModel):
    loggedOut: bool = True


class DeleteAccountRequest(BaseModel):
    """Explicit password confirmation required to permanently delete a user account."""

    model_config = ConfigDict(extra="forbid")

    password: str = Field(..., min_length=1, max_length=128)


class DeleteAccountResponse(BaseModel):
    deleted: bool = True
