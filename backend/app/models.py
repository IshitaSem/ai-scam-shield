"""SQLAlchemy 2 ORM models for AI Scam Shield (SQLite & PostgreSQL compatible)."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import (
    JSON,
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    SmallInteger,
    String,
    Text,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def utc_now() -> datetime:
    """Return current UTC timestamp."""
    return datetime.now(timezone.utc)


def new_uuid() -> str:
    """Generate a string UUID."""
    return str(uuid.uuid4())


class Base(DeclarativeBase):
    """Declarative base class."""


class User(Base):
    """User account supporting multi-user registration/login plus isolated Demo Mode."""

    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    email: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    password_hash: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    full_name: Mapped[str] = mapped_column(String(120), nullable=False)
    initials: Mapped[str] = mapped_column(String(4), nullable=False)
    plan_tier: Mapped[str] = mapped_column(String(32), nullable=False, default="free")
    role: Mapped[str] = mapped_column(String(24), nullable=False, default="user")
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    is_demo: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    token_version: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    failed_login_attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    locked_until: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    last_login_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now
    )

    preferences: Mapped[Optional["UserPreference"]] = relationship(
        back_populates="user",
        uselist=False,
        cascade="all, delete-orphan",
    )
    scans: Mapped[List["Scan"]] = relationship(
        back_populates="user",
        cascade="all, delete-orphan",
        order_by="desc(Scan.created_at)",
    )
    notifications: Mapped[List["Notification"]] = relationship(
        back_populates="user",
        cascade="all, delete-orphan",
        order_by="desc(Notification.created_at)",
    )
    refresh_tokens: Mapped[List["RefreshToken"]] = relationship(
        back_populates="user",
        cascade="all, delete-orphan",
        order_by="desc(RefreshToken.created_at)",
    )


class UserPreference(Base):
    """Privacy retention and alert preferences per user."""

    __tablename__ = "user_preferences"

    user_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("users.id", ondelete="CASCADE"),
        primary_key=True,
    )
    save_scan_history: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    store_redacted_only: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    real_time_alerts: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now
    )

    user: Mapped["User"] = relationship(back_populates="preferences")


class RefreshToken(Base):
    """Rotating refresh token sessions with token-family reuse detection."""

    __tablename__ = "refresh_tokens"
    __table_args__ = (
        Index("idx_refresh_tokens_user", "user_id", "revoked_at"),
        Index("idx_refresh_tokens_family", "family_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    user_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
    )
    family_id: Mapped[str] = mapped_column(String(36), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    is_demo: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    replaced_by_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now)

    user: Mapped["User"] = relationship(back_populates="refresh_tokens")


class Scan(Base):
    """Persisted scan verdict & redacted summary (raw sensitive bodies are NOT stored)."""

    __tablename__ = "scans"
    __table_args__ = (
        CheckConstraint("scan_type IN ('message', 'website', 'email')", name="ck_scans_type"),
        CheckConstraint("risk_score >= 0 AND risk_score <= 100", name="ck_scans_score"),
        CheckConstraint("risk_level IN ('SAFE', 'SUSPICIOUS', 'HIGH RISK')", name="ck_scans_risk_level"),
        CheckConstraint(
            "verification_status IN ('verified', 'partial', 'unverified')",
            name="ck_scans_verification_status",
        ),
        CheckConstraint("confidence >= 0.0 AND confidence <= 1.0", name="ck_scans_confidence"),
        Index("idx_scans_user_created", "user_id", "created_at"),
        Index("idx_scans_user_type_risk", "user_id", "scan_type", "risk_level"),
        Index("idx_scans_user_demo_created", "user_id", "is_demo", "created_at"),
        Index("idx_scans_hash", "content_hash"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    user_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
    )
    scan_type: Mapped[str] = mapped_column(String(16), nullable=False)
    source_preview: Mapped[str] = mapped_column(String(160), nullable=False)
    content_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    risk_score: Mapped[int] = mapped_column(SmallInteger, nullable=False)
    risk_level: Mapped[str] = mapped_column(String(16), nullable=False)
    verification_status: Mapped[str] = mapped_column(String(16), nullable=False)
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
    scam_category: Mapped[str] = mapped_column(String(64), nullable=False)
    headline: Mapped[str] = mapped_column(String(220), nullable=False)
    explanation: Mapped[str] = mapped_column(Text, nullable=False)
    signals_json: Mapped[List[Dict[str, Any]]] = mapped_column(JSON, nullable=False)
    recommendations_json: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False)
    technical_metadata_json: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSON, nullable=True)
    ai_status: Mapped[str] = mapped_column(String(16), nullable=False, default="unavailable")
    analysis_mode: Mapped[str] = mapped_column(String(24), nullable=False, default="rule_based_only")
    analysis_stages_json: Mapped[List[str]] = mapped_column(JSON, nullable=False, default=list)
    is_demo: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now)

    user: Mapped["User"] = relationship(back_populates="scans")


class Notification(Base):
    """Alert and system notification entries for the Header bell popover."""

    __tablename__ = "notifications"
    __table_args__ = (
        CheckConstraint("severity IN ('info', 'warning', 'high')", name="ck_notifications_severity"),
        Index("idx_notifications_user_unread", "user_id", "is_read", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    user_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
    )
    title: Mapped[str] = mapped_column(String(140), nullable=False)
    body: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, default="info")
    is_read: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    is_demo: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now)

    user: Mapped["User"] = relationship(back_populates="notifications")
