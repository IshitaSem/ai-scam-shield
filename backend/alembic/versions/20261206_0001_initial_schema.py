"""Initial v1 schema (users, user_preferences, scans, notifications).

Revision ID: 20261206_0001
Revises:
Create Date: 2026-12-06
"""

from __future__ import annotations

from alembic import context, op
import sqlalchemy as sa

revision = "20261206_0001"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    if context.is_offline_mode():
        existing: set[str] = set()
    else:
        bind = op.get_bind()
        inspector = sa.inspect(bind)
        existing = set(inspector.get_table_names())

    if "users" not in existing:
        op.create_table(
            "users",
            sa.Column("id", sa.String(length=36), nullable=False),
            sa.Column("email", sa.String(length=255), nullable=False),
            sa.Column("password_hash", sa.Text(), nullable=True),
            sa.Column("full_name", sa.String(length=120), nullable=False),
            sa.Column("initials", sa.String(length=4), nullable=False),
            sa.Column("plan_tier", sa.String(length=32), nullable=False),
            sa.Column("is_demo", sa.Boolean(), nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.PrimaryKeyConstraint("id"),
        )
        op.create_index(op.f("ix_users_email"), "users", ["email"], unique=True)

    if "user_preferences" not in existing:
        op.create_table(
            "user_preferences",
            sa.Column("user_id", sa.String(length=36), nullable=False),
            sa.Column("save_scan_history", sa.Boolean(), nullable=False),
            sa.Column("store_redacted_only", sa.Boolean(), nullable=False),
            sa.Column("real_time_alerts", sa.Boolean(), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
            sa.PrimaryKeyConstraint("user_id"),
        )

    if "scans" not in existing:
        op.create_table(
            "scans",
            sa.Column("id", sa.String(length=36), nullable=False),
            sa.Column("user_id", sa.String(length=36), nullable=False),
            sa.Column("scan_type", sa.String(length=16), nullable=False),
            sa.Column("source_preview", sa.String(length=160), nullable=False),
            sa.Column("content_hash", sa.String(length=64), nullable=False),
            sa.Column("risk_score", sa.SmallInteger(), nullable=False),
            sa.Column("risk_level", sa.String(length=16), nullable=False),
            sa.Column("verification_status", sa.String(length=16), nullable=False),
            sa.Column("confidence", sa.Float(), nullable=False),
            sa.Column("scam_category", sa.String(length=64), nullable=False),
            sa.Column("headline", sa.String(length=220), nullable=False),
            sa.Column("explanation", sa.Text(), nullable=False),
            sa.Column("signals_json", sa.JSON(), nullable=False),
            sa.Column("recommendations_json", sa.JSON(), nullable=False),
            sa.Column("technical_metadata_json", sa.JSON(), nullable=True),
            sa.Column("ai_status", sa.String(length=16), nullable=False),
            sa.Column("analysis_mode", sa.String(length=24), nullable=False),
            sa.Column("analysis_stages_json", sa.JSON(), nullable=False),
            sa.Column("is_demo", sa.Boolean(), nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.CheckConstraint("scan_type IN ('message', 'website', 'email')", name="ck_scans_type"),
            sa.CheckConstraint("risk_score >= 0 AND risk_score <= 100", name="ck_scans_score"),
            sa.CheckConstraint("risk_level IN ('SAFE', 'SUSPICIOUS', 'HIGH RISK')", name="ck_scans_risk_level"),
            sa.CheckConstraint(
                "verification_status IN ('verified', 'partial', 'unverified')",
                name="ck_scans_verification_status",
            ),
            sa.CheckConstraint("confidence >= 0.0 AND confidence <= 1.0", name="ck_scans_confidence"),
            sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
            sa.PrimaryKeyConstraint("id"),
        )
        op.create_index("idx_scans_hash", "scans", ["content_hash"], unique=False)
        op.create_index("idx_scans_user_created", "scans", ["user_id", "created_at"], unique=False)
        op.create_index("idx_scans_user_demo_created", "scans", ["user_id", "is_demo", "created_at"], unique=False)
        op.create_index("idx_scans_user_type_risk", "scans", ["user_id", "scan_type", "risk_level"], unique=False)

    if "notifications" not in existing:
        op.create_table(
            "notifications",
            sa.Column("id", sa.String(length=36), nullable=False),
            sa.Column("user_id", sa.String(length=36), nullable=False),
            sa.Column("title", sa.String(length=140), nullable=False),
            sa.Column("body", sa.Text(), nullable=False),
            sa.Column("severity", sa.String(length=16), nullable=False),
            sa.Column("is_read", sa.Boolean(), nullable=False),
            sa.Column("is_demo", sa.Boolean(), nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.CheckConstraint("severity IN ('info', 'warning', 'high')", name="ck_notifications_severity"),
            sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
            sa.PrimaryKeyConstraint("id"),
        )
        op.create_index("idx_notifications_user_unread", "notifications", ["user_id", "is_read", "created_at"], unique=False)


def downgrade() -> None:
    op.drop_index("idx_notifications_user_unread", table_name="notifications")
    op.drop_table("notifications")
    op.drop_index("idx_scans_user_type_risk", table_name="scans")
    op.drop_index("idx_scans_user_demo_created", table_name="scans")
    op.drop_index("idx_scans_user_created", table_name="scans")
    op.drop_index("idx_scans_hash", table_name="scans")
    op.drop_table("scans")
    op.drop_table("user_preferences")
    op.drop_index(op.f("ix_users_email"), table_name="users")
    op.drop_table("users")
