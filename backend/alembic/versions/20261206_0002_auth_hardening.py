"""Phase 3 authentication hardening columns on users and refresh_tokens session table.

Revision ID: 20261206_0002
Revises: 20261206_0001
Create Date: 2026-12-06
"""

from __future__ import annotations

from alembic import context, op
import sqlalchemy as sa

revision = "20261206_0002"
down_revision = "20261206_0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    if context.is_offline_mode():
        existing_tables: set[str] = set()
        user_cols: set[str] = set()
    else:
        bind = op.get_bind()
        inspector = sa.inspect(bind)
        existing_tables = set(inspector.get_table_names())
        user_cols = {col["name"] for col in inspector.get_columns("users")} if "users" in existing_tables else set()

    with op.batch_alter_table("users") as batch_op:
        if "role" not in user_cols:
            batch_op.add_column(sa.Column("role", sa.String(length=24), nullable=False, server_default="user"))
        if "is_active" not in user_cols:
            batch_op.add_column(sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()))
        if "token_version" not in user_cols:
            batch_op.add_column(sa.Column("token_version", sa.Integer(), nullable=False, server_default="0"))
        if "failed_login_attempts" not in user_cols:
            batch_op.add_column(sa.Column("failed_login_attempts", sa.Integer(), nullable=False, server_default="0"))
        if "locked_until" not in user_cols:
            batch_op.add_column(sa.Column("locked_until", sa.DateTime(timezone=True), nullable=True))
        if "last_login_at" not in user_cols:
            batch_op.add_column(sa.Column("last_login_at", sa.DateTime(timezone=True), nullable=True))

    if "refresh_tokens" not in existing_tables:
        op.create_table(
            "refresh_tokens",
            sa.Column("id", sa.String(length=36), nullable=False),
            sa.Column("user_id", sa.String(length=36), nullable=False),
            sa.Column("family_id", sa.String(length=36), nullable=False),
            sa.Column("token_hash", sa.String(length=64), nullable=False),
            sa.Column("is_demo", sa.Boolean(), nullable=False),
            sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("replaced_by_id", sa.String(length=36), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
            sa.PrimaryKeyConstraint("id"),
        )
        op.create_index(op.f("ix_refresh_tokens_token_hash"), "refresh_tokens", ["token_hash"], unique=True)
        op.create_index("idx_refresh_tokens_family", "refresh_tokens", ["family_id"], unique=False)
        op.create_index("idx_refresh_tokens_user", "refresh_tokens", ["user_id", "revoked_at"], unique=False)


def downgrade() -> None:
    if context.is_offline_mode():
        existing_tables: set[str] = {"users", "refresh_tokens"}
        user_cols: set[str] = {"last_login_at", "locked_until", "failed_login_attempts", "token_version", "is_active", "role"}
    else:
        bind = op.get_bind()
        inspector = sa.inspect(bind)
        existing_tables = set(inspector.get_table_names())
        user_cols = {col["name"] for col in inspector.get_columns("users")} if "users" in existing_tables else set()

    if "refresh_tokens" in existing_tables:
        op.drop_index("idx_refresh_tokens_user", table_name="refresh_tokens")
        op.drop_index("idx_refresh_tokens_family", table_name="refresh_tokens")
        op.drop_index(op.f("ix_refresh_tokens_token_hash"), table_name="refresh_tokens")
        op.drop_table("refresh_tokens")

    with op.batch_alter_table("users") as batch_op:
        for col_name in (
            "last_login_at",
            "locked_until",
            "failed_login_attempts",
            "token_version",
            "is_active",
            "role",
        ):
            if col_name in user_cols:
                batch_op.drop_column(col_name)
