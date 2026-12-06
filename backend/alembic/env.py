"""Alembic migration environment configured for SQLite & PostgreSQL."""

from __future__ import annotations

from logging.config import fileConfig

from alembic import context
from sqlalchemy import engine_from_config, pool

from app.config import get_settings
from app.database import normalize_database_url
from app.models import Base

config = context.config

if config.config_file_name is not None:
    fileConfig(config.config_file_name)

# Allow runtime DATABASE_URL override from app settings / environment
settings = get_settings()
configured_url = config.get_main_option("sqlalchemy.url")
if (
    (not configured_url or configured_url == "sqlite:///./scam_shield.db")
    and settings.database_url
    and "connection" not in config.attributes
):
    normalized_url = normalize_database_url(settings.database_url)
    config.set_main_option("sqlalchemy.url", normalized_url.replace("%", "%%"))

target_metadata = Base.metadata


def run_migrations_offline() -> None:
    url = config.get_main_option("sqlalchemy.url")
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        render_as_batch=True,
        dialect_opts={"paramstyle": "named"},
    )
    with context.begin_transaction():
        context.run_migrations()


def _configure_and_run(connection) -> None:
    is_sqlite = connection.dialect.name == "sqlite"
    context.configure(
        connection=connection,
        target_metadata=target_metadata,
        render_as_batch=is_sqlite,
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    provided_connection = config.attributes.get("connection")
    if provided_connection is not None:
        _configure_and_run(provided_connection)
        return

    connect_args: dict[str, str] = {}
    sqlalchemy_url = (config.get_main_option("sqlalchemy.url") or "").strip()
    if sqlalchemy_url and not sqlalchemy_url.startswith("sqlite"):
        if settings.database_ssl_mode and settings.database_ssl_mode.strip():
            connect_args["sslmode"] = settings.database_ssl_mode.strip().lower()
        if settings.database_ssl_root_cert and settings.database_ssl_root_cert.strip():
            connect_args["sslrootcert"] = settings.database_ssl_root_cert.strip()

    connectable = engine_from_config(
        config.get_section(config.config_ini_section, {}),
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
        connect_args=connect_args,
    )

    with connectable.connect() as connection:
        _configure_and_run(connection)


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
