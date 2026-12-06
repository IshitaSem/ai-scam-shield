"""Database engine, Alembic migration runner, session management, and demo seed helpers."""

from __future__ import annotations

import hashlib
import os
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Generator, Iterator, Optional

from alembic import command
from alembic.config import Config as AlembicConfig
from sqlalchemy import Engine, create_engine, event, inspect, select, text
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

from app.config import get_settings
from app.models import Base, Notification, Scan, User, UserPreference
from app.utils.logger import get_logger

logger = get_logger("database")

DEMO_USER_ID = "00000000-0000-4000-8000-000000000001"
DEMO_USER_EMAIL = "demo@ai-scam-shield.local"
_BACKEND_DIR = Path(__file__).resolve().parent.parent


def ensure_utc(dt: datetime) -> datetime:
    """Normalize SQLite naive datetimes and aware datetimes to UTC."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def normalize_database_url(database_url: str) -> str:
    """Normalize PostgreSQL URLs to SQLAlchemy's psycopg v3 driver while preserving SQLite URLs."""
    cleaned = database_url.strip()
    if cleaned.startswith("postgres://"):
        return "postgresql+psycopg://" + cleaned[len("postgres://") :]
    if cleaned.startswith("postgresql://"):
        return "postgresql+psycopg://" + cleaned[len("postgresql://") :]
    return cleaned


def build_engine(
    database_url: str,
    *,
    ssl_mode: Optional[str] = None,
    ssl_root_cert: Optional[str] = None,
) -> Engine:
    """Create a SQLAlchemy engine configured for SQLite or PostgreSQL (with TLS options)."""
    normalized_url = normalize_database_url(database_url)
    is_sqlite = normalized_url.startswith("sqlite")
    connect_args: Dict[str, Any] = {}
    engine_kwargs: Dict[str, Any] = {"future": True}

    if is_sqlite:
        connect_args["check_same_thread"] = False
    else:
        engine_kwargs["pool_pre_ping"] = True
        engine_kwargs["pool_size"] = 5
        engine_kwargs["max_overflow"] = 10
        if ssl_mode and ssl_mode.strip():
            connect_args["sslmode"] = ssl_mode.strip().lower()
        if ssl_root_cert and ssl_root_cert.strip():
            connect_args["sslrootcert"] = ssl_root_cert.strip()

    engine = create_engine(
        normalized_url,
        connect_args=connect_args,
        **engine_kwargs,
    )

    if is_sqlite:
        @event.listens_for(engine, "connect")
        def _set_sqlite_pragma(dbapi_connection, _connection_record) -> None:
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.execute("PRAGMA busy_timeout=5000")
            cursor.close()

    return engine


_settings = get_settings()
engine = build_engine(
    _settings.database_url,
    ssl_mode=_settings.database_ssl_mode,
    ssl_root_cert=_settings.database_ssl_root_cert,
)
SessionLocal = sessionmaker(bind=engine, autocommit=False, autoflush=False, expire_on_commit=False)


def get_db() -> Generator[Session, None, None]:
    """Yield a database session per request."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def _demo_hash(label: str) -> str:
    return hashlib.sha256(f"demo:{label}".encode("utf-8")).hexdigest()


_PG_MIGRATION_LOCK_KEY = 842026042


def _run_upgrade_steps(target_engine: Engine, cfg: AlembicConfig) -> None:
    with target_engine.connect() as conn:
        inspector = inspect(conn)
        tables = set(inspector.get_table_names())
        # inspect().get_table_names() begins an implicit SQLAlchemy transaction on conn;
        # commit it before handing conn to Alembic so Alembic owns its transaction commit.
        if conn.in_transaction():
            conn.commit()
        cfg.attributes["connection"] = conn
        # If upgrading a pre-Alembic v1 DB that already has 'users' but no 'alembic_version',
        # stamp revision 0001 before running upgrade to head (0002) so existing data is preserved.
        if "users" in tables and "alembic_version" not in tables:
            command.stamp(cfg, "20261206_0001")
        command.upgrade(cfg, "head")
        if conn.in_transaction():
            conn.commit()


@contextmanager
def _sqlite_startup_lock(target_engine: Engine) -> Iterator[None]:
    """Serialize SQLite DDL/WAL setup across concurrent local OS worker processes."""
    db_path_str = target_engine.url.database or ""
    if target_engine.dialect.name != "sqlite" or not db_path_str or db_path_str == ":memory:":
        yield
        return

    lock_path = Path(f"{db_path_str}.init.lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with open(lock_path, "a+b") as lock_file:
        if os.name == "nt":
            import msvcrt

            deadline = time.monotonic() + 20.0
            while True:
                try:
                    lock_file.seek(0)
                    msvcrt.locking(lock_file.fileno(), msvcrt.LK_NBLCK, 1)
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise
                    time.sleep(0.05)
            try:
                yield
            finally:
                try:
                    lock_file.seek(0)
                    msvcrt.locking(lock_file.fileno(), msvcrt.LK_UNLCK, 1)
                except OSError:
                    pass
        else:
            import fcntl

            fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)


def run_alembic_upgrade(target_engine: Engine) -> None:
    """Apply controlled Alembic migrations safely across single or concurrent workers."""
    alembic_ini = _BACKEND_DIR / "alembic.ini"
    if not alembic_ini.exists():
        Base.metadata.create_all(bind=target_engine)
        return

    cfg = AlembicConfig(str(alembic_ini))
    cfg.set_main_option("script_location", str(_BACKEND_DIR / "alembic"))
    db_url = str(target_engine.url.render_as_string(hide_password=False))
    cfg.set_main_option("sqlalchemy.url", db_url.replace("%", "%%"))

    if target_engine.dialect.name == "postgresql":
        with target_engine.connect() as lock_conn:
            lock_conn.execute(text("SELECT pg_advisory_lock(:key)"), {"key": _PG_MIGRATION_LOCK_KEY})
            try:
                _run_upgrade_steps(target_engine, cfg)
            finally:
                lock_conn.execute(text("SELECT pg_advisory_unlock(:key)"), {"key": _PG_MIGRATION_LOCK_KEY})
                if lock_conn.in_transaction():
                    lock_conn.commit()
        return

    with _sqlite_startup_lock(target_engine):
        if target_engine.url.database and target_engine.url.database != ":memory:":
            with target_engine.connect() as wal_conn:
                wal_conn.execute(text("PRAGMA journal_mode=WAL"))
                if wal_conn.in_transaction():
                    wal_conn.commit()
        _run_upgrade_steps(target_engine, cfg)


def init_db(target_engine: Engine | None = None, seed_demo: bool = True) -> None:
    """Run Alembic migrations and optionally ensure demo user and sample records exist."""
    active_engine = target_engine or engine
    try:
        with _sqlite_startup_lock(active_engine):
            if active_engine.dialect.name == "sqlite" and active_engine.url.database and active_engine.url.database != ":memory:":
                with active_engine.connect() as wal_conn:
                    wal_conn.execute(text("PRAGMA journal_mode=WAL"))
                    if wal_conn.in_transaction():
                        wal_conn.commit()
            # Run Alembic steps cleanly (PostgreSQL uses advisory lock inside run_alembic_upgrade)
            if active_engine.dialect.name == "postgresql":
                run_alembic_upgrade(active_engine)
            else:
                alembic_ini = _BACKEND_DIR / "alembic.ini"
                if not alembic_ini.exists():
                    Base.metadata.create_all(bind=active_engine)
                else:
                    cfg = AlembicConfig(str(alembic_ini))
                    cfg.set_main_option("script_location", str(_BACKEND_DIR / "alembic"))
                    db_url = str(active_engine.url.render_as_string(hide_password=False))
                    cfg.set_main_option("sqlalchemy.url", db_url.replace("%", "%%"))
                    _run_upgrade_steps(active_engine, cfg)

            if seed_demo:
                settings = get_settings()
                with Session(active_engine) as session:
                    try:
                        ensure_demo_user(session, seed_samples=settings.auto_seed_demo_data)
                    except IntegrityError:
                        session.rollback()
                        ensure_demo_user(session, seed_samples=False)
    except SQLAlchemyError as exc:
        logger.error("Database initialization failed: %s", exc.__class__.__name__)
        raise


def _seed_demo_records_for_user(session: Session, user: User, *, id_prefix: str = "demo") -> None:
    """Seed the 5 sample demo scans and 2 demo notifications for a demo workspace user."""
    now = datetime.now(timezone.utc)
    existing_demo_scans = session.execute(
        select(Scan.id).where(Scan.user_id == user.id, Scan.is_demo.is_(True))
    ).first()
    existing_any_scans = session.execute(
        select(Scan.id).where(Scan.user_id == user.id)
    ).first()

    if existing_demo_scans is None and existing_any_scans is None:
        sample_scans = [
            Scan(
                id=f"{id_prefix}-scan-001",
                user_id=user.id,
                scan_type="website",
                source_preview="accounts-verify-secure.net",
                content_hash=_demo_hash("accounts-verify-secure.net"),
                risk_score=94,
                risk_level="HIGH RISK",
                verification_status="partial",
                confidence=0.92,
                scam_category="phishing_credential",
                headline="Sample Demo: Lookalike account verification domain",
                explanation=(
                    "Sample demonstration record matching the UI prototype. "
                    "Domains combining generic security keywords often impersonate login portals."
                ),
                signals_json=[
                    {
                        "id": "sig_1",
                        "icon": "link",
                        "title": "Deceptive trust keywords",
                        "description": "Domain combines 'accounts', 'verify', and 'secure'",
                        "severity": "high",
                    },
                    {
                        "id": "sig_2",
                        "icon": "alert",
                        "title": "Demo sample record",
                        "description": "Preloaded example — not generated from live user scanning",
                        "severity": "medium",
                    },
                ],
                recommendations_json={
                    "title": "What you should do",
                    "summary": "Do not enter credentials on unrecognized verification domains. Visit the official service website directly.",
                    "actionSteps": [
                        "Verify the domain spelling in your browser address bar.",
                        "Enable multi-factor authentication on sensitive accounts.",
                    ],
                },
                technical_metadata_json={
                    "normalizedHost": "accounts-verify-secure.net",
                    "extractedUrls": ["hxxps://accounts-verify-secure[.]net"],
                    "demoSample": True,
                },
                ai_status="unavailable",
                analysis_mode="demo_seed",
                analysis_stages_json=["demo_seed"],
                is_demo=True,
                created_at=now - timedelta(minutes=2),
            ),
            Scan(
                id=f"{id_prefix}-scan-002",
                user_id=user.id,
                scan_type="message",
                source_preview="Your parcel is waiting...",
                content_hash=_demo_hash("Your parcel is waiting..."),
                risk_score=68,
                risk_level="SUSPICIOUS",
                verification_status="partial",
                confidence=0.78,
                scam_category="delivery_parcel_scam",
                headline="Sample Demo: Potential parcel delivery lure",
                explanation=(
                    "Sample demonstration record. Unexpected delivery alerts asking for confirmation or small redelivery fees are a common phishing vector."
                ),
                signals_json=[
                    {
                        "id": "sig_1",
                        "icon": "clock",
                        "title": "Delivery urgency lure",
                        "description": "Common tactic used in SMS parcel scams",
                        "severity": "medium",
                    },
                    {
                        "id": "sig_2",
                        "icon": "alert",
                        "title": "Demo sample record",
                        "description": "Preloaded example — not generated from live user scanning",
                        "severity": "low",
                    },
                ],
                recommendations_json={
                    "title": "What you should do",
                    "summary": "Verify tracking numbers directly on the courier's official website rather than replying or clicking links.",
                    "actionSteps": ["Check your order status inside the retailer or courier app."],
                },
                technical_metadata_json={"extractedUrls": [], "demoSample": True},
                ai_status="unavailable",
                analysis_mode="demo_seed",
                analysis_stages_json=["demo_seed"],
                is_demo=True,
                created_at=now - timedelta(days=1),
            ),
            Scan(
                id=f"{id_prefix}-scan-003",
                user_id=user.id,
                scan_type="email",
                source_preview="billing@netflix-support.co",
                content_hash=_demo_hash("billing@netflix-support.co"),
                risk_score=91,
                risk_level="HIGH RISK",
                verification_status="verified",
                confidence=0.94,
                scam_category="payment_billing_fraud",
                headline="Sample Demo: Billing brand impersonation email",
                explanation=(
                    "Sample demonstration record. The sender domain 'netflix-support.co' is not an official Netflix domain and mimics billing support."
                ),
                signals_json=[
                    {
                        "id": "sig_1",
                        "icon": "mail",
                        "title": "Impersonated sender domain",
                        "description": "Domain does not match official netflix.com infrastructure",
                        "severity": "high",
                    },
                    {
                        "id": "sig_2",
                        "icon": "card",
                        "title": "Billing credential risk",
                        "description": "Targets payment card or account credentials",
                        "severity": "high",
                    },
                ],
                recommendations_json={
                    "title": "What you should do",
                    "summary": "Do not click payment update links in unsolicited emails. Sign in manually via the official app or site.",
                    "actionSteps": ["Delete the email and report it as phishing."],
                },
                technical_metadata_json={"extractedUrls": [], "demoSample": True},
                ai_status="unavailable",
                analysis_mode="demo_seed",
                analysis_stages_json=["demo_seed"],
                is_demo=True,
                created_at=now - timedelta(days=1, hours=3),
            ),
            Scan(
                id=f"{id_prefix}-scan-004",
                user_id=user.id,
                scan_type="website",
                source_preview="https://www.nhs.uk",
                content_hash=_demo_hash("https://www.nhs.uk"),
                risk_score=4,
                risk_level="SAFE",
                verification_status="verified",
                confidence=0.96,
                scam_category="none_detected",
                headline="Sample Demo: Official public health domain",
                explanation=(
                    "Sample demonstration record. Recognized official UK National Health Service (.uk) domain with no scam indicators."
                ),
                signals_json=[
                    {
                        "id": "sig_1",
                        "icon": "check",
                        "title": "Verified official domain",
                        "description": "Matches known legitimate public organization domain",
                        "severity": "low",
                    }
                ],
                recommendations_json={
                    "title": "What you should do",
                    "summary": "No scam indicators found in this sample record. Always confirm HTTPS padlock and exact spelling before entering sensitive details.",
                    "actionSteps": ["Continue verifying URLs before submitting personal details."],
                },
                technical_metadata_json={
                    "normalizedHost": "www.nhs.uk",
                    "extractedUrls": ["hxxps://www.nhs[.]uk"],
                    "demoSample": True,
                },
                ai_status="unavailable",
                analysis_mode="demo_seed",
                analysis_stages_json=["demo_seed"],
                is_demo=True,
                created_at=now - timedelta(days=3),
            ),
            Scan(
                id=f"{id_prefix}-scan-005",
                user_id=user.id,
                scan_type="email",
                source_preview="Meeting reminder – Tuesday",
                content_hash=_demo_hash("Meeting reminder – Tuesday"),
                risk_score=7,
                risk_level="SAFE",
                verification_status="verified",
                confidence=0.91,
                scam_category="none_detected",
                headline="Sample Demo: Routine calendar reminder",
                explanation=(
                    "Sample demonstration record. Benign scheduling message with no urgency lures, credential requests, or suspicious links."
                ),
                signals_json=[
                    {
                        "id": "sig_1",
                        "icon": "check",
                        "title": "No manipulation indicators",
                        "description": "No payment, credential, or urgency cues present",
                        "severity": "low",
                    }
                ],
                recommendations_json={
                    "title": "What you should do",
                    "summary": "Looks routine, though you should always remain cautious if an attachment or unexpected link appears.",
                    "actionSteps": ["Verify meeting organizers if unexpected invites arrive."],
                },
                technical_metadata_json={"extractedUrls": [], "demoSample": True},
                ai_status="unavailable",
                analysis_mode="demo_seed",
                analysis_stages_json=["demo_seed"],
                is_demo=True,
                created_at=now - timedelta(days=4),
            ),
        ]
        session.add_all(sample_scans)

    existing_notifications = session.execute(
        select(Notification.id).where(Notification.user_id == user.id)
    ).first()
    if existing_notifications is None:
        session.add_all([
            Notification(
                id=f"{id_prefix}-notif-001",
                user_id=user.id,
                title="Demo Mode Active",
                body="Running in an isolated Alex Morgan Demo Workspace. Seeded sample scans are read-only.",
                severity="info",
                is_read=False,
                is_demo=True,
                created_at=now - timedelta(minutes=5),
            ),
            Notification(
                id=f"{id_prefix}-notif-002",
                user_id=user.id,
                title="Privacy-First Storage Enabled",
                body="Only redacted previews and SHA-256 hashes are saved by default; raw message bodies are not retained.",
                severity="info",
                is_read=False,
                is_demo=True,
                created_at=now - timedelta(hours=2),
            ),
        ])


def ensure_demo_user(session: Session, seed_samples: bool = True) -> User:
    """Ensure the canonical template Demo user (Alex Morgan), preferences, and sample records exist."""
    user = session.execute(select(User).where(User.id == DEMO_USER_ID)).scalar_one_or_none()
    if user is None:
        user = session.execute(select(User).where(User.email == DEMO_USER_EMAIL)).scalar_one_or_none()

    if user is None:
        user = User(
            id=DEMO_USER_ID,
            email=DEMO_USER_EMAIL,
            password_hash=None,
            full_name="Alex Morgan",
            initials="AM",
            plan_tier="free",
            role="demo",
            is_active=True,
            is_demo=True,
            token_version=0,
            failed_login_attempts=0,
        )
        session.add(user)
        session.flush()

    pref = session.execute(
        select(UserPreference).where(UserPreference.user_id == user.id)
    ).scalar_one_or_none()
    if pref is None:
        pref = UserPreference(
            user_id=user.id,
            save_scan_history=True,
            store_redacted_only=True,
            real_time_alerts=True,
        )
        session.add(pref)

    if seed_samples:
        _seed_demo_records_for_user(session, user, id_prefix="demo")

    session.commit()
    return user


def create_isolated_demo_session_user(session: Session, seed_samples: bool = True) -> User:
    """Provision an isolated per-session Demo Mode workspace so visitors never share or mutate global demo data."""
    tag = uuid.uuid4().hex[:10]
    user = User(
        id=str(uuid.uuid4()),
        email=f"demo+{tag}@demo.ai-scam-shield.local",
        password_hash=None,
        full_name="Alex Morgan",
        initials="AM",
        plan_tier="free",
        role="demo",
        is_active=True,
        is_demo=True,
        token_version=0,
        failed_login_attempts=0,
        last_login_at=datetime.now(timezone.utc),
    )
    session.add(user)
    session.flush()

    session.add(
        UserPreference(
            user_id=user.id,
            save_scan_history=True,
            store_redacted_only=True,
            real_time_alerts=True,
        )
    )
    if seed_samples:
        _seed_demo_records_for_user(session, user, id_prefix=f"demo-{tag}")

    session.flush()
    return user
