"""Shared pytest fixtures with isolated SQLite DB, auth helpers, and offline mocks."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable, Dict, Generator, Optional

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session, sessionmaker

import app.database as db_module
from app.config import Settings, get_settings
from app.main import app
from app.security.rate_limiter import rate_limiter
from app.services.ai_engine import GeminiAIEngine
from app.services.risk_engine import HybridRiskEngine


class FakeGeminiResponse:
    def __init__(self, text: str) -> None:
        self.text = text


class FakeGeminiClient:
    """Offline mock replacing google.genai.Client in tests."""

    def __init__(self, responder: Callable[..., Any]) -> None:
        self._responder = responder
        self.calls: list[dict[str, Any]] = []
        self.aio = self._Aio(self)

    class _Aio:
        def __init__(self, parent: "FakeGeminiClient") -> None:
            self.models = parent._Models(parent)

    class _Models:
        def __init__(self, parent: "FakeGeminiClient") -> None:
            self._parent = parent

        async def generate_content(self, *, model: str, contents: str, config: Any) -> Any:
            self._parent.calls.append({"model": model, "contents": contents, "config": config})
            result = self._parent._responder(model=model, contents=contents, config=config)
            if isinstance(result, Exception):
                raise result
            return result


@pytest.fixture(autouse=True)
def reset_rate_limiter_and_settings(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("JWT_SECRET_KEY", "test-only-32-plus-byte-signing-key-2026-ai-scam-shield")
    monkeypatch.setenv("APP_ENV", "test")
    rate_limiter.configure(1000)
    rate_limiter.reset()
    get_settings.cache_clear()
    yield
    rate_limiter.reset()
    get_settings.cache_clear()


@pytest.fixture()
def isolated_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Generator[sessionmaker, None, None]:
    """Create a fresh isolated SQLite database per test."""
    db_file = tmp_path / "test_scam_shield.db"
    test_url = f"sqlite:///{db_file.as_posix()}"
    test_engine = db_module.build_engine(test_url)
    test_session_local = sessionmaker(bind=test_engine, autocommit=False, autoflush=False, expire_on_commit=False)

    monkeypatch.setattr(db_module, "engine", test_engine)
    monkeypatch.setattr(db_module, "SessionLocal", test_session_local)
    monkeypatch.setenv("DATABASE_URL", test_url)
    get_settings.cache_clear()
    db_module.init_db(target_engine=test_engine, seed_demo=True)

    def _override_get_db() -> Generator[Session, None, None]:
        session = test_session_local()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[db_module.get_db] = _override_get_db
    try:
        yield test_session_local
    finally:
        app.dependency_overrides.pop(db_module.get_db, None)
        test_engine.dispose()


@pytest.fixture()
def anon_client(isolated_db, monkeypatch: pytest.MonkeyPatch) -> Generator[TestClient, None, None]:
    """Unauthenticated FastAPI TestClient."""
    monkeypatch.setenv("AI_API_KEY", "")
    get_settings.cache_clear()
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture()
def client(isolated_db, monkeypatch: pytest.MonkeyPatch) -> Generator[TestClient, None, None]:
    """Authenticated Demo Mode TestClient (preserves existing Alex Morgan demo suite tests)."""
    monkeypatch.setenv("AI_API_KEY", "")
    get_settings.cache_clear()

    with TestClient(app) as test_client:
        demo_res = test_client.post("/api/auth/demo")
        assert demo_res.status_code == 200
        token = demo_res.json()["accessToken"]
        test_client.headers["Authorization"] = f"Bearer {token}"
        yield test_client


@pytest.fixture()
def user_client_factory(isolated_db, monkeypatch: pytest.MonkeyPatch):
    """Factory creating isolated authenticated TestClients for distinct registered users."""
    monkeypatch.setenv("AI_API_KEY", "")
    get_settings.cache_clear()
    clients: list[TestClient] = []

    def _make_user(
        *,
        full_name: str,
        email: str,
        password: str = "StrongPass#2026",
    ) -> tuple[TestClient, Dict[str, Any]]:
        c = TestClient(app)
        c.__enter__()
        clients.append(c)
        res = c.post(
            "/api/auth/register",
            json={"fullName": full_name, "email": email, "password": password},
        )
        assert res.status_code == 201, res.text
        data = res.json()
        c.headers["Authorization"] = f"Bearer {data['accessToken']}"
        return c, data

    yield _make_user

    for c in clients:
        c.__exit__(None, None, None)


def make_mock_ai_engine(
    *,
    api_key: str = "test-fake-key",
    responder: Optional[Callable[..., Any]] = None,
    timeout_ms: int = 12000,
) -> GeminiAIEngine:
    settings = Settings(ai_api_key=api_key, ai_provider="gemini", ai_model="gemini-2.5-flash", ai_timeout_ms=timeout_ms)
    if responder is None:
        return GeminiAIEngine(settings=settings)
    fake_client = FakeGeminiClient(responder)
    return GeminiAIEngine(settings=settings, client_factory=lambda _s: fake_client)


def make_risk_engine_override(ai_engine: GeminiAIEngine) -> Callable[[], HybridRiskEngine]:
    def _provider() -> HybridRiskEngine:
        return HybridRiskEngine(ai_engine=ai_engine)
    return _provider


def mock_public_dns(monkeypatch: pytest.MonkeyPatch, resolved_ip: str = "93.184.216.34") -> None:
    """Mock DNS resolution to return a public IP without hitting external DNS servers."""
    import socket

    def _fake_getaddrinfo(host: str, port: int, *args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (resolved_ip, port))]

    monkeypatch.setattr("app.security.ssrf_blocker.socket.getaddrinfo", _fake_getaddrinfo)


def build_mock_http_client(handler: Callable[[httpx.Request], httpx.Response]) -> httpx.AsyncClient:
    """Create an offline httpx.AsyncClient backed by MockTransport."""
    transport = httpx.MockTransport(handler)
    return httpx.AsyncClient(transport=transport, follow_redirects=False)
