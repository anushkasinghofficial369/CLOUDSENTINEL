"""Pytest fixtures providing isolated test database, FastAPI TestClient, and RBAC sessions."""

from __future__ import annotations

import os
from collections.abc import Generator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

os.environ["CLOUDSENTINEL_ENVIRONMENT"] = "test"
os.environ["CLOUDSENTINEL_SECRET_KEY"] = "test-secret-key-at-least-32-bytes-long-9999"

from app.api.v1.auth import login_limiter  # noqa: E402
from app.core.config import get_settings  # noqa: E402
from app.core.database import Base, get_session_factory, init_engine  # noqa: E402
from app.main import create_app  # noqa: E402
from app.workers.seed import seed_development_demo  # noqa: E402


@pytest.fixture()
def db_session(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Generator[Session, None, None]:
    db_file = tmp_path / "test_cloudsentinel.db"
    db_url = f"sqlite:///{db_file.as_posix()}"
    monkeypatch.setenv("CLOUDSENTINEL_DATABASE_URL", db_url)
    get_settings.cache_clear()
    login_limiter.clear_all()

    engine = init_engine(db_url)
    Base.metadata.create_all(bind=engine)
    factory = get_session_factory()
    session = factory()
    try:
        yield session
    finally:
        session.close()
        engine.dispose()


@pytest.fixture()
def client(
    db_session: Session, monkeypatch: pytest.MonkeyPatch
) -> Generator[TestClient, None, None]:
    seed_development_demo(db_session, load_sample_telemetry=False)
    app = create_app()
    with TestClient(app) as test_client:
        yield test_client


def authenticate_client(
    test_client: TestClient, email: str, password: str
) -> dict[str, str]:
    resp = test_client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": password},
    )
    assert resp.status_code == 200, resp.text
    csrf_token = resp.json()["csrf_token"]
    return {"X-CSRF-Token": csrf_token}
