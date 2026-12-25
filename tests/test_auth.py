"""Tests for authentication, JWT validation, bcrypt hashing, and documentation."""

from __future__ import annotations

from collections.abc import Generator
from datetime import datetime, timedelta, timezone
from pathlib import Path
import secrets

import jwt
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from app.database import Base, get_db
from app.main import app
from app.models import User
from app.security import create_access_token, validate_security_config, verify_password


def _make_test_session_factory(db_path: Path) -> tuple[Engine, sessionmaker[Session]]:
    engine = create_engine(
        f"sqlite:///{db_path}",
        connect_args={"check_same_thread": False},
        future=True,
    )

    @event.listens_for(engine, "connect")
    def _set_sqlite_pragma(dbapi_connection, _connection_record) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    Base.metadata.create_all(bind=engine)
    return engine, sessionmaker(autocommit=False, autoflush=False, bind=engine, expire_on_commit=False)


@pytest.fixture()
def test_context(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Generator[dict, None, None]:
    """Provide an isolated temporary SQLite database and configured test client."""
    test_secret = secrets.token_urlsafe(48)
    monkeypatch.setenv("JWT_SECRET_KEY", test_secret)
    monkeypatch.setenv("JWT_ALGORITHM", "HS256")
    monkeypatch.setenv("ACCESS_TOKEN_EXPIRE_MINUTES", "30")

    db_file = tmp_path / "test_auth.sqlite3"
    engine, session_factory = _make_test_session_factory(db_file)

    def _override_get_db() -> Generator[Session, None, None]:
        db = session_factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_get_db
    try:
        with TestClient(app) as client:
            yield {
                "client": client,
                "session_factory": session_factory,
                "secret": test_secret,
            }
    finally:
        app.dependency_overrides.clear()
        engine.dispose()


def _register_user(
    client: TestClient,
    *,
    full_name: str = "Alice Example",
    email: str = "alice@example.com",
    password: str = "SecurePass123",
):
    return client.post(
        "/auth/register",
        json={"full_name": full_name, "email": email, "password": password},
    )


def _login_user(
    client: TestClient,
    *,
    email: str = "alice@example.com",
    password: str = "SecurePass123",
):
    return client.post(
        "/auth/login",
        json={"email": email, "password": password},
    )


def test_register_user_hashes_password_and_hides_secret_fields(test_context: dict) -> None:
    client: TestClient = test_context["client"]
    session_factory: sessionmaker[Session] = test_context["session_factory"]

    plain_password = "SecurePass123"
    response = _register_user(client, email="Alice@Example.COM", password=plain_password)

    assert response.status_code == 201
    data = response.json()
    assert data["id"] >= 1
    assert data["full_name"] == "Alice Example"
    assert data["email"] == "alice@example.com"
    assert data["is_active"] is True
    assert "created_at" in data
    assert "password" not in data
    assert "password_hash" not in data

    # Verify DB stores only a valid salted bcrypt hash.
    with session_factory() as db:
        user = db.execute(select(User).where(User.email == "alice@example.com")).scalar_one()
        assert user.password_hash != plain_password
        assert user.password_hash.startswith(("$2a$", "$2b$", "$2y$"))
        assert verify_password(plain_password, user.password_hash) is True
        assert verify_password("WrongPass123", user.password_hash) is False


def test_register_duplicate_email_rejected(test_context: dict) -> None:
    client: TestClient = test_context["client"]

    first = _register_user(client, email="dup@example.com")
    assert first.status_code == 201

    second = _register_user(client, email="DUP@example.com", full_name="Other User")
    assert second.status_code == 409
    assert "already exists" in second.json()["detail"].lower()


@pytest.mark.parametrize(
    "payload",
    [
        {"full_name": "A", "email": "valid@example.com", "password": "Password123"},
        {"full_name": "   ", "email": "valid@example.com", "password": "Password123"},
        {"full_name": "Valid User", "email": "not-an-email", "password": "Password123"},
        {"full_name": "Valid User", "email": "valid@example.com", "password": "short1"},
        {"full_name": "Valid User", "email": "valid@example.com", "password": "onlyletterslong"},
        {"full_name": "Valid User", "email": "valid@example.com", "password": "1234567890"},
        {"full_name": "Valid User", "email": "valid@example.com", "password": "A" * 72 + "1"},
        {"full_name": "Valid User", "email": "valid@example.com"},
        {
            "full_name": "Valid User",
            "email": "valid@example.com",
            "password": "Password123",
            "is_active": False,
        },
    ],
)
def test_register_invalid_payloads_rejected_and_password_redacted(
    test_context: dict,
    payload: dict,
) -> None:
    client: TestClient = test_context["client"]
    response = client.post("/auth/register", json=payload)
    assert response.status_code == 422

    # Ensure submitted password values are never echoed back in validation errors.
    submitted_password = payload.get("password")
    if submitted_password:
        assert submitted_password not in response.text


def test_login_success_returns_signed_jwt(test_context: dict) -> None:
    client: TestClient = test_context["client"]
    secret: str = test_context["secret"]

    assert _register_user(client).status_code == 201
    response = _login_user(client, email="ALICE@example.com")

    assert response.status_code == 200
    data = response.json()
    assert data["token_type"] == "bearer"
    assert data["expires_in"] == 1800
    assert data["user"]["email"] == "alice@example.com"
    assert "password_hash" not in data["user"]

    decoded = jwt.decode(data["access_token"], secret, algorithms=["HS256"])
    assert decoded["sub"] == str(data["user"]["id"])
    assert decoded["type"] == "access"
    assert decoded["exp"] > decoded["iat"]


def test_login_wrong_password_and_unknown_email_rejected(test_context: dict) -> None:
    client: TestClient = test_context["client"]
    assert _register_user(client).status_code == 201

    wrong_pw = _login_user(client, password="WrongPassword123")
    unknown_email = _login_user(client, email="nobody@example.com")

    assert wrong_pw.status_code == 401
    assert unknown_email.status_code == 401
    assert wrong_pw.json()["detail"] == unknown_email.json()["detail"] == "Invalid email or password."


def test_get_me_with_valid_token(test_context: dict) -> None:
    client: TestClient = test_context["client"]
    assert _register_user(client).status_code == 201
    token = _login_user(client).json()["access_token"]

    response = client.get("/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 200
    body = response.json()
    assert body["email"] == "alice@example.com"
    assert "password_hash" not in body


def test_get_me_rejects_missing_or_invalid_tokens(test_context: dict) -> None:
    client: TestClient = test_context["client"]
    secret: str = test_context["secret"]

    assert client.get("/auth/me").status_code == 401
    assert client.get("/auth/me", headers={"Authorization": "Basic abc123"}).status_code == 401
    assert client.get("/auth/me", headers={"Authorization": "Bearer not-a-jwt"}).status_code == 401

    # Token signed with a different secret key.
    now = datetime.now(timezone.utc)
    wrong_key_token = jwt.encode(
        {
            "sub": "1",
            "iat": now,
            "nbf": now,
            "exp": now + timedelta(minutes=10),
            "type": "access",
        },
        secrets.token_urlsafe(48),
        algorithm="HS256",
    )
    assert (
        client.get("/auth/me", headers={"Authorization": f"Bearer {wrong_key_token}"}).status_code
        == 401
    )

    # Token with wrong type claim.
    wrong_type_token = jwt.encode(
        {
            "sub": "1",
            "iat": now,
            "nbf": now,
            "exp": now + timedelta(minutes=10),
            "type": "refresh",
        },
        secret,
        algorithm="HS256",
    )
    assert (
        client.get("/auth/me", headers={"Authorization": f"Bearer {wrong_type_token}"}).status_code
        == 401
    )

    # Unsigned alg=none token.
    none_alg_token = jwt.encode(
        {"sub": "1", "iat": now, "nbf": now, "exp": now + timedelta(minutes=10), "type": "access"},
        "",
        algorithm="none",
    )
    assert (
        client.get("/auth/me", headers={"Authorization": f"Bearer {none_alg_token}"}).status_code
        == 401
    )


def test_expired_token_rejected(test_context: dict) -> None:
    client: TestClient = test_context["client"]
    assert _register_user(client).status_code == 201
    user_id = _login_user(client).json()["user"]["id"]

    expired_token, _ = create_access_token(
        subject=str(user_id),
        expires_delta=timedelta(seconds=-30),
    )
    response = client.get("/auth/me", headers={"Authorization": f"Bearer {expired_token}"})
    assert response.status_code == 401
    assert "expired" in response.json()["detail"].lower()


def test_inactive_user_rejected(test_context: dict) -> None:
    client: TestClient = test_context["client"]
    session_factory: sessionmaker[Session] = test_context["session_factory"]

    reg = _register_user(client)
    assert reg.status_code == 201
    token = _login_user(client).json()["access_token"]

    with session_factory() as db:
        user = db.execute(select(User).where(User.id == reg.json()["id"])).scalar_one()
        user.is_active = False
        db.commit()

    assert _login_user(client).status_code == 403
    assert client.get("/auth/me", headers={"Authorization": f"Bearer {token}"}).status_code == 403


def test_missing_or_weak_jwt_secret_fails_fast(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("JWT_SECRET_KEY", raising=False)
    with pytest.raises(RuntimeError, match="not set"):
        validate_security_config()

    monkeypatch.setenv("JWT_SECRET_KEY", "CHANGE_ME_GENERATE_A_STRONG_RANDOM_SECRET_KEY_AT_LEAST_32_CHARS")
    with pytest.raises(RuntimeError, match="placeholder"):
        validate_security_config()

    monkeypatch.setenv("JWT_SECRET_KEY", "too-short-secret")
    with pytest.raises(RuntimeError, match="32"):
        validate_security_config()

    monkeypatch.setenv("JWT_SECRET_KEY", secrets.token_urlsafe(48))
    monkeypatch.setenv("JWT_ALGORITHM", "none")
    with pytest.raises(RuntimeError, match="Unsupported JWT_ALGORITHM"):
        validate_security_config()


def test_health_docs_and_openapi_bearer_scheme(test_context: dict) -> None:
    client: TestClient = test_context["client"]

    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"
    assert health.headers["x-content-type-options"] == "nosniff"
    assert health.headers["x-frame-options"] == "DENY"

    docs = client.get("/docs")
    assert docs.status_code == 200
    assert "swagger" in docs.text.lower()

    openapi = client.get("/openapi.json")
    assert openapi.status_code == 200
    schema = openapi.json()
    bearer = schema["components"]["securitySchemes"]["BearerAuth"]
    assert bearer["type"] == "http"
    assert bearer["scheme"] == "bearer"
