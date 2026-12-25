"""Tests for authenticated Task CRUD API, validation, and ownership isolation."""

from __future__ import annotations

from collections.abc import Generator
from pathlib import Path
import secrets

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from app.database import Base, get_db
from app.main import app
from app.models import Task, User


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
    """Provide an isolated temporary SQLite database and two authenticated users."""
    monkeypatch.setenv("JWT_SECRET_KEY", secrets.token_urlsafe(48))
    monkeypatch.setenv("JWT_ALGORITHM", "HS256")
    monkeypatch.setenv("ACCESS_TOKEN_EXPIRE_MINUTES", "30")

    db_file = tmp_path / "test_tasks.sqlite3"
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
            alice_headers = _create_user_and_headers(
                client,
                full_name="Alice Owner",
                email="alice@example.com",
                password="AlicePassword123",
            )
            bob_headers = _create_user_and_headers(
                client,
                full_name="Bob Other",
                email="bob@example.com",
                password="BobPassword123",
            )
            yield {
                "client": client,
                "session_factory": session_factory,
                "alice_headers": alice_headers,
                "bob_headers": bob_headers,
            }
    finally:
        app.dependency_overrides.clear()
        engine.dispose()


def _create_user_and_headers(
    client: TestClient,
    *,
    full_name: str,
    email: str,
    password: str,
) -> dict[str, str]:
    reg = client.post(
        "/auth/register",
        json={"full_name": full_name, "email": email, "password": password},
    )
    assert reg.status_code == 201
    login = client.post("/auth/login", json={"email": email, "password": password})
    assert login.status_code == 200
    token = login.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def _create_task(client: TestClient, headers: dict[str, str], payload: dict | None = None) -> dict:
    body = payload or {
        "title": "Implement JWT auth",
        "description": "Use PyJWT and bcrypt with strict validation.",
        "status": "pending",
        "priority": "high",
        "due_date": "2026-12-31T18:00:00Z",
    }
    response = client.post("/tasks", json=body, headers=headers)
    assert response.status_code == 201
    return response.json()


def test_task_endpoints_require_authentication(test_context: dict) -> None:
    client: TestClient = test_context["client"]

    assert client.post("/tasks", json={"title": "Unauth"}).status_code == 401
    assert client.get("/tasks").status_code == 401
    assert client.get("/tasks/1").status_code == 401
    assert client.put("/tasks/1", json={"title": "Updated"}).status_code == 401
    assert client.delete("/tasks/1").status_code == 401


def test_create_task_with_full_fields_and_defaults(test_context: dict) -> None:
    client: TestClient = test_context["client"]
    headers: dict[str, str] = test_context["alice_headers"]

    created = _create_task(client, headers)
    assert created["id"] >= 1
    assert created["title"] == "Implement JWT auth"
    assert created["status"] == "pending"
    assert created["priority"] == "high"
    assert created["due_date"] is not None
    assert created["owner_id"] >= 1

    minimal = _create_task(client, headers, {"title": "  Minimal task  "})
    assert minimal["title"] == "Minimal task"
    assert minimal["description"] is None
    assert minimal["status"] == "pending"
    assert minimal["priority"] == "medium"
    assert minimal["due_date"] is None


def test_list_tasks_filters_pagination_and_isolation(test_context: dict) -> None:
    client: TestClient = test_context["client"]
    alice: dict[str, str] = test_context["alice_headers"]
    bob: dict[str, str] = test_context["bob_headers"]

    _create_task(client, alice, {"title": "Alice pending high", "status": "pending", "priority": "high"})
    _create_task(client, alice, {"title": "Alice done low", "status": "completed", "priority": "low"})
    _create_task(client, alice, {"title": "Alice wip high", "status": "in_progress", "priority": "high"})
    _create_task(client, bob, {"title": "Bob private task", "status": "pending", "priority": "high"})

    alice_list = client.get("/tasks", headers=alice)
    assert alice_list.status_code == 200
    assert alice_list.headers["x-total-count"] == "3"
    titles = {item["title"] for item in alice_list.json()}
    assert titles == {"Alice pending high", "Alice done low", "Alice wip high"}

    filtered = client.get("/tasks?status=pending&priority=high", headers=alice)
    assert filtered.status_code == 200
    assert filtered.headers["x-total-count"] == "1"
    assert filtered.json()[0]["title"] == "Alice pending high"

    paged = client.get("/tasks?skip=1&limit=1", headers=alice)
    assert paged.status_code == 200
    assert paged.headers["x-total-count"] == "3"
    assert len(paged.json()) == 1

    bob_list = client.get("/tasks", headers=bob)
    assert bob_list.status_code == 200
    assert bob_list.headers["x-total-count"] == "1"
    assert bob_list.json()[0]["title"] == "Bob private task"


def test_get_update_delete_task_lifecycle(test_context: dict) -> None:
    client: TestClient = test_context["client"]
    alice: dict[str, str] = test_context["alice_headers"]

    task = _create_task(client, alice)
    task_id = task["id"]

    get_resp = client.get(f"/tasks/{task_id}", headers=alice)
    assert get_resp.status_code == 200
    assert get_resp.json()["id"] == task_id

    update_resp = client.put(
        f"/tasks/{task_id}",
        json={"title": "Finalize JWT auth", "status": "completed", "description": "  "},
        headers=alice,
    )
    assert update_resp.status_code == 200
    updated = update_resp.json()
    assert updated["title"] == "Finalize JWT auth"
    assert updated["status"] == "completed"
    assert updated["priority"] == "high"
    assert updated["description"] is None

    delete_resp = client.delete(f"/tasks/{task_id}", headers=alice)
    assert delete_resp.status_code == 204
    assert delete_resp.text == ""

    after_delete = client.get(f"/tasks/{task_id}", headers=alice)
    assert after_delete.status_code == 404


def test_cross_user_ownership_protection(test_context: dict) -> None:
    client: TestClient = test_context["client"]
    alice: dict[str, str] = test_context["alice_headers"]
    bob: dict[str, str] = test_context["bob_headers"]

    alice_task = _create_task(client, alice, {"title": "Alice confidential task"})
    task_id = alice_task["id"]

    # Bob cannot read, modify, or delete Alice's task.
    assert client.get(f"/tasks/{task_id}", headers=bob).status_code == 404
    assert client.put(f"/tasks/{task_id}", json={"title": "Hacked"}, headers=bob).status_code == 404
    assert client.delete(f"/tasks/{task_id}", headers=bob).status_code == 404

    # Alice's task remains unchanged.
    check = client.get(f"/tasks/{task_id}", headers=alice)
    assert check.status_code == 200
    assert check.json()["title"] == "Alice confidential task"


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"title": ""},
        {"title": "   "},
        {"title": "x" * 121},
        {"title": "Valid", "status": "archived"},
        {"title": "Valid", "priority": "critical"},
        {"title": "Valid", "owner_id": 999},
    ],
)
def test_create_task_invalid_payloads_rejected(test_context: dict, payload: dict) -> None:
    client: TestClient = test_context["client"]
    response = client.post("/tasks", json=payload, headers=test_context["alice_headers"])
    assert response.status_code == 422


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"title": "   "},
        {"title": None},
        {"status": None},
        {"priority": None},
        {"status": "unknown_state"},
        {"owner_id": 2},
    ],
)
def test_update_task_invalid_payloads_rejected(test_context: dict, payload: dict) -> None:
    client: TestClient = test_context["client"]
    alice: dict[str, str] = test_context["alice_headers"]
    task = _create_task(client, alice)

    response = client.put(f"/tasks/{task['id']}", json=payload, headers=alice)
    assert response.status_code == 422


def test_task_path_and_missing_id_handling(test_context: dict) -> None:
    client: TestClient = test_context["client"]
    alice: dict[str, str] = test_context["alice_headers"]

    assert client.get("/tasks/999999", headers=alice).status_code == 404
    assert client.get("/tasks/0", headers=alice).status_code == 422
    assert client.get("/tasks/-5", headers=alice).status_code == 422


def test_sqlite_foreign_key_cascade_deletes_user_tasks(test_context: dict) -> None:
    client: TestClient = test_context["client"]
    alice: dict[str, str] = test_context["alice_headers"]
    session_factory: sessionmaker[Session] = test_context["session_factory"]

    task = _create_task(client, alice, {"title": "Cascade target"})
    owner_id = task["owner_id"]

    with session_factory() as db:
        user = db.execute(select(User).where(User.id == owner_id)).scalar_one()
        db.delete(user)
        db.commit()

    with session_factory() as db:
        remaining = db.execute(select(Task).where(Task.owner_id == owner_id)).scalars().all()
        assert remaining == []
