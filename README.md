# Secure Task Management API

A production-style REST API for user-scoped task management built with **FastAPI**, **SQLAlchemy**, **SQLite**, **Pydantic v2**, **bcrypt**, and **JWT** Bearer authentication.

## Project Overview

The **Secure Task Management API** lets users register accounts, authenticate with signed JWT access tokens, and perform full CRUD operations on their own tasks with strict ownership isolation. Passwords are always salted and hashed with **bcrypt** before storage, and neither plain-text passwords, password hashes, nor JWT signing keys are ever returned in responses or written to logs.

### Key Security Features
- **Password hashing**: Salted `bcrypt` hashes (`rounds=12`) via the `bcrypt` library; enforces UTF-8 72-byte upper bound.
- **JWT authentication**: Signed tokens using **PyJWT** with strict HMAC algorithm allow-listing (`HS256`, `HS384`, `HS512`), `sub`, `iat`, `nbf`, `exp`, `jti`, and `type` claim validation.
- **Environment-based secrets**: Startup fails fast if `JWT_SECRET_KEY` is missing, shorter than 32 characters, or still set to the `.env.example` placeholder.
- **Ownership enforcement**: Every task query, update, and delete is scoped to `owner_id == current_user.id`. Foreign or missing tasks both return `404 Not Found` to prevent ID enumeration.
- **Input validation & error safety**: Pydantic v2 schemas (`extra="forbid"`) validate emails, password strength, task titles, status/priority enums, and update payloads. Validation errors redact submitted password inputs, and unhandled exceptions return a generic `500` message without leaking stack traces.
- **Hardened HTTP defaults**: Baseline security headers (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Cache-Control: no-store`) and allow-listed CORS origins.
- **SQLite integrity**: `PRAGMA foreign_keys=ON` enabled on every SQLite connection with `ON DELETE CASCADE` from users to tasks.

## Architecture

```mermaid
flowchart LR
    Client["Client (Swagger / Postman / Frontend)"] --> FastAPI["FastAPI App (main.py)"]
    FastAPI --> Headers["Security Headers & CORS Middleware"]
    Headers --> AuthRouter["Auth Router (/auth/*)"]
    Headers --> TasksRouter["Tasks Router (/tasks/*)"]
    TasksRouter --> Deps["Bearer JWT Dependency (dependencies.py)"]
    AuthRouter --> Deps
    Deps --> Security["bcrypt & PyJWT (security.py)"]
    AuthRouter --> Security
    AuthRouter --> DB["SQLAlchemy Session (database.py)"]
    TasksRouter --> DB
    DB --> SQLite[("SQLite Database")]
```

### Project Structure

```text
secure-task-api/
├── app/
│   ├── __init__.py          # Package version metadata
│   ├── main.py              # FastAPI app, lifespan, middleware, error handlers
│   ├── database.py          # SQLAlchemy engine, PRAGMA foreign_keys, session & init_db
│   ├── models.py            # User & Task ORM models, TaskStatus & TaskPriority enums
│   ├── schemas.py           # Pydantic v2 request/response schemas & validation
│   ├── security.py          # Environment secret validation, bcrypt & PyJWT helpers
│   ├── dependencies.py      # HTTPBearer dependency & CurrentUser injection
│   └── routers/
│       ├── __init__.py
│       ├── auth.py          # POST /auth/register, POST /auth/login, GET /auth/me
│       └── tasks.py         # POST/GET/PUT/DELETE /tasks
├── tests/
│   ├── test_auth.py         # Auth, JWT, security config, Swagger/OpenAPI tests
│   └── test_tasks.py        # Task CRUD, filters, pagination, ownership & FK tests
├── postman/
│   └── collection.json      # Postman v2.1 collection with Bearer auth & scripts
├── .env.example             # Sample environment variables (no real secrets)
├── .gitignore               # Excludes .env, SQLite DBs, .venv, caches
├── requirements.txt         # Pinned minimum dependencies
└── README.md
```

## Technologies Used

- **Python 3.12+**
- **FastAPI** — Modern async web framework with OpenAPI 3.1 & Swagger UI
- **Uvicorn** — ASGI server
- **SQLAlchemy 2.x** — ORM and session management
- **SQLite** — Persistent relational storage (with foreign keys enabled)
- **Pydantic v2** & **email-validator** — Request/response validation and serialization
- **bcrypt** — Password hashing
- **PyJWT** — Maintained JWT signing and verification library
- **python-dotenv** — Local `.env` loading
- **pytest** & **HTTPX** — Automated test suite via FastAPI `TestClient`

## Installation & Setup

### 1. Clone the repository
```bash
git clone https://github.com/<your-username>/secure-task-api.git
cd secure-task-api
```

### 2. Create and activate a virtual environment

**Windows (PowerShell):**
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

**macOS / Linux:**
```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 3. Install dependencies
```bash
pip install --upgrade pip
pip install -r requirements.txt
```

### 4. Configure environment variables

Copy `.env.example` to `.env`:

**Windows (PowerShell):**
```powershell
Copy-Item .env.example .env
```

**macOS / Linux:**
```bash
cp .env.example .env
```

Generate a strong random `JWT_SECRET_KEY`:
```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Update `.env` with the generated value:

| Variable | Description | Default / Example |
|---|---|---|
| `APP_NAME` | Display title in OpenAPI docs | `Secure Task Management API` |
| `ENVIRONMENT` | Deployment environment label | `development` |
| `LOG_LEVEL` | Python logging level | `INFO` |
| `DATABASE_URL` | SQLAlchemy database URL | `sqlite:///./secure_tasks.db` |
| `JWT_SECRET_KEY` | **Required.** Random signing secret (>= 32 chars) | Generate via `secrets.token_urlsafe(48)` |
| `JWT_ALGORITHM` | Allowed values: `HS256`, `HS384`, `HS512` | `HS256` |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | JWT lifetime in minutes | `30` |
| `CORS_ORIGINS` | Comma-separated allowed origins (no `*`) | `http://localhost:3000,http://127.0.0.1:8000` |

> **Security Note:** Never commit `.env` or `*.db` files to Git. Both are already excluded by `.gitignore`.

## Running the Server

```bash
uvicorn app.main:app --reload
```

Or bind explicitly to host and port:
```bash
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Tables are automatically initialized on startup via the FastAPI lifespan hook.

## API Endpoints

| Method | Path | Auth | Description | Success |
|---|---|---|---|---|
| `GET` | `/` | Public | Service metadata and doc links | `200 OK` |
| `GET` | `/health` | Public | Liveness health check | `200 OK` |
| `POST` | `/auth/register` | Public | Register a new user account | `201 Created` |
| `POST` | `/auth/login` | Public | Authenticate user and return JWT | `200 OK` |
| `GET` | `/auth/me` | Bearer JWT | Get current authenticated user profile | `200 OK` |
| `POST` | `/tasks` | Bearer JWT | Create a task owned by current user | `201 Created` |
| `GET` | `/tasks` | Bearer JWT | List current user's tasks (supports `status`, `priority`, `skip`, `limit`, returns `X-Total-Count`) | `200 OK` |
| `GET` | `/tasks/{task_id}` | Bearer JWT | Retrieve a single owned task | `200 OK` |
| `PUT` | `/tasks/{task_id}` | Bearer JWT | Update one or more fields of an owned task | `200 OK` |
| `DELETE` | `/tasks/{task_id}` | Bearer JWT | Delete an owned task | `204 No Content` |

## Example Requests & Responses

### Register User — `POST /auth/register`
```json
{
  "full_name": "Alex Morgan",
  "email": "alex.morgan@example.com",
  "password": "StrongPassword123"
}
```
Response `201 Created`:
```json
{
  "id": 1,
  "full_name": "Alex Morgan",
  "email": "alex.morgan@example.com",
  "is_active": true,
  "created_at": "2026-12-25T17:30:00Z"
}
```

### Login — `POST /auth/login`
```json
{
  "email": "alex.morgan@example.com",
  "password": "StrongPassword123"
}
```
Response `200 OK`:
```json
{
  "access_token": "<signed-jwt-token>",
  "token_type": "bearer",
  "expires_in": 1800,
  "user": {
    "id": 1,
    "full_name": "Alex Morgan",
    "email": "alex.morgan@example.com",
    "is_active": true,
    "created_at": "2026-12-25T17:30:00Z"
  }
}
```

### Create Task — `POST /tasks`
Header: `Authorization: Bearer <signed-jwt-token>`
```json
{
  "title": "Review API security checklist",
  "description": "Verify JWT expiration, bcrypt rounds, and ownership checks.",
  "status": "pending",
  "priority": "high",
  "due_date": "2026-12-31T18:00:00Z"
}
```
Response `201 Created`:
```json
{
  "id": 1,
  "title": "Review API security checklist",
  "description": "Verify JWT expiration, bcrypt rounds, and ownership checks.",
  "status": "pending",
  "priority": "high",
  "due_date": "2026-12-31T18:00:00Z",
  "owner_id": 1,
  "created_at": "2026-12-25T17:31:00Z",
  "updated_at": "2026-12-25T17:31:00Z"
}
```

### Update Task — `PUT /tasks/1`
Header: `Authorization: Bearer <signed-jwt-token>`
```json
{
  "title": "Finalize API security checklist",
  "status": "completed"
}
```

### List Tasks — `GET /tasks?status=completed&priority=high&skip=0&limit=50`
Header: `Authorization: Bearer <signed-jwt-token>`  
Response header includes `X-Total-Count: <matching count>`.

## Swagger UI & OpenAPI Documentation

Once the server is running:
- **Swagger UI**: `http://127.0.0.1:8000/docs`
- **ReDoc**: `http://127.0.0.1:8000/redoc`
- **OpenAPI JSON**: `http://127.0.0.1:8000/openapi.json`

### Authorizing in Swagger UI
1. Expand **`POST /auth/register`**, click **Try it out**, and create a user.
2. Expand **`POST /auth/login`**, click **Try it out**, execute, and copy the `access_token` value.
3. Click the **Authorize** button (top-right of Swagger UI).
4. Paste the raw `access_token` (without the `Bearer ` prefix) into the `BearerAuth` field and click **Authorize**.
5. Execute any protected endpoint (`/auth/me`, `/tasks`, etc.).

## Postman Usage

1. Open Postman and click **Import**.
2. Select [`postman/collection.json`](postman/collection.json).
3. Ensure the server is running at `http://127.0.0.1:8000` (or update the collection variable `base_url`).
4. Run **Authentication → Register User**.
5. Run **Authentication → Login User** — a test script automatically stores the returned JWT in `{{access_token}}`.
6. Run **Authentication → Get Current User**.
7. Run **Tasks → Create Task** — a test script automatically stores the returned task ID in `{{task_id}}`.
8. Run **List Tasks**, **Get Task by ID**, **Update Task**, and **Delete Task**.

Collection-level **Bearer Token** authentication automatically attaches `Authorization: Bearer {{access_token}}` to protected requests.

## Running Tests

Tests run completely offline using isolated temporary SQLite databases (never touching your development database).

```bash
pytest -v
```

Test coverage includes:
- User registration, bcrypt password hashing verification, and hidden secret fields
- Duplicate email rejection (case-insensitive)
- Login success, wrong password rejection, unknown email rejection, and inactive user rejection
- JWT signature verification, algorithm enforcement (`none` rejected), claim/type validation, and expiration rejection
- Missing/placeholder/weak `JWT_SECRET_KEY` fail-fast validation
- Password redaction in `422` validation error responses
- Unauthorized access protection across all task endpoints
- Task create (full & defaults), list (filtering, pagination, `X-Total-Count`), get, update, delete
- Cross-user ownership isolation (reading, updating, or deleting another user's task returns `404`)
- Invalid request payloads and SQLite foreign-key cascade deletion
- Health check, security headers, Swagger `/docs`, and OpenAPI `BearerAuth` schema

## Publishing to GitHub

```bash
git init
git add .
git status   # Confirm .env and *.db are NOT listed
git commit -m "Initial commit: Secure Task Management API"
git branch -M main
git remote add origin https://github.com/<your-username>/secure-task-api.git
git push -u origin main
```
