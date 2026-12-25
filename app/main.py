"""FastAPI application entry point for the Secure Task Management API."""

from __future__ import annotations

import logging
import os
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from typing import Any

from dotenv import load_dotenv
from fastapi import FastAPI, Request, Response, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app import __version__
from app.database import init_db
from app.routers import auth, tasks
from app.schemas import HealthResponse
from app.security import validate_security_config

load_dotenv(override=False)

APP_NAME = os.getenv("APP_NAME", "Secure Task Management API")
LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO").upper()

logging.basicConfig(
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
)
logger = logging.getLogger(__name__)

OPENAPI_TAGS = [
    {
        "name": "Authentication",
        "description": "User registration, bcrypt-verified login, JWT issuance, and profile retrieval.",
    },
    {
        "name": "Tasks",
        "description": "Authenticated CRUD operations for tasks scoped strictly to the owning user.",
    },
    {
        "name": "Health",
        "description": "Service metadata and readiness checks.",
    },
]

API_DESCRIPTION = """
A production-style REST API for secure task management built with **FastAPI**, **SQLAlchemy**, **SQLite**, **bcrypt**, and **JWT** Bearer authentication.

### Authentication Flow
1. Register a user account via **`POST /auth/register`**.
2. Authenticate via **`POST /auth/login`** to obtain a signed JWT `access_token`.
3. Click **Authorize** at the top of Swagger UI and paste your `access_token` (without the `Bearer ` prefix).
4. Access protected endpoints under **`/auth/me`** and **`/tasks`**.

### Security Highlights
- Salted **bcrypt** password hashing (never stores or returns plain-text passwords or hashes).
- Signed **JWT** tokens with strict algorithm allow-listing and expiration validation.
- Environment-based secrets (refuses to start without a strong `JWT_SECRET_KEY`).
- Strict per-user **ownership checks** on all task records.
- Safe error handling with sensitive-field redaction on validation errors.
"""


def _parse_cors_origins() -> list[str]:
    raw = os.getenv("CORS_ORIGINS", "")
    return [origin.strip() for origin in raw.split(",") if origin.strip() and origin.strip() != "*"]


def _sanitize_validation_errors(errors: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Redact sensitive submitted values (e.g., passwords) from validation responses."""
    sanitized: list[dict[str, Any]] = []
    for err in errors:
        entry = dict(err)
        loc = entry.get("loc", ())
        if any("password" in str(part).lower() for part in loc):
            entry["input"] = "***REDACTED***"
        # Ensure non-JSON-serializable context values (like ValueError instances) are strings.
        if "ctx" in entry and isinstance(entry["ctx"], dict):
            entry["ctx"] = {k: str(v) for k, v in entry["ctx"].items()}
        sanitized.append(entry)
    return sanitized


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Validate security configuration and initialize the database on startup."""
    validate_security_config()
    init_db()
    logger.info("%s v%s started successfully", APP_NAME, __version__)
    yield
    logger.info("%s shutting down", APP_NAME)


app = FastAPI(
    title=APP_NAME,
    version=__version__,
    description=API_DESCRIPTION,
    openapi_tags=OPENAPI_TAGS,
    docs_url="/docs",
    redoc_url="/redoc",
    openapi_url="/openapi.json",
    lifespan=lifespan,
)

cors_origins = _parse_cors_origins()
if cors_origins:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type"],
    )


@app.middleware("http")
async def add_security_headers(
    request: Request,
    call_next: Callable[[Request], Awaitable[Response]],
) -> Response:
    """Attach baseline HTTP security headers to all responses."""
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("Cache-Control", "no-store")
    return response


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(
    _request: Request,
    exc: RequestValidationError,
) -> JSONResponse:
    """Return structured validation errors without echoing sensitive inputs."""
    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        content={"detail": _sanitize_validation_errors(list(exc.errors()))},
    )


@app.exception_handler(Exception)
async def unhandled_exception_handler(_request: Request, exc: Exception) -> JSONResponse:
    """Return a safe generic 500 response without exposing stack traces or internals."""
    logger.error("Unhandled exception (%s)", type(exc).__name__)
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={"detail": "An internal server error occurred."},
    )


app.include_router(auth.router)
app.include_router(tasks.router)


@app.get(
    "/",
    tags=["Health"],
    summary="API service info",
    description="Returns basic service information and links to interactive documentation.",
)
def root() -> dict[str, str]:
    """Return welcome metadata and documentation URLs."""
    return {
        "service": APP_NAME,
        "version": __version__,
        "docs": "/docs",
        "openapi": "/openapi.json",
        "health": "/health",
    }


@app.get(
    "/health",
    response_model=HealthResponse,
    tags=["Health"],
    summary="Health check",
    description="Lightweight liveness probe confirming the API service is running.",
)
def health_check() -> HealthResponse:
    """Return service health status."""
    return HealthResponse(status="ok", service=APP_NAME, version=__version__)
