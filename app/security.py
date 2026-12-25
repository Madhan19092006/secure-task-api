"""Security utilities for password hashing, JWT tokens, and secret validation."""

from __future__ import annotations

import os
import threading
from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import uuid4

import bcrypt
import jwt
from dotenv import load_dotenv
from jwt import ExpiredSignatureError, InvalidTokenError

load_dotenv(override=False)

ALLOWED_JWT_ALGORITHMS = frozenset({"HS256", "HS384", "HS512"})
MIN_SECRET_KEY_LENGTH = 32
MAX_PASSWORD_BYTES = 72
BCRYPT_ROUNDS = 12
ACCESS_TOKEN_TYPE = "access"

_dummy_hash_lock = threading.Lock()
_dummy_password_hash: str | None = None


class TokenError(Exception):
    """Raised when a JWT access token is expired or invalid."""

    def __init__(self, message: str, *, expired: bool = False) -> None:
        super().__init__(message)
        self.message = message
        self.expired = expired


def get_jwt_secret() -> str:
    """Read and validate JWT_SECRET_KEY from environment variables."""
    secret = os.getenv("JWT_SECRET_KEY", "").strip()
    if not secret:
        raise RuntimeError(
            "JWT_SECRET_KEY environment variable is not set. "
            "Configure a strong random secret (at least 32 characters) in your environment or .env file."
        )
    if secret.startswith("CHANGE_ME_"):
        raise RuntimeError(
            "JWT_SECRET_KEY is still set to the example placeholder value. "
            "Replace it with a strong random secret before starting the server."
        )
    if len(secret) < MIN_SECRET_KEY_LENGTH:
        raise RuntimeError(
            f"JWT_SECRET_KEY must be at least {MIN_SECRET_KEY_LENGTH} characters long."
        )
    return secret


def get_jwt_algorithm() -> str:
    """Read and validate JWT_ALGORITHM against the allowed symmetric HMAC set."""
    algorithm = os.getenv("JWT_ALGORITHM", "HS256").strip().upper()
    if algorithm not in ALLOWED_JWT_ALGORITHMS:
        allowed = ", ".join(sorted(ALLOWED_JWT_ALGORITHMS))
        raise RuntimeError(
            f"Unsupported JWT_ALGORITHM '{algorithm}'. Allowed values: {allowed}."
        )
    return algorithm


def get_access_token_expire_minutes() -> int:
    """Read and validate ACCESS_TOKEN_EXPIRE_MINUTES as a positive integer."""
    raw = os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "30").strip()
    try:
        minutes = int(raw)
    except ValueError as exc:
        raise RuntimeError("ACCESS_TOKEN_EXPIRE_MINUTES must be a positive integer.") from exc
    if minutes <= 0:
        raise RuntimeError("ACCESS_TOKEN_EXPIRE_MINUTES must be greater than zero.")
    return minutes


def validate_security_config() -> None:
    """Fail fast on missing or unsafe security configuration at startup."""
    get_jwt_secret()
    get_jwt_algorithm()
    get_access_token_expire_minutes()


def hash_password(password: str) -> str:
    """Hash a plain-text password using bcrypt with a random per-password salt."""
    password_bytes = password.encode("utf-8")
    if len(password_bytes) > MAX_PASSWORD_BYTES:
        raise ValueError(f"Password must not exceed {MAX_PASSWORD_BYTES} bytes in UTF-8.")
    salt = bcrypt.gensalt(rounds=BCRYPT_ROUNDS)
    hashed = bcrypt.hashpw(password_bytes, salt)
    return hashed.decode("utf-8")


def verify_password(plain_password: str, password_hash: str) -> bool:
    """Verify a plain-text password against a stored bcrypt hash."""
    password_bytes = plain_password.encode("utf-8")
    if len(password_bytes) > MAX_PASSWORD_BYTES:
        return False
    try:
        return bcrypt.checkpw(password_bytes, password_hash.encode("utf-8"))
    except ValueError:
        return False


def get_dummy_password_hash() -> str:
    """Return a lazily generated bcrypt hash used to mitigate login timing enumeration."""
    global _dummy_password_hash
    if _dummy_password_hash is None:
        with _dummy_hash_lock:
            if _dummy_password_hash is None:
                _dummy_password_hash = hash_password(uuid4().hex)
    return _dummy_password_hash


def create_access_token(
    subject: str,
    expires_delta: timedelta | None = None,
) -> tuple[str, int]:
    """Create a signed JWT access token and return (token, expires_in_seconds)."""
    if not subject or not str(subject).strip():
        raise ValueError("Token subject must be a non-empty string.")

    secret = get_jwt_secret()
    algorithm = get_jwt_algorithm()
    if expires_delta is None:
        expires_delta = timedelta(minutes=get_access_token_expire_minutes())

    now = datetime.now(timezone.utc)
    expire_at = now + expires_delta

    payload: dict[str, Any] = {
        "sub": str(subject),
        "iat": now,
        "nbf": now,
        "exp": expire_at,
        "jti": uuid4().hex,
        "type": ACCESS_TOKEN_TYPE,
    }
    token = jwt.encode(payload, secret, algorithm=algorithm)
    expires_in = max(int(expires_delta.total_seconds()), 0)
    return token, expires_in


def decode_access_token(token: str) -> dict[str, Any]:
    """Validate signature, expiration, and required claims of a JWT access token."""
    secret = get_jwt_secret()
    algorithm = get_jwt_algorithm()

    try:
        payload = jwt.decode(
            token,
            secret,
            algorithms=[algorithm],
            options={"require": ["sub", "exp", "iat", "nbf"]},
        )
    except ExpiredSignatureError as exc:
        raise TokenError("Token has expired.", expired=True) from exc
    except InvalidTokenError as exc:
        raise TokenError("Invalid authentication token.", expired=False) from exc

    if payload.get("type") != ACCESS_TOKEN_TYPE:
        raise TokenError("Invalid authentication token.", expired=False)

    subject = payload.get("sub")
    if not isinstance(subject, str) or not subject.strip():
        raise TokenError("Invalid authentication token.", expired=False)

    return payload
