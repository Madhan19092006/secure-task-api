"""Authentication endpoints: register, login, and current user profile."""

from __future__ import annotations

import logging

from fastapi import APIRouter, HTTPException, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from app.dependencies import CurrentUser, DBSession
from app.models import User
from app.schemas import (
    MessageResponse,
    TokenResponse,
    UserLoginRequest,
    UserRegisterRequest,
    UserResponse,
)
from app.security import (
    create_access_token,
    get_dummy_password_hash,
    hash_password,
    verify_password,
)

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/auth", tags=["Authentication"])


@router.post(
    "/register",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register a new user",
    description=(
        "Creates a new user account with a validated email and a bcrypt-hashed password. "
        "Plain-text passwords are never stored or returned."
    ),
    responses={
        status.HTTP_201_CREATED: {
            "description": "User account created successfully.",
            "model": UserResponse,
        },
        status.HTTP_409_CONFLICT: {
            "description": "An account with this email already exists.",
            "model": MessageResponse,
            "content": {
                "application/json": {
                    "example": {"detail": "An account with this email already exists."}
                }
            },
        },
        status.HTTP_422_UNPROCESSABLE_CONTENT: {
            "description": "Request validation failed (invalid email, weak password, missing fields).",
        },
    },
)
def register_user(payload: UserRegisterRequest, db: DBSession) -> User:
    """Register a new user with a unique email and bcrypt password hash."""
    existing = db.execute(select(User.id).where(User.email == payload.email)).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email already exists.",
        )

    user = User(
        full_name=payload.full_name,
        email=payload.email,
        password_hash=hash_password(payload.password),
    )
    db.add(user)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email already exists.",
        ) from exc

    db.refresh(user)
    logger.info("Registered new user account id=%s", user.id)
    return user


@router.post(
    "/login",
    response_model=TokenResponse,
    status_code=status.HTTP_200_OK,
    summary="Authenticate user and issue JWT",
    description=(
        "Validates email and password against the stored bcrypt hash and returns a signed "
        "JWT bearer access token with an expiration timestamp."
    ),
    responses={
        status.HTTP_200_OK: {
            "description": "Authentication succeeded; returns JWT access token.",
            "model": TokenResponse,
        },
        status.HTTP_401_UNAUTHORIZED: {
            "description": "Invalid email or password.",
            "model": MessageResponse,
            "content": {
                "application/json": {
                    "example": {"detail": "Invalid email or password."}
                }
            },
        },
        status.HTTP_403_FORBIDDEN: {
            "description": "User account is inactive.",
            "model": MessageResponse,
            "content": {
                "application/json": {
                    "example": {"detail": "User account is inactive."}
                }
            },
        },
    },
)
def login_user(payload: UserLoginRequest, db: DBSession) -> TokenResponse:
    """Authenticate credentials and issue a signed JWT access token."""
    user = db.execute(select(User).where(User.email == payload.email)).scalar_one_or_none()
    if user is None:
        # Execute a constant-cost bcrypt check to reduce user-enumeration timing differences.
        verify_password(payload.password, get_dummy_password_hash())
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if not verify_password(payload.password, user.password_hash):
        logger.warning("Failed login attempt for user id=%s", user.id)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is inactive.",
        )

    access_token, expires_in = create_access_token(subject=str(user.id))
    logger.info("Issued access token for user id=%s", user.id)
    return TokenResponse(
        access_token=access_token,
        token_type="bearer",
        expires_in=expires_in,
        user=UserResponse.model_validate(user),
    )


@router.get(
    "/me",
    response_model=UserResponse,
    status_code=status.HTTP_200_OK,
    summary="Get current authenticated user",
    description="Returns the profile of the currently authenticated user based on the Bearer JWT.",
    responses={
        status.HTTP_200_OK: {
            "description": "Current user profile.",
            "model": UserResponse,
        },
        status.HTTP_401_UNAUTHORIZED: {
            "description": "Missing, invalid, or expired Bearer token.",
            "model": MessageResponse,
            "content": {
                "application/json": {
                    "example": {"detail": "Authentication required."}
                }
            },
        },
    },
)
def get_me(current_user: CurrentUser) -> User:
    """Return the authenticated user's profile."""
    return current_user
