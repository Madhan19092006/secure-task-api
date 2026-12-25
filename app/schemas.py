"""Pydantic v2 request and response schemas with strict validation."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator, model_validator

from app.models import TaskPriority, TaskStatus
from app.security import MAX_PASSWORD_BYTES


def _normalize_non_blank(value: str, field_label: str) -> str:
    cleaned = value.strip()
    if not cleaned:
        raise ValueError(f"{field_label} cannot be blank or whitespace only.")
    return cleaned


class UserRegisterRequest(BaseModel):
    """Schema for registering a new user account."""

    full_name: str = Field(
        ...,
        min_length=2,
        max_length=100,
        description="User's full name (2-100 characters).",
    )
    email: EmailStr = Field(
        ...,
        max_length=255,
        description="Valid, unique email address.",
    )
    password: str = Field(
        ...,
        min_length=8,
        max_length=MAX_PASSWORD_BYTES,
        description="Strong password (8-72 characters, at least one letter and one digit).",
    )

    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "example": {
                "full_name": "Alex Morgan",
                "email": "alex.morgan@example.com",
                "password": "StrongPassword123",
            }
        },
    )

    @field_validator("full_name")
    @classmethod
    def validate_full_name(cls, value: str) -> str:
        cleaned = _normalize_non_blank(value, "Full name")
        if len(cleaned) < 2:
            raise ValueError("Full name must be at least 2 characters long.")
        return cleaned

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: EmailStr) -> str:
        return str(value).strip().lower()

    @field_validator("password")
    @classmethod
    def validate_password(cls, value: str) -> str:
        if len(value.encode("utf-8")) > MAX_PASSWORD_BYTES:
            raise ValueError(f"Password must not exceed {MAX_PASSWORD_BYTES} UTF-8 bytes.")
        if not any(ch.isalpha() for ch in value):
            raise ValueError("Password must contain at least one letter.")
        if not any(ch.isdigit() for ch in value):
            raise ValueError("Password must contain at least one digit.")
        return value


class UserLoginRequest(BaseModel):
    """Schema for user login credentials."""

    email: EmailStr = Field(..., max_length=255, description="Registered email address.")
    password: str = Field(..., min_length=1, max_length=MAX_PASSWORD_BYTES, description="Account password.")

    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "example": {
                "email": "alex.morgan@example.com",
                "password": "StrongPassword123",
            }
        },
    )

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: EmailStr) -> str:
        return str(value).strip().lower()


class UserResponse(BaseModel):
    """Public representation of a user. Never exposes passwords or password hashes."""

    id: int = Field(..., description="Unique user identifier.")
    full_name: str = Field(..., description="User's full name.")
    email: EmailStr = Field(..., description="User's email address.")
    is_active: bool = Field(..., description="Whether the account is active.")
    created_at: datetime = Field(..., description="Account creation timestamp (UTC).")

    model_config = ConfigDict(
        from_attributes=True,
        json_schema_extra={
            "example": {
                "id": 1,
                "full_name": "Alex Morgan",
                "email": "alex.morgan@example.com",
                "is_active": True,
                "created_at": "2026-12-25T17:30:00Z",
            }
        },
    )


class TokenResponse(BaseModel):
    """JWT access token response returned after successful login."""

    access_token: str = Field(..., description="Signed JWT bearer access token.")
    token_type: Literal["bearer"] = Field(default="bearer", description="Authentication scheme.")
    expires_in: int = Field(..., description="Token lifetime in seconds.")
    user: UserResponse = Field(..., description="Authenticated user profile.")

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "access_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...",
                "token_type": "bearer",
                "expires_in": 1800,
                "user": {
                    "id": 1,
                    "full_name": "Alex Morgan",
                    "email": "alex.morgan@example.com",
                    "is_active": True,
                    "created_at": "2026-12-25T17:30:00Z",
                },
            }
        }
    )


class TaskCreateRequest(BaseModel):
    """Schema for creating a new task."""

    title: str = Field(
        ...,
        min_length=1,
        max_length=120,
        description="Concise task title (1-120 characters).",
    )
    description: str | None = Field(
        default=None,
        max_length=2000,
        description="Optional detailed description (up to 2000 characters).",
    )
    status: TaskStatus = Field(
        default=TaskStatus.PENDING,
        description="Task status: pending, in_progress, or completed.",
    )
    priority: TaskPriority = Field(
        default=TaskPriority.MEDIUM,
        description="Task priority: low, medium, or high.",
    )
    due_date: datetime | None = Field(
        default=None,
        description="Optional ISO-8601 due date timestamp.",
    )

    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "example": {
                "title": "Review API security checklist",
                "description": "Verify JWT expiration, bcrypt rounds, and ownership checks.",
                "status": "pending",
                "priority": "high",
                "due_date": "2026-12-31T18:00:00Z",
            }
        },
    )

    @field_validator("title")
    @classmethod
    def validate_title(cls, value: str) -> str:
        return _normalize_non_blank(value, "Task title")

    @field_validator("description")
    @classmethod
    def clean_description(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        return cleaned if cleaned else None


class TaskUpdateRequest(BaseModel):
    """Schema for updating an existing task."""

    title: str | None = Field(
        default=None,
        min_length=1,
        max_length=120,
        description="Updated task title (1-120 characters).",
    )
    description: str | None = Field(
        default=None,
        max_length=2000,
        description="Updated task description (up to 2000 characters).",
    )
    status: TaskStatus | None = Field(
        default=None,
        description="Updated status: pending, in_progress, or completed.",
    )
    priority: TaskPriority | None = Field(
        default=None,
        description="Updated priority: low, medium, or high.",
    )
    due_date: datetime | None = Field(
        default=None,
        description="Updated ISO-8601 due date timestamp.",
    )

    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "example": {
                "title": "Finalize API security checklist",
                "status": "in_progress",
                "priority": "high",
            }
        },
    )

    @field_validator("title")
    @classmethod
    def validate_title(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _normalize_non_blank(value, "Task title")

    @field_validator("description")
    @classmethod
    def clean_description(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        return cleaned if cleaned else None

    @model_validator(mode="after")
    def validate_update_payload(self) -> TaskUpdateRequest:
        if not self.model_fields_set:
            raise ValueError("At least one field must be provided to update a task.")
        for non_nullable_field in ("title", "status", "priority"):
            if non_nullable_field in self.model_fields_set and getattr(self, non_nullable_field) is None:
                raise ValueError(f"Field '{non_nullable_field}' cannot be null.")
        return self


class TaskResponse(BaseModel):
    """Task representation returned by the API."""

    id: int = Field(..., description="Unique task identifier.")
    title: str = Field(..., description="Task title.")
    description: str | None = Field(default=None, description="Optional task description.")
    status: TaskStatus = Field(..., description="Current workflow status.")
    priority: TaskPriority = Field(..., description="Task priority level.")
    due_date: datetime | None = Field(default=None, description="Optional due date timestamp.")
    owner_id: int = Field(..., description="Identifier of the owning user.")
    created_at: datetime = Field(..., description="Creation timestamp (UTC).")
    updated_at: datetime = Field(..., description="Last update timestamp (UTC).")

    model_config = ConfigDict(
        from_attributes=True,
        json_schema_extra={
            "example": {
                "id": 1,
                "title": "Review API security checklist",
                "description": "Verify JWT expiration, bcrypt rounds, and ownership checks.",
                "status": "pending",
                "priority": "high",
                "due_date": "2026-12-31T18:00:00Z",
                "owner_id": 1,
                "created_at": "2026-12-25T17:30:00Z",
                "updated_at": "2026-12-25T17:30:00Z",
            }
        },
    )


class MessageResponse(BaseModel):
    """Standard message or error detail response."""

    detail: str = Field(..., description="Human-readable status or error message.")


class HealthResponse(BaseModel):
    """Service health status response."""

    status: str = Field(..., description="Current service health state.")
    service: str = Field(..., description="Service name.")
    version: str = Field(..., description="API version.")
