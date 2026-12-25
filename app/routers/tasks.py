"""Authenticated CRUD endpoints for managing user-owned tasks."""

from __future__ import annotations

import logging

from fastapi import APIRouter, HTTPException, Path, Query, Response, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.dependencies import CurrentUser, DBSession
from app.models import Task, TaskPriority, TaskStatus
from app.schemas import (
    MessageResponse,
    TaskCreateRequest,
    TaskResponse,
    TaskUpdateRequest,
)

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/tasks", tags=["Tasks"])


def _get_owned_task(db: Session, task_id: int, owner_id: int) -> Task:
    """Fetch a task scoped to the authenticated owner or raise 404."""
    task = db.execute(
        select(Task).where(Task.id == task_id, Task.owner_id == owner_id)
    ).scalar_one_or_none()
    if task is None:
        # Return 404 for missing or foreign-owned tasks to avoid disclosing existence.
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Task not found.",
        )
    return task


@router.post(
    "",
    response_model=TaskResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create a new task",
    description="Creates a task owned by the currently authenticated user.",
    responses={
        status.HTTP_201_CREATED: {
            "description": "Task created successfully.",
            "model": TaskResponse,
        },
        status.HTTP_401_UNAUTHORIZED: {
            "description": "Missing, invalid, or expired Bearer token.",
            "model": MessageResponse,
        },
        status.HTTP_422_UNPROCESSABLE_CONTENT: {
            "description": "Invalid task payload.",
        },
    },
)
def create_task(
    payload: TaskCreateRequest,
    current_user: CurrentUser,
    db: DBSession,
) -> Task:
    """Create a task belonging to the authenticated user."""
    task = Task(
        title=payload.title,
        description=payload.description,
        status=payload.status,
        priority=payload.priority,
        due_date=payload.due_date,
        owner_id=current_user.id,
    )
    db.add(task)
    db.commit()
    db.refresh(task)
    logger.info("Created task id=%s for user id=%s", task.id, current_user.id)
    return task


@router.get(
    "",
    response_model=list[TaskResponse],
    status_code=status.HTTP_200_OK,
    summary="List current user's tasks",
    description=(
        "Returns tasks owned exclusively by the authenticated user. "
        "Supports filtering by status and priority as well as offset pagination. "
        "The total matching count is returned in the `X-Total-Count` response header."
    ),
    responses={
        status.HTTP_200_OK: {
            "description": "List of tasks belonging to the authenticated user.",
            "model": list[TaskResponse],
        },
        status.HTTP_401_UNAUTHORIZED: {
            "description": "Missing, invalid, or expired Bearer token.",
            "model": MessageResponse,
        },
    },
)
def list_tasks(
    response: Response,
    current_user: CurrentUser,
    db: DBSession,
    task_status: TaskStatus | None = Query(
        default=None,
        alias="status",
        description="Filter tasks by status.",
    ),
    priority: TaskPriority | None = Query(
        default=None,
        description="Filter tasks by priority.",
    ),
    skip: int = Query(default=0, ge=0, description="Number of records to skip."),
    limit: int = Query(
        default=50,
        ge=1,
        le=100,
        description="Maximum number of records to return (1-100).",
    ),
) -> list[Task]:
    """List tasks belonging strictly to the authenticated user."""
    filters = [Task.owner_id == current_user.id]
    if task_status is not None:
        filters.append(Task.status == task_status)
    if priority is not None:
        filters.append(Task.priority == priority)

    total = db.execute(select(func.count(Task.id)).where(*filters)).scalar_one()
    response.headers["X-Total-Count"] = str(total)

    tasks = (
        db.execute(
            select(Task)
            .where(*filters)
            .order_by(Task.created_at.desc(), Task.id.desc())
            .offset(skip)
            .limit(limit)
        )
        .scalars()
        .all()
    )
    return list(tasks)


@router.get(
    "/{task_id}",
    response_model=TaskResponse,
    status_code=status.HTTP_200_OK,
    summary="Get a single task",
    description="Retrieves a single task owned by the authenticated user.",
    responses={
        status.HTTP_200_OK: {
            "description": "Task retrieved successfully.",
            "model": TaskResponse,
        },
        status.HTTP_401_UNAUTHORIZED: {
            "description": "Missing, invalid, or expired Bearer token.",
            "model": MessageResponse,
        },
        status.HTTP_404_NOT_FOUND: {
            "description": "Task not found or not owned by the authenticated user.",
            "model": MessageResponse,
            "content": {
                "application/json": {"example": {"detail": "Task not found."}}
            },
        },
    },
)
def get_task(
    current_user: CurrentUser,
    db: DBSession,
    task_id: int = Path(..., ge=1, description="Positive integer task identifier."),
) -> Task:
    """Return one task if it belongs to the authenticated user."""
    return _get_owned_task(db, task_id, current_user.id)


@router.put(
    "/{task_id}",
    response_model=TaskResponse,
    status_code=status.HTTP_200_OK,
    summary="Update a task",
    description=(
        "Updates one or more fields of a task owned by the authenticated user. "
        "At least one valid field must be supplied."
    ),
    responses={
        status.HTTP_200_OK: {
            "description": "Task updated successfully.",
            "model": TaskResponse,
        },
        status.HTTP_401_UNAUTHORIZED: {
            "description": "Missing, invalid, or expired Bearer token.",
            "model": MessageResponse,
        },
        status.HTTP_404_NOT_FOUND: {
            "description": "Task not found or not owned by the authenticated user.",
            "model": MessageResponse,
            "content": {
                "application/json": {"example": {"detail": "Task not found."}}
            },
        },
        status.HTTP_422_UNPROCESSABLE_CONTENT: {
            "description": "Invalid update payload or no fields provided.",
        },
    },
)
def update_task(
    payload: TaskUpdateRequest,
    current_user: CurrentUser,
    db: DBSession,
    task_id: int = Path(..., ge=1, description="Positive integer task identifier."),
) -> Task:
    """Update fields on a task belonging to the authenticated user."""
    task = _get_owned_task(db, task_id, current_user.id)
    update_data = payload.model_dump(exclude_unset=True)
    for field_name, field_value in update_data.items():
        setattr(task, field_name, field_value)

    db.commit()
    db.refresh(task)
    logger.info("Updated task id=%s for user id=%s", task.id, current_user.id)
    return task


@router.delete(
    "/{task_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Delete a task",
    description="Permanently deletes a task owned by the authenticated user.",
    responses={
        status.HTTP_204_NO_CONTENT: {
            "description": "Task deleted successfully.",
        },
        status.HTTP_401_UNAUTHORIZED: {
            "description": "Missing, invalid, or expired Bearer token.",
            "model": MessageResponse,
        },
        status.HTTP_404_NOT_FOUND: {
            "description": "Task not found or not owned by the authenticated user.",
            "model": MessageResponse,
            "content": {
                "application/json": {"example": {"detail": "Task not found."}}
            },
        },
    },
)
def delete_task(
    current_user: CurrentUser,
    db: DBSession,
    task_id: int = Path(..., ge=1, description="Positive integer task identifier."),
) -> Response:
    """Delete a task belonging to the authenticated user."""
    task = _get_owned_task(db, task_id, current_user.id)
    db.delete(task)
    db.commit()
    logger.info("Deleted task id=%s for user id=%s", task_id, current_user.id)
    return Response(status_code=status.HTTP_204_NO_CONTENT)
