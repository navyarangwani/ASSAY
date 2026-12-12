"""Unified human-in-the-loop review queue and controlled reviewer-lesson endpoints."""

from datetime import datetime
from typing import Any

from fastapi import APIRouter, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy import select

from backend.app.api.deps import ActorDep, DbDep, require_permission
from backend.app.models.app_models import (
    Control,
    ControlVersion,
    Finding,
    Interpretation,
    ReviewerLesson,
)
from backend.app.schemas.enums import FindingLifecycleStatus, LessonStatus
from backend.app.services.memory import (
    approve_lesson,
    expire_lesson,
    propose_lesson,
    reject_lesson,
    revoke_lesson,
)

router = APIRouter(tags=["reviews"])


class ProposeLessonRequest(BaseModel):
    control_id: str
    policy_version: int = Field(ge=1)
    pattern: dict[str, Any]
    required_conditions: list[str]
    source_review_id: str
    valid_from: datetime
    valid_until: datetime


@router.get("/reviews/pending")
def list_pending_reviews(db: DbDep, ctx: ActorDep) -> dict[str, list[dict[str, Any]]]:
    """Return workspace-scoped pending H1 clarifications, H5/H6 findings, and H7 lessons."""
    require_permission(ctx, "run:read")
    clarifications = (
        db.execute(
            select(Interpretation)
            .join(ControlVersion, ControlVersion.id == Interpretation.control_version_id)
            .join(Control, Control.id == ControlVersion.control_id)
            .where(Control.workspace_id == ctx.workspace_id, Interpretation.status == "PENDING")
        )
        .scalars()
        .all()
    )
    findings = (
        db.execute(
            select(Finding).where(
                Finding.workspace_id == ctx.workspace_id,
                Finding.lifecycle_status.in_(
                    [
                        FindingLifecycleStatus.AWAITING_REVIEW.value,
                        FindingLifecycleStatus.UNCERTAIN.value,
                    ]
                ),
            )
        )
        .scalars()
        .all()
    )
    lessons = (
        db.execute(
            select(ReviewerLesson).where(
                ReviewerLesson.workspace_id == ctx.workspace_id,
                ReviewerLesson.status == LessonStatus.PROPOSED.value,
            )
        )
        .scalars()
        .all()
    )
    return {
        "clarifications": [
            {"id": c.id, "ambiguity_type": c.ambiguity_type, "question": c.question}
            for c in clarifications
        ],
        "findings": [
            {
                "id": f.id,
                "lifecycle_status": f.lifecycle_status,
                "version": f.version,
                "summary": f.summary,
            }
            for f in findings
        ],
        "lessons": [
            {"id": ls.id, "control_id": ls.control_id, "pattern": ls.pattern} for ls in lessons
        ],
    }


@router.get("/lessons")
def list_lessons(db: DbDep, ctx: ActorDep) -> list[dict[str, Any]]:
    require_permission(ctx, "run:read")
    rows = (
        db.execute(select(ReviewerLesson).where(ReviewerLesson.workspace_id == ctx.workspace_id))
        .scalars()
        .all()
    )
    return [
        {
            "id": ls.id,
            "control_id": ls.control_id,
            "policy_version": ls.policy_version,
            "pattern": ls.pattern,
            "required_conditions": ls.required_conditions,
            "status": ls.status,
            "valid_from": ls.valid_from.isoformat(),
            "valid_until": ls.valid_until.isoformat(),
        }
        for ls in rows
    ]


@router.post("/lessons", status_code=status.HTTP_201_CREATED)
def create_lesson(db: DbDep, ctx: ActorDep, body: ProposeLessonRequest) -> dict[str, Any]:
    require_permission(ctx, "lesson:propose")
    try:
        lesson = propose_lesson(
            db,
            workspace_id=ctx.workspace_id,
            control_id=body.control_id,
            policy_version=body.policy_version,
            pattern=body.pattern,
            required_conditions=body.required_conditions,
            source_review_id=body.source_review_id,
            valid_from=body.valid_from,
            valid_until=body.valid_until,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    return {"lesson_id": lesson.id, "status": lesson.status}


@router.post("/lessons/{lesson_id}/approve")
def approve_reviewer_lesson(db: DbDep, ctx: ActorDep, lesson_id: str) -> dict[str, Any]:
    require_permission(ctx, "lesson:approve")
    try:
        lesson = approve_lesson(
            db,
            workspace_id=ctx.workspace_id,
            lesson_id=lesson_id,
            actor_id=ctx.user_id,
            actor_role=ctx.role,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    return {"lesson_id": lesson.id, "status": lesson.status, "approved_by": lesson.approved_by}


@router.post("/lessons/{lesson_id}/revoke")
def revoke_reviewer_lesson(db: DbDep, ctx: ActorDep, lesson_id: str) -> dict[str, Any]:
    require_permission(ctx, "lesson:revoke")
    try:
        lesson = revoke_lesson(
            db,
            workspace_id=ctx.workspace_id,
            lesson_id=lesson_id,
            actor_role=ctx.role,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    return {"lesson_id": lesson.id, "status": lesson.status}


@router.post("/lessons/{lesson_id}/reject")
def reject_reviewer_lesson(db: DbDep, ctx: ActorDep, lesson_id: str) -> dict[str, Any]:
    require_permission(ctx, "lesson:approve")
    try:
        lesson = reject_lesson(
            db,
            workspace_id=ctx.workspace_id,
            lesson_id=lesson_id,
            actor_role=ctx.role,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    return {"lesson_id": lesson.id, "status": lesson.status}


@router.post("/lessons/{lesson_id}/expire")
def expire_reviewer_lesson(db: DbDep, ctx: ActorDep, lesson_id: str) -> dict[str, Any]:
    require_permission(ctx, "lesson:revoke")
    try:
        lesson = expire_lesson(
            db,
            workspace_id=ctx.workspace_id,
            lesson_id=lesson_id,
            actor_role=ctx.role,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    return {"lesson_id": lesson.id, "status": lesson.status}
