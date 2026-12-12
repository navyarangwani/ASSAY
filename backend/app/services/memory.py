"""Controlled reviewer-feedback memory: scoped, expiring operational lessons (Part 18)."""

from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.config.permissions import has_permission
from backend.app.models.app_models import Control, Finding, Review, ReviewerLesson
from backend.app.schemas.enums import LessonStatus, Role


@dataclass(frozen=True)
class LessonRetrievalResult:
    applicable_lessons: list[ReviewerLesson] = field(default_factory=list)
    context_only_lessons: list[ReviewerLesson] = field(default_factory=list)


def propose_lesson(
    db: Session,
    *,
    workspace_id: str,
    control_id: str,
    policy_version: int,
    pattern: dict[str, Any],
    required_conditions: list[str],
    source_review_id: str,
    valid_from: datetime,
    valid_until: datetime,
) -> ReviewerLesson:
    """Create a PROPOSED lesson linked to a verified workspace review."""
    if not pattern or not required_conditions:
        raise ValueError("Lesson requires explicit pattern predicates and required_conditions.")
    if valid_until <= valid_from:
        raise ValueError("valid_until must be strictly after valid_from.")

    review = db.get(Review, source_review_id)
    if review is None:
        raise ValueError(f"Source review {source_review_id} not found.")
    finding = db.get(Finding, review.finding_id)
    if finding is None or finding.workspace_id != workspace_id:
        raise ValueError("Source review does not belong to workspace.")

    resolved_ctrl_id = control_id
    if db.get(Control, control_id) is None:
        matched_ctrl = (
            db.execute(
                select(Control).where(
                    Control.workspace_id == workspace_id,
                    Control.id.like(f"%:{control_id}"),
                )
            )
            .scalars()
            .first()
        )
        if matched_ctrl is not None:
            resolved_ctrl_id = matched_ctrl.id

    lesson = ReviewerLesson(
        workspace_id=workspace_id,
        control_id=resolved_ctrl_id,
        policy_version=policy_version,
        pattern=pattern,
        required_conditions=required_conditions,
        source_review_id=source_review_id,
        valid_from=valid_from,
        valid_until=valid_until,
        status=LessonStatus.PROPOSED.value,
    )
    db.add(lesson)
    db.commit()
    db.refresh(lesson)
    return lesson


def approve_lesson(
    db: Session,
    *,
    workspace_id: str,
    lesson_id: str,
    actor_id: str,
    actor_role: Role,
) -> ReviewerLesson:
    """Approve a PROPOSED lesson for active scoped matching (Checkpoint H7)."""
    if not has_permission(actor_role, "lesson:approve"):
        raise PermissionError(f"Role {actor_role.value} cannot approve lessons.")
    lesson = db.get(ReviewerLesson, lesson_id)
    if lesson is None or lesson.workspace_id != workspace_id:
        raise ValueError("Lesson not found.")
    if lesson.status != LessonStatus.PROPOSED.value:
        raise ValueError(f"Lesson {lesson_id} is {lesson.status}, expected PROPOSED.")

    lesson.status = LessonStatus.ACTIVE.value
    lesson.approved_by = actor_id
    db.commit()
    db.refresh(lesson)
    return lesson


def revoke_lesson(
    db: Session,
    *,
    workspace_id: str,
    lesson_id: str,
    actor_role: Role,
) -> ReviewerLesson:
    """Revoke an active or proposed lesson immediately."""
    if not has_permission(actor_role, "lesson:revoke"):
        raise PermissionError(f"Role {actor_role.value} cannot revoke lessons.")
    lesson = db.get(ReviewerLesson, lesson_id)
    if lesson is None or lesson.workspace_id != workspace_id:
        raise ValueError("Lesson not found.")

    lesson.status = LessonStatus.REVOKED.value
    db.commit()
    db.refresh(lesson)
    return lesson


def mark_lessons_for_revalidation(
    db: Session, *, workspace_id: str, control_id: str, current_policy_version: int
) -> int:
    """Invalidate active lessons bound to superseded policy versions."""
    stale = (
        db.execute(
            select(ReviewerLesson).where(
                ReviewerLesson.workspace_id == workspace_id,
                ReviewerLesson.control_id == control_id,
                ReviewerLesson.policy_version < current_policy_version,
                ReviewerLesson.status.in_([LessonStatus.ACTIVE.value, LessonStatus.APPROVED.value]),
            )
        )
        .scalars()
        .all()
    )
    for lesson in stale:
        lesson.status = LessonStatus.REQUIRES_REVALIDATION.value
    db.commit()
    return len(stale)


def _as_utc(dt: datetime) -> datetime:
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)


def retrieve_applicable_lessons(
    db: Session,
    *,
    workspace_id: str,
    control_id: str | list[str],
    policy_version: int,
    entity_context: dict[str, Any],
    as_of: datetime | None = None,
) -> LessonRetrievalResult:
    """Match active, unexpired lessons against pattern, conditions, and evidence."""
    now = _as_utc(as_of or datetime.now(UTC))
    ctrl_ids = [control_id] if isinstance(control_id, str) else list(control_id)
    candidates = (
        db.execute(
            select(ReviewerLesson).where(
                ReviewerLesson.workspace_id == workspace_id,
                ReviewerLesson.control_id.in_(ctrl_ids),
                ReviewerLesson.policy_version == policy_version,
                ReviewerLesson.status.in_([LessonStatus.ACTIVE.value, LessonStatus.APPROVED.value]),
            )
        )
        .scalars()
        .all()
    )

    applicable: list[ReviewerLesson] = []
    context_only: list[ReviewerLesson] = []
    verified_conditions = set(entity_context.get("verified_conditions", []))
    evidence_ids = entity_context.get("supporting_evidence_ids", [])

    for lesson in candidates:
        if not (_as_utc(lesson.valid_from) <= now <= _as_utc(lesson.valid_until)):
            continue
        pattern_match = all(entity_context.get(k) == v for k, v in lesson.pattern.items())
        if not pattern_match:
            continue
        conditions_met = all(cond in verified_conditions for cond in lesson.required_conditions)
        if conditions_met and bool(evidence_ids):
            applicable.append(lesson)
        else:
            context_only.append(lesson)

    return LessonRetrievalResult(applicable_lessons=applicable, context_only_lessons=context_only)
