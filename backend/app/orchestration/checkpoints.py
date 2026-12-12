"""Idempotency keys, crash-recovery lookups, and monotonic workflow event persistence."""

from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from backend.app.models.app_models import AuditRun, ExecutionAttempt, WorkflowEvent


def make_idempotency_key(
    run_id: str,
    control_id: str,
    control_version: int,
    test_attempt: int,
    stage: str = "execute",
) -> str:
    """Stable deterministic idempotency key per run, control, version, and attempt."""
    return f"{run_id}:{control_id}:{control_version}:{test_attempt}:{stage}"


def find_committed_attempt(db: Session, idempotency_key: str) -> ExecutionAttempt | None:
    """Return an existing committed ExecutionAttempt to prevent duplicate execution on restart."""
    return db.execute(
        select(ExecutionAttempt).where(ExecutionAttempt.idempotency_key == idempotency_key)
    ).scalar_one_or_none()


def find_latest_succeeded_attempt(db: Session, control_run_id: str) -> ExecutionAttempt | None:
    """Return latest succeeded ExecutionAttempt for a ControlRun regardless of attempt_number."""
    return (
        db.execute(
            select(ExecutionAttempt)
            .where(
                ExecutionAttempt.control_run_id == control_run_id,
                ExecutionAttempt.succeeded.is_(True),
            )
            .order_by(ExecutionAttempt.attempt_number.desc())
        )
        .scalars()
        .first()
    )


def emit_workflow_event(
    db: Session,
    *,
    audit_run_id: str,
    event_type: str,
    payload: dict[str, Any] | None = None,
) -> WorkflowEvent:
    """Persist a monotonically sequenced workflow event serialized per AuditRun."""
    if db.bind is not None and db.bind.dialect.name == "postgresql":
        db.execute(
            select(AuditRun.id).where(AuditRun.id == audit_run_id).with_for_update()
        ).scalar_one_or_none()
    max_seq = db.execute(
        select(func.coalesce(func.max(WorkflowEvent.sequence), 0)).where(
            WorkflowEvent.audit_run_id == audit_run_id
        )
    ).scalar_one()
    ev = WorkflowEvent(
        audit_run_id=audit_run_id,
        sequence=int(max_seq) + 1,
        event_type=event_type,
        payload=payload or {},
    )
    db.add(ev)
    db.flush()
    return ev
