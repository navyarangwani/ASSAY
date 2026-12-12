"""Async audit run management, control states, pause/resume/cancel, and SSE stream endpoints."""

import json
from typing import Annotated, Any

from fastapi import APIRouter, BackgroundTasks, Header, HTTPException, Query, status
from fastapi.responses import StreamingResponse
from pydantic import BaseModel
from sqlalchemy import select

from backend.app.api.deps import ActorDep, DbDep, require_permission
from backend.app.db.session import AppSessionLocal
from backend.app.models.app_models import AuditRun, ControlRun, WorkflowEvent
from backend.app.orchestration.checkpoints import emit_workflow_event
from backend.app.orchestration.graph import run_audit_graph
from backend.app.schemas.enums import RunStatus

router = APIRouter(tags=["runs"])


class CreateRunRequest(BaseModel):
    policy_version_id: str
    dataset_snapshot_id: str
    idempotency_key: str
    budget_profile: str = "DEMO"


def _run_background_job(run_id: str) -> None:
    with AppSessionLocal() as db:
        run_audit_graph(db, run_id=run_id)


@router.post("/runs", status_code=status.HTTP_202_ACCEPTED)
def create_audit_run(
    db: DbDep,
    ctx: ActorDep,
    body: CreateRunRequest,
    background_tasks: BackgroundTasks,
) -> dict[str, Any]:
    require_permission(ctx, "run:create")
    existing = db.execute(
        select(AuditRun).where(
            AuditRun.workspace_id == ctx.workspace_id,
            AuditRun.idempotency_key == body.idempotency_key,
        )
    ).scalar_one_or_none()
    if existing is not None:
        return {"run_id": existing.id, "status": existing.status, "idempotent_replay": True}

    run_obj = AuditRun(
        workspace_id=ctx.workspace_id,
        policy_version_id=body.policy_version_id,
        dataset_snapshot_id=body.dataset_snapshot_id,
        idempotency_key=body.idempotency_key,
        status=RunStatus.CREATED.value,
        budget_profile=body.budget_profile,
        budget_used={},
    )
    db.add(run_obj)
    db.flush()
    emit_workflow_event(db, audit_run_id=run_obj.id, event_type="RUN_CREATED")
    db.commit()

    background_tasks.add_task(_run_background_job, run_obj.id)
    return {"run_id": run_obj.id, "status": run_obj.status, "idempotent_replay": False}


def _get_scoped_run(db: DbDep, workspace_id: str, run_id: str) -> AuditRun:
    run_obj = db.get(AuditRun, run_id)
    if run_obj is None or run_obj.workspace_id != workspace_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Audit run not found.")
    return run_obj


@router.get("/runs")
def list_runs(
    db: DbDep,
    ctx: ActorDep,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
) -> list[dict[str, Any]]:
    rows = (
        db.execute(
            select(AuditRun)
            .where(AuditRun.workspace_id == ctx.workspace_id)
            .order_by(AuditRun.created_at.desc())
            .limit(limit)
        )
        .scalars()
        .all()
    )
    return [{"id": r.id, "status": r.status, "budget_used": r.budget_used} for r in rows]


@router.get("/runs/{run_id}")
def get_run_status(db: DbDep, ctx: ActorDep, run_id: str) -> dict[str, Any]:
    r = _get_scoped_run(db, ctx.workspace_id, run_id)
    return {
        "id": r.id,
        "policy_version_id": r.policy_version_id,
        "dataset_snapshot_id": r.dataset_snapshot_id,
        "status": r.status,
        "budget_profile": r.budget_profile,
        "budget_used": r.budget_used,
    }


@router.get("/runs/{run_id}/controls")
def get_run_controls(db: DbDep, ctx: ActorDep, run_id: str) -> list[dict[str, Any]]:
    _get_scoped_run(db, ctx.workspace_id, run_id)
    rows = db.execute(select(ControlRun).where(ControlRun.audit_run_id == run_id)).scalars().all()
    return [
        {
            "control_run_id": c.id,
            "control_version_id": c.control_version_id,
            "status": c.status,
            "eligible_count": c.eligible_count,
            "counts_summary": c.counts_summary,
        }
        for c in rows
    ]


@router.post("/runs/{run_id}/pause")
def pause_run(db: DbDep, ctx: ActorDep, run_id: str) -> dict[str, str]:
    require_permission(ctx, "run:create")
    r = _get_scoped_run(db, ctx.workspace_id, run_id)
    r.status = RunStatus.PAUSED.value
    emit_workflow_event(
        db, audit_run_id=r.id, event_type="RUN_PAUSED", payload={"actor": ctx.user_id}
    )
    db.commit()
    return {"run_id": r.id, "status": r.status}


@router.post("/runs/{run_id}/resume")
def resume_run(
    db: DbDep, ctx: ActorDep, run_id: str, background_tasks: BackgroundTasks
) -> dict[str, str]:
    require_permission(ctx, "run:create")
    r = _get_scoped_run(db, ctx.workspace_id, run_id)
    r.status = RunStatus.RUNNING.value
    emit_workflow_event(
        db, audit_run_id=r.id, event_type="RUN_RESUMED", payload={"actor": ctx.user_id}
    )
    db.commit()
    background_tasks.add_task(_run_background_job, r.id)
    return {"run_id": r.id, "status": r.status}


@router.post("/runs/{run_id}/cancel")
def cancel_run(db: DbDep, ctx: ActorDep, run_id: str) -> dict[str, str]:
    require_permission(ctx, "run:create")
    r = _get_scoped_run(db, ctx.workspace_id, run_id)
    r.status = RunStatus.FAILED.value
    emit_workflow_event(
        db, audit_run_id=r.id, event_type="RUN_CANCELLED", payload={"actor": ctx.user_id}
    )
    db.commit()
    return {"run_id": r.id, "status": r.status}


@router.get("/runs/{run_id}/events")
def stream_run_events(
    db: DbDep,
    ctx: ActorDep,
    run_id: str,
    last_event_id: Annotated[str | None, Header()] = None,
    from_sequence: Annotated[int, Query(ge=0)] = 0,
) -> StreamingResponse:
    """Replay persisted monotonic workflow events as Server-Sent Events (SSE)."""
    _get_scoped_run(db, ctx.workspace_id, run_id)
    start_seq = max(
        from_sequence, int(last_event_id) if last_event_id and last_event_id.isdigit() else 0
    )
    events = (
        db.execute(
            select(WorkflowEvent)
            .where(WorkflowEvent.audit_run_id == run_id, WorkflowEvent.sequence > start_seq)
            .order_by(WorkflowEvent.sequence.asc())
        )
        .scalars()
        .all()
    )

    def _event_stream() -> Any:
        for ev in events:
            body = json.dumps(
                {
                    "event_type": ev.event_type,
                    "run_id": ev.audit_run_id,
                    "sequence": ev.sequence,
                    "data": ev.payload,
                }
            )
            yield f"id: {ev.sequence}\nevent: {ev.event_type}\ndata: {body}\n\n"

    return StreamingResponse(_event_stream(), media_type="text/event-stream")
