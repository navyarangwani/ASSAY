"""Async audit run management, durable outbox dispatch, gates, and SSE stream endpoints."""

import hashlib
import json
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Any

from fastapi import APIRouter, Header, HTTPException, Query, status
from fastapi.responses import StreamingResponse
from pydantic import BaseModel
from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError

from backend.app.api.deps import ActorDep, DbDep, require_permission
from backend.app.config.budgets import BUDGET_PROFILES
from backend.app.config.permissions import has_permission
from backend.app.config.settings import get_settings
from backend.app.db.session import AppSessionLocal
from backend.app.models.app_models import (
    AuditRun,
    CheckpointGate,
    ControlRun,
    DatasetSnapshot,
    PolicyVersion,
    RunJob,
    WorkflowEvent,
    Workpaper,
)
from backend.app.orchestration.checkpoints import emit_workflow_event
from backend.app.schemas.enums import RunStatus
from backend.app.worker import enqueue_run_job, process_one_job

router = APIRouter(tags=["runs"])

_PAUSABLE_STATES = {
    RunStatus.CREATED.value,
    RunStatus.INGESTING.value,
    RunStatus.PLANNING.value,
    RunStatus.RUNNING.value,
    RunStatus.AWAITING_HUMAN.value,
    RunStatus.VERIFYING.value,
    RunStatus.REVIEWING.value,
}
_RESUMABLE_STATES = {
    RunStatus.PAUSED.value,
    RunStatus.AWAITING_HUMAN.value,
    RunStatus.PARTIALLY_COMPLETED.value,
    RunStatus.REVIEWING.value,
}
_TERMINAL_STATES = {RunStatus.COMPLETED.value, RunStatus.FAILED.value}


class CreateRunRequest(BaseModel):
    policy_version_id: str
    dataset_snapshot_id: str
    idempotency_key: str
    budget_profile: str = "DEMO"


class GateResolveRequest(BaseModel):
    decision: str = "APPROVED"
    rationale: str = ""


class SignoffRequest(BaseModel):
    rationale: str = "Manager review completed."


def _compute_run_fingerprint(body: CreateRunRequest) -> str:
    payload = json.dumps(
        {
            "policy_version_id": body.policy_version_id,
            "dataset_snapshot_id": body.dataset_snapshot_id,
            "budget_profile": body.budget_profile,
        },
        sort_keys=True,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


@router.post("/runs", status_code=status.HTTP_202_ACCEPTED)
def create_audit_run(
    db: DbDep,
    ctx: ActorDep,
    body: CreateRunRequest,
) -> dict[str, Any]:
    require_permission(ctx, "run:create")
    if body.budget_profile not in BUDGET_PROFILES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="Unsupported budget profile."
        )

    pv = db.get(PolicyVersion, body.policy_version_id)
    if pv is None or pv.workspace_id != ctx.workspace_id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Policy version not found."
        )

    snap = db.get(DatasetSnapshot, body.dataset_snapshot_id)
    if snap is None or snap.workspace_id != ctx.workspace_id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Dataset snapshot not found."
        )

    fingerprint = _compute_run_fingerprint(body)
    existing = db.execute(
        select(AuditRun).where(
            AuditRun.workspace_id == ctx.workspace_id,
            AuditRun.idempotency_key == body.idempotency_key,
        )
    ).scalar_one_or_none()
    if existing is not None:
        if existing.input_fingerprint and existing.input_fingerprint != fingerprint:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="idempotency_key already bound to different run parameters.",
            )
        return {"run_id": existing.id, "status": existing.status, "idempotent_replay": True}

    run_obj = AuditRun(
        workspace_id=ctx.workspace_id,
        policy_version_id=body.policy_version_id,
        dataset_snapshot_id=body.dataset_snapshot_id,
        idempotency_key=body.idempotency_key,
        input_fingerprint=fingerprint,
        status=RunStatus.CREATED.value,
        budget_profile=body.budget_profile,
        budget_used={},
    )
    try:
        db.add(run_obj)
        db.flush()
        enqueue_run_job(db, audit_run_id=run_obj.id, workspace_id=ctx.workspace_id)
        emit_workflow_event(db, audit_run_id=run_obj.id, event_type="RUN_CREATED")
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        race = db.execute(
            select(AuditRun).where(
                AuditRun.workspace_id == ctx.workspace_id,
                AuditRun.idempotency_key == body.idempotency_key,
            )
        ).scalar_one_or_none()
        if race is not None:
            if race.input_fingerprint and race.input_fingerprint != fingerprint:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="idempotency_key already bound to different run parameters.",
                ) from exc
            return {"run_id": race.id, "status": race.status, "idempotent_replay": True}
        raise

    if get_settings().inline_worker_execution:
        process_one_job(AppSessionLocal, worker_id="inline-api-worker", run_id=run_obj.id)
        db.refresh(run_obj)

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
    require_permission(ctx, "run:read")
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
    require_permission(ctx, "run:read")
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
    require_permission(ctx, "run:read")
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


@router.get("/runs/{run_id}/gates")
def list_run_gates(db: DbDep, ctx: ActorDep, run_id: str) -> list[dict[str, Any]]:
    """Return H1-H8 checkpoint gates for the run."""
    require_permission(ctx, "run:read")
    _get_scoped_run(db, ctx.workspace_id, run_id)
    rows = (
        db.execute(
            select(CheckpointGate)
            .where(
                CheckpointGate.audit_run_id == run_id,
                CheckpointGate.workspace_id == ctx.workspace_id,
            )
            .order_by(CheckpointGate.created_at.asc())
        )
        .scalars()
        .all()
    )
    return [
        {
            "id": g.id,
            "gate_code": g.gate_code,
            "target_type": g.target_type,
            "target_id": g.target_id,
            "status": g.status,
            "required": g.required,
            "resolved_by": g.resolved_by,
        }
        for g in rows
    ]


@router.post("/runs/{run_id}/gates/{gate_id}/resolve")
def resolve_run_gate(
    db: DbDep,
    ctx: ActorDep,
    run_id: str,
    gate_id: str,
    body: GateResolveRequest,
) -> dict[str, Any]:
    if not (
        has_permission(ctx.role, "clarification:resolve")
        or has_permission(ctx.role, "workpaper:approve")
        or has_permission(ctx.role, "override:approve")
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Role {ctx.role.value} cannot resolve checkpoint gates.",
        )
    _get_scoped_run(db, ctx.workspace_id, run_id)
    gate = db.get(CheckpointGate, gate_id)
    if gate is None or gate.audit_run_id != run_id or gate.workspace_id != ctx.workspace_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Gate not found.")
    if body.decision not in {"APPROVED", "REJECTED", "WAIVED"}:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="Unsupported gate decision."
        )
    if gate.status != "PENDING":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Gate {gate_id} already resolved ({gate.status}).",
        )
    gate.status = body.decision
    gate.resolved_by = ctx.user_id
    gate.resolved_at = datetime.now(UTC)
    emit_workflow_event(
        db,
        audit_run_id=run_id,
        event_type="GATE_RESOLVED",
        payload={
            "gate_id": gate.id,
            "gate_code": gate.gate_code,
            "decision": body.decision,
            "actor": ctx.user_id,
            "rationale": body.rationale,
        },
    )
    db.commit()
    return {"gate_id": gate.id, "gate_code": gate.gate_code, "status": gate.status}


@router.post("/runs/{run_id}/signoff")
def signoff_audit_run(
    db: DbDep,
    ctx: ActorDep,
    run_id: str,
    body: SignoffRequest,
) -> dict[str, Any]:
    """Checkpoint H8: Manager sign-off completing audit run after mandatory gates clear."""
    require_permission(ctx, "workpaper:approve")
    r = _get_scoped_run(db, ctx.workspace_id, run_id)
    if r.status in _TERMINAL_STATES:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Cannot sign off run in terminal state {r.status}.",
        )

    pending_blocking = (
        db.execute(
            select(CheckpointGate).where(
                CheckpointGate.audit_run_id == run_id,
                CheckpointGate.workspace_id == ctx.workspace_id,
                CheckpointGate.required.is_(True),
                CheckpointGate.gate_code != "H8",
                CheckpointGate.status.in_(["PENDING", "ESCALATED"]),
            )
        )
        .scalars()
        .all()
    )
    if pending_blocking:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                f"{len(pending_blocking)} mandatory human checkpoint gate(s) remain unresolved "
                "before H8 sign-off."
            ),
        )

    settings = get_settings()
    wp_dir = Path(settings.artifact_storage_dir) / "workpapers" / run_id
    wp_dir.mkdir(parents=True, exist_ok=True)
    max_wp = int(
        db.execute(
            select(func.coalesce(func.max(Workpaper.version), 0)).where(
                Workpaper.audit_run_id == run_id
            )
        ).scalar_one()
    )
    next_ver = max_wp + 1
    wp_payload = json.dumps(
        {
            "run_id": run_id,
            "version": next_ver,
            "signed_by": ctx.user_id,
            "rationale": body.rationale,
            "signed_at": datetime.now(UTC).isoformat(),
        },
        sort_keys=True,
    ).encode("utf-8")
    wp_hash = hashlib.sha256(wp_payload).hexdigest()
    wp_path = wp_dir / f"v{next_ver}_{wp_hash[:16]}.json"
    wp_path.write_bytes(wp_payload)

    wp = Workpaper(
        audit_run_id=run_id,
        version=next_ver,
        artifact_hash=wp_hash,
        storage_uri=wp_path.resolve().as_uri(),
    )
    db.add(wp)

    h8 = db.execute(
        select(CheckpointGate).where(
            CheckpointGate.audit_run_id == run_id,
            CheckpointGate.gate_code == "H8",
            CheckpointGate.target_id == run_id,
        )
    ).scalar_one_or_none()
    if h8 is None:
        h8 = CheckpointGate(
            audit_run_id=run_id,
            workspace_id=ctx.workspace_id,
            gate_code="H8",
            target_type="audit_run",
            target_id=run_id,
            status="APPROVED",
            required=True,
            resolved_by=ctx.user_id,
            resolved_at=datetime.now(UTC),
        )
        db.add(h8)
    else:
        h8.status = "APPROVED"
        h8.resolved_by = ctx.user_id
        h8.resolved_at = datetime.now(UTC)

    r.status = RunStatus.COMPLETED.value
    emit_workflow_event(
        db,
        audit_run_id=run_id,
        event_type="WORKPAPER_SIGNED_OFF",
        payload={"version": next_ver, "artifact_hash": wp_hash, "signed_by": ctx.user_id},
    )
    db.commit()
    return {"run_id": r.id, "status": r.status, "workpaper_version": next_ver}


@router.post("/runs/{run_id}/pause")
def pause_run(db: DbDep, ctx: ActorDep, run_id: str) -> dict[str, str]:
    require_permission(ctx, "run:create")
    r = _get_scoped_run(db, ctx.workspace_id, run_id)
    if r.status not in _PAUSABLE_STATES:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Cannot pause audit run in {r.status} state.",
        )
    r.status = RunStatus.PAUSED.value
    db.execute(
        update(RunJob)
        .where(RunJob.audit_run_id == r.id, RunJob.status == "PENDING")
        .values(status="CANCELLED")
    )
    emit_workflow_event(
        db, audit_run_id=r.id, event_type="RUN_PAUSED", payload={"actor": ctx.user_id}
    )
    db.commit()
    return {"run_id": r.id, "status": r.status}


@router.post("/runs/{run_id}/resume")
def resume_run(db: DbDep, ctx: ActorDep, run_id: str) -> dict[str, str]:
    require_permission(ctx, "run:create")
    r = _get_scoped_run(db, ctx.workspace_id, run_id)
    if r.status not in _RESUMABLE_STATES:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Cannot resume audit run in {r.status} state.",
        )
    r.status = RunStatus.RUNNING.value
    enqueue_run_job(db, audit_run_id=r.id, workspace_id=ctx.workspace_id)
    emit_workflow_event(
        db, audit_run_id=r.id, event_type="RUN_RESUMED", payload={"actor": ctx.user_id}
    )
    db.commit()
    if get_settings().inline_worker_execution:
        process_one_job(AppSessionLocal, worker_id="inline-api-worker", run_id=r.id)
        db.refresh(r)
    return {"run_id": r.id, "status": r.status}


@router.post("/runs/{run_id}/cancel")
def cancel_run(db: DbDep, ctx: ActorDep, run_id: str) -> dict[str, str]:
    require_permission(ctx, "run:create")
    r = _get_scoped_run(db, ctx.workspace_id, run_id)
    if r.status in _TERMINAL_STATES:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Cannot cancel audit run in terminal {r.status} state.",
        )
    r.status = RunStatus.FAILED.value
    db.execute(
        update(RunJob)
        .where(RunJob.audit_run_id == r.id, RunJob.status.in_(["PENDING", "RUNNING"]))
        .values(status="CANCELLED")
    )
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
    follow: Annotated[bool, Query()] = False,
    poll_timeout_seconds: Annotated[float, Query(ge=0.0, le=30.0)] = 0.0,
) -> StreamingResponse:
    """Replay persisted monotonic workflow events as SSE, with optional bounded tailing."""
    require_permission(ctx, "run:read")
    _get_scoped_run(db, ctx.workspace_id, run_id)
    start_seq = max(
        from_sequence, int(last_event_id) if last_event_id and last_event_id.isdigit() else 0
    )

    def _format_event(ev: WorkflowEvent) -> str:
        body = json.dumps(
            {
                "event_type": ev.event_type,
                "run_id": ev.audit_run_id,
                "sequence": ev.sequence,
                "data": ev.payload,
            }
        )
        return f"id: {ev.sequence}\nevent: {ev.event_type}\ndata: {body}\n\n"

    def _event_stream() -> Any:
        cursor = start_seq
        deadline = time.monotonic() + poll_timeout_seconds
        while True:
            batch = (
                db.execute(
                    select(WorkflowEvent)
                    .where(WorkflowEvent.audit_run_id == run_id, WorkflowEvent.sequence > cursor)
                    .order_by(WorkflowEvent.sequence.asc())
                )
                .scalars()
                .all()
            )
            for ev in batch:
                cursor = ev.sequence
                yield _format_event(ev)

            if not follow or time.monotonic() >= deadline:
                break
            db.expire_all()
            cur_run = db.get(AuditRun, run_id)
            if cur_run is not None and cur_run.status in _TERMINAL_STATES and not batch:
                break
            time.sleep(0.1)

    return StreamingResponse(_event_stream(), media_type="text/event-stream")
