"""Finding exploration and append-only HITL review endpoints with HTTP 409 optimistic locking."""

from datetime import UTC, datetime
from typing import Annotated, Any, cast

from fastapi import APIRouter, HTTPException, Query, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy import select, update
from sqlalchemy.engine import CursorResult
from sqlalchemy.exc import IntegrityError

from backend.app.api.deps import ActorDep, DbDep, require_permission
from backend.app.config.permissions import has_permission
from backend.app.models.app_models import (
    AuditRun,
    CheckpointGate,
    Finding,
    Review,
    VerificationResult,
)
from backend.app.orchestration.checkpoints import emit_workflow_event
from backend.app.schemas.enums import FindingLifecycleStatus, ReviewDecision

router = APIRouter(tags=["findings"])

_DECISION_STATUS_MAP: dict[ReviewDecision, FindingLifecycleStatus] = {
    ReviewDecision.ACCEPT: FindingLifecycleStatus.ACCEPTED,
    ReviewDecision.REJECT: FindingLifecycleStatus.REVIEWER_REJECTED,
    ReviewDecision.ESCALATE: FindingLifecycleStatus.ESCALATED,
}


class SubmitReviewRequest(BaseModel):
    decision: ReviewDecision
    reason_code: str
    reason_text: str
    supporting_evidence_refs: list[str] = Field(default_factory=list)
    finding_version: int = Field(ge=1)


@router.get("/runs/{run_id}/findings")
def list_run_findings(
    db: DbDep,
    ctx: ActorDep,
    run_id: str,
    lifecycle_status: str | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> list[dict[str, Any]]:
    require_permission(ctx, "run:read")
    run_obj = db.get(AuditRun, run_id)
    if run_obj is None or run_obj.workspace_id != ctx.workspace_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Audit run not found.")

    stmt = select(Finding).where(
        Finding.audit_run_id == run_id, Finding.workspace_id == ctx.workspace_id
    )
    if lifecycle_status:
        stmt = stmt.where(Finding.lifecycle_status == lifecycle_status)
    rows = db.execute(stmt.limit(limit)).scalars().all()
    return [
        {
            "id": f.id,
            "control_run_id": f.control_run_id,
            "entity_type": f.entity_type,
            "entity_ids": f.entity_ids,
            "lifecycle_status": f.lifecycle_status,
            "version": f.version,
            "summary": f.summary,
        }
        for f in rows
    ]


@router.get("/findings/{finding_id}")
def get_finding_detail(db: DbDep, ctx: ActorDep, finding_id: str) -> dict[str, Any]:
    require_permission(ctx, "run:read")
    finding = db.get(Finding, finding_id)
    if finding is None or finding.workspace_id != ctx.workspace_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found.")

    verifications = (
        db.execute(
            select(VerificationResult)
            .where(VerificationResult.finding_id == finding_id)
            .order_by(VerificationResult.created_at.desc())
        )
        .scalars()
        .all()
    )
    reviews = (
        db.execute(
            select(Review).where(Review.finding_id == finding_id).order_by(Review.created_at.asc())
        )
        .scalars()
        .all()
    )
    return {
        "id": finding.id,
        "audit_run_id": finding.audit_run_id,
        "control_run_id": finding.control_run_id,
        "entity_type": finding.entity_type,
        "entity_ids": finding.entity_ids,
        "lifecycle_status": finding.lifecycle_status,
        "version": finding.version,
        "summary": finding.summary,
        "verifications": [
            {"id": v.id, "status": v.status, "sampled": v.sampled, "notes": v.disagreement_notes}
            for v in verifications
        ],
        "reviews": [
            {
                "id": r.id,
                "decision": r.decision,
                "reason_code": r.reason_code,
                "reason_text": r.reason_text,
                "reviewer_id": r.reviewer_id,
                "finding_version": r.finding_version,
            }
            for r in reviews
        ],
    }


@router.post("/findings/{finding_id}/reviews", status_code=status.HTTP_201_CREATED)
def submit_finding_review(
    db: DbDep,
    ctx: ActorDep,
    finding_id: str,
    body: SubmitReviewRequest,
) -> Any:
    if not (
        has_permission(ctx.role, "finding:review") or has_permission(ctx.role, "override:approve")
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Role {ctx.role.value} cannot review or override findings.",
        )
    finding = db.get(Finding, finding_id)
    if finding is None or finding.workspace_id != ctx.workspace_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found.")

    if body.finding_version != finding.version:
        return JSONResponse(
            status_code=status.HTTP_409_CONFLICT,
            content={
                "detail": "Stale finding_version; refresh before submitting review.",
                "current_finding": {
                    "id": finding.id,
                    "version": finding.version,
                    "lifecycle_status": finding.lifecycle_status,
                },
            },
        )

    new_lifecycle = _DECISION_STATUS_MAP[body.decision].value
    upd = cast(
        CursorResult[Any],
        db.execute(
            update(Finding)
            .where(
                Finding.id == finding_id,
                Finding.workspace_id == ctx.workspace_id,
                Finding.version == body.finding_version,
            )
            .values(
                version=body.finding_version + 1,
                lifecycle_status=new_lifecycle,
            )
        ),
    )
    if upd.rowcount != 1:
        db.rollback()
        fresh = db.get(Finding, finding_id)
        return JSONResponse(
            status_code=status.HTTP_409_CONFLICT,
            content={
                "detail": "Concurrent modification detected; refresh finding_version.",
                "current_finding": {
                    "id": finding_id,
                    "version": fresh.version if fresh else body.finding_version,
                    "lifecycle_status": (
                        fresh.lifecycle_status if fresh else finding.lifecycle_status
                    ),
                },
            },
        )

    review = Review(
        finding_id=finding.id,
        finding_version=body.finding_version,
        reviewer_id=ctx.user_id,
        decision=body.decision.value,
        reason_code=body.reason_code,
        reason_text=body.reason_text,
        supporting_evidence_refs=body.supporting_evidence_refs,
    )
    try:
        db.add(review)
        gate_status = (
            "ESCALATED"
            if body.decision == ReviewDecision.ESCALATE
            else ("APPROVED" if body.decision == ReviewDecision.ACCEPT else "REJECTED")
        )
        gates = (
            db.execute(
                select(CheckpointGate).where(
                    CheckpointGate.audit_run_id == finding.audit_run_id,
                    CheckpointGate.target_id == finding.id,
                    CheckpointGate.gate_code.in_(["H5", "H6"]),
                )
            )
            .scalars()
            .all()
        )
        for gate in gates:
            gate.status = gate_status
            gate.resolved_by = ctx.user_id
            gate.resolved_at = datetime.now(UTC)

        emit_workflow_event(
            db,
            audit_run_id=finding.audit_run_id,
            event_type="FINDING_REVIEWED",
            payload={
                "finding_id": finding.id,
                "decision": body.decision.value,
                "reviewer_id": ctx.user_id,
            },
        )
        db.commit()
    except IntegrityError:
        db.rollback()
        fresh = db.get(Finding, finding_id)
        return JSONResponse(
            status_code=status.HTTP_409_CONFLICT,
            content={
                "detail": "Concurrent review conflict on finding_version.",
                "current_finding": {
                    "id": finding_id,
                    "version": fresh.version if fresh else body.finding_version,
                    "lifecycle_status": (
                        fresh.lifecycle_status if fresh else finding.lifecycle_status
                    ),
                },
            },
        )
    db.refresh(review)
    db.refresh(finding)

    return {
        "review_id": review.id,
        "finding_id": finding.id,
        "new_finding_version": finding.version,
        "lifecycle_status": finding.lifecycle_status,
    }
