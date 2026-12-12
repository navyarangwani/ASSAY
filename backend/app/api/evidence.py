"""Evidence retrieval and cryptographic chain integrity verification endpoints."""

from dataclasses import asdict
from typing import Any

from fastapi import APIRouter, HTTPException, status
from sqlalchemy import select

from backend.app.api.deps import ActorDep, DbDep, require_permission
from backend.app.models.app_models import AuditRun, EvidenceEvent, EvidenceRecord, Finding
from backend.app.services.integrity import verify_run_integrity

router = APIRouter(tags=["evidence"])


@router.get("/findings/{finding_id}/evidence")
def get_finding_evidence(db: DbDep, ctx: ActorDep, finding_id: str) -> list[dict[str, Any]]:
    require_permission(ctx, "run:read")
    finding = db.get(Finding, finding_id)
    if finding is None or finding.workspace_id != ctx.workspace_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found.")

    records = (
        db.execute(select(EvidenceRecord).where(EvidenceRecord.finding_id == finding_id))
        .scalars()
        .all()
    )
    out: list[dict[str, Any]] = []
    for rec in records:
        ev = db.execute(
            select(EvidenceEvent).where(EvidenceEvent.evidence_record_id == rec.id)
        ).scalar_one_or_none()
        out.append(
            {
                "evidence_id": rec.id,
                "record_hash": rec.record_hash,
                "payload": rec.payload,
                "chain_sequence": ev.sequence if ev else None,
                "chain_hash": ev.chain_hash if ev else None,
                "checkpoint_signed": bool(ev and ev.checkpoint_signature),
            }
        )
    return out


@router.get("/runs/{run_id}/integrity")
def check_run_integrity(db: DbDep, ctx: ActorDep, run_id: str) -> dict[str, Any]:
    require_permission(ctx, "run:read")
    run_obj = db.get(AuditRun, run_id)
    if run_obj is None or run_obj.workspace_id != ctx.workspace_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Audit run not found.")

    report = verify_run_integrity(db, audit_run_id=run_id)
    return asdict(report)
