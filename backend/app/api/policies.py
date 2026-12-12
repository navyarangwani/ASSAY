"""Policy upload, version/control inspection, and H1 clarification resolution endpoints."""

from typing import Annotated, Any

from fastapi import APIRouter, File, Form, HTTPException, Query, UploadFile, status
from pydantic import BaseModel, Field
from sqlalchemy import select

from backend.app.agents.ambiguity_detector import resolve_clarification
from backend.app.agents.policy_interpreter import PolicyInterpreterAgent
from backend.app.api.deps import ActorDep, DbDep, require_permission
from backend.app.models.app_models import Control, ControlVersion, Policy, PolicyVersion
from backend.app.services.ingestion import ingest_policy_document

router = APIRouter(tags=["policies"])


class ClarificationResolveRequest(BaseModel):
    resolution: dict[str, Any] = Field(default_factory=dict)


@router.post("/policies", status_code=status.HTTP_201_CREATED)
async def upload_policy(
    db: DbDep,
    ctx: ActorDep,
    title: Annotated[str, Form()],
    file: Annotated[UploadFile, File()],
    policy_id: Annotated[str | None, Form()] = None,
) -> dict[str, Any]:
    require_permission(ctx, "policy:upload")
    raw_bytes = await file.read()
    try:
        ingested = ingest_policy_document(
            db,
            workspace_id=ctx.workspace_id,
            title=title,
            filename=file.filename or "policy.txt",
            content=raw_bytes,
            policy_id=policy_id,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    extracted = PolicyInterpreterAgent().interpret_clauses(
        policy_id=ingested.policy_id,
        policy_version=ingested.version,
        clauses=ingested.clauses,
    )
    if not ingested.reused:
        for ir in extracted.accepted:
            scoped_ctrl_id = f"{ingested.policy_id}:{ir.control_id}"
            if db.get(Control, scoped_ctrl_id) is None:
                db.add(
                    Control(
                        id=scoped_ctrl_id,
                        workspace_id=ctx.workspace_id,
                        policy_id=ingested.policy_id,
                        family=ir.family,
                    )
                )
                db.flush()
            db.add(
                ControlVersion(
                    control_id=scoped_ctrl_id,
                    policy_version_id=ingested.policy_version_id,
                    version=ir.control_version,
                    ir_payload=ir.model_dump(mode="json"),
                    status=ir.status.value,
                )
            )
        db.commit()

    return {
        "policy_id": ingested.policy_id,
        "policy_version_id": ingested.policy_version_id,
        "version": ingested.version,
        "sha256": ingested.sha256,
        "reused": ingested.reused,
        "coverage": ingested.coverage_report,
        "extracted_controls": len(extracted.accepted),
        "rejected_extractions": len(extracted.rejected),
    }


@router.get("/policies")
def list_policies(
    db: DbDep,
    ctx: ActorDep,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
) -> list[dict[str, Any]]:
    rows = (
        db.execute(select(Policy).where(Policy.workspace_id == ctx.workspace_id).limit(limit))
        .scalars()
        .all()
    )
    return [{"id": p.id, "title": p.title, "created_at": p.created_at.isoformat()} for p in rows]


@router.get("/policies/{policy_id}")
def get_policy(db: DbDep, ctx: ActorDep, policy_id: str) -> dict[str, Any]:
    policy = db.get(Policy, policy_id)
    if policy is None or policy.workspace_id != ctx.workspace_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Policy not found.")
    return {"id": policy.id, "title": policy.title, "created_at": policy.created_at.isoformat()}


@router.get("/policies/{policy_id}/versions")
def list_policy_versions(db: DbDep, ctx: ActorDep, policy_id: str) -> list[dict[str, Any]]:
    get_policy(db, ctx, policy_id)
    versions = (
        db.execute(
            select(PolicyVersion)
            .where(
                PolicyVersion.policy_id == policy_id, PolicyVersion.workspace_id == ctx.workspace_id
            )
            .order_by(PolicyVersion.version.desc())
        )
        .scalars()
        .all()
    )
    return [
        {"id": v.id, "version": v.version, "sha256": v.sha256, "page_count": v.page_count}
        for v in versions
    ]


@router.get("/policies/{policy_id}/controls")
def list_policy_controls(db: DbDep, ctx: ActorDep, policy_id: str) -> list[dict[str, Any]]:
    get_policy(db, ctx, policy_id)
    rows = (
        db.execute(
            select(ControlVersion)
            .join(Control, Control.id == ControlVersion.control_id)
            .where(Control.policy_id == policy_id, Control.workspace_id == ctx.workspace_id)
        )
        .scalars()
        .all()
    )
    return [
        {
            "control_version_id": cv.id,
            "control_id": cv.control_id,
            "version": cv.version,
            "status": cv.status,
            "ir": cv.ir_payload,
        }
        for cv in rows
    ]


@router.post("/clarifications/{clarification_id}/resolve")
def resolve_policy_clarification(
    db: DbDep,
    ctx: ActorDep,
    clarification_id: str,
    body: ClarificationResolveRequest,
) -> dict[str, Any]:
    try:
        cv = resolve_clarification(
            db,
            clarification_id=clarification_id,
            reviewer_id=ctx.user_id,
            reviewer_role=ctx.role,
            resolution_payload=body.resolution,
            workspace_id=ctx.workspace_id,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    return {"control_id": cv.control_id, "new_version": cv.version, "status": cv.status}
