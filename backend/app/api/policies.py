"""Policy upload, version/control inspection, and H1 clarification resolution endpoints."""

from typing import Annotated, Any

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile, status
from pydantic import BaseModel, Field
from sqlalchemy import func, select

from backend.app.agents.ambiguity_detector import resolve_clarification
from backend.app.agents.policy_interpreter import PolicyInterpreterAgent
from backend.app.api.deps import ActorDep, DbDep, require_permission
from backend.app.models.app_models import Control, ControlVersion, Policy, PolicyVersion
from backend.app.providers.llm import ModelProviderAdapter, get_model_provider
from backend.app.services.ingestion import MAX_POLICY_BYTES, ingest_policy_document
from backend.app.services.memory import mark_lessons_for_revalidation

router = APIRouter(tags=["policies"])

_UPLOAD_CHUNK_SIZE = 65536


class ClarificationResolveRequest(BaseModel):
    resolution: dict[str, Any] = Field(default_factory=dict)


async def _read_bounded_upload(file: UploadFile, max_bytes: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while chunk := await file.read(_UPLOAD_CHUNK_SIZE):
        total += len(chunk)
        if total > max_bytes:
            raise HTTPException(
                status_code=413,
                detail=f"Policy file exceeds {max_bytes // (1024 * 1024)} MB limit.",
            )
        chunks.append(chunk)
    return b"".join(chunks)


@router.post("/policies", status_code=status.HTTP_201_CREATED)
async def upload_policy(
    db: DbDep,
    ctx: ActorDep,
    title: Annotated[str, Form()],
    file: Annotated[UploadFile, File()],
    provider: Annotated[ModelProviderAdapter, Depends(get_model_provider)],
    policy_id: Annotated[str | None, Form()] = None,
) -> dict[str, Any]:
    require_permission(ctx, "policy:upload")
    raw_bytes = await _read_bounded_upload(file, MAX_POLICY_BYTES)

    try:
        ingested = ingest_policy_document(
            db,
            workspace_id=ctx.workspace_id,
            title=title,
            filename=file.filename or "policy.txt",
            content=raw_bytes,
            policy_id=policy_id,
            auto_commit=False,
        )
    except LookupError as exc:
        db.rollback()
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ValueError as exc:
        db.rollback()
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    rejected_count = 0
    try:
        if not ingested.reused:
            extracted = PolicyInterpreterAgent(provider).interpret_clauses(
                policy_id=ingested.policy_id,
                policy_version=ingested.version,
                clauses=ingested.clauses,
            )
            rejected_count = len(extracted.rejected)
            for ir in extracted.accepted:
                scoped_ctrl_id = f"{ingested.policy_id}:{ir.control_id}"
                ctrl = db.execute(
                    select(Control).where(Control.id == scoped_ctrl_id).with_for_update()
                ).scalar_one_or_none()
                if ctrl is None:
                    ctrl = Control(
                        id=scoped_ctrl_id,
                        workspace_id=ctx.workspace_id,
                        policy_id=ingested.policy_id,
                        family=ir.family,
                    )
                    db.add(ctrl)
                    db.flush()

                max_cv = db.execute(
                    select(func.coalesce(func.max(ControlVersion.version), 0)).where(
                        ControlVersion.control_id == scoped_ctrl_id
                    )
                ).scalar_one()
                next_cv_ver = int(max_cv) + 1
                synced_ir = ir.model_copy(
                    update={
                        "control_version": next_cv_ver,
                        "source": ir.source.model_copy(update={"policy_version": ingested.version}),
                    }
                )
                db.add(
                    ControlVersion(
                        control_id=scoped_ctrl_id,
                        policy_version_id=ingested.policy_version_id,
                        version=next_cv_ver,
                        ir_payload=synced_ir.model_dump(mode="json"),
                        status=synced_ir.status.value,
                    )
                )
                if ingested.version > 1:
                    mark_lessons_for_revalidation(
                        db,
                        workspace_id=ctx.workspace_id,
                        control_id=scoped_ctrl_id,
                        current_policy_version=ingested.version,
                        commit=False,
                    )
        db.commit()
    except Exception:
        db.rollback()
        raise

    committed_controls = int(
        db.execute(
            select(func.count(ControlVersion.id)).where(
                ControlVersion.policy_version_id == ingested.policy_version_id
            )
        ).scalar_one()
    )

    return {
        "policy_id": ingested.policy_id,
        "policy_version_id": ingested.policy_version_id,
        "version": ingested.version,
        "sha256": ingested.sha256,
        "storage_uri": ingested.storage_uri,
        "reused": ingested.reused,
        "coverage": ingested.coverage_report,
        "extracted_controls": committed_controls,
        "rejected_extractions": rejected_count,
    }


@router.get("/policies")
def list_policies(
    db: DbDep,
    ctx: ActorDep,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
) -> list[dict[str, Any]]:
    require_permission(ctx, "run:read")
    rows = (
        db.execute(select(Policy).where(Policy.workspace_id == ctx.workspace_id).limit(limit))
        .scalars()
        .all()
    )
    return [{"id": p.id, "title": p.title, "created_at": p.created_at.isoformat()} for p in rows]


@router.get("/policies/{policy_id}")
def get_policy(db: DbDep, ctx: ActorDep, policy_id: str) -> dict[str, Any]:
    require_permission(ctx, "run:read")
    policy = db.get(Policy, policy_id)
    if policy is None or policy.workspace_id != ctx.workspace_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Policy not found.")
    return {"id": policy.id, "title": policy.title, "created_at": policy.created_at.isoformat()}


@router.get("/policies/{policy_id}/versions")
def list_policy_versions(db: DbDep, ctx: ActorDep, policy_id: str) -> list[dict[str, Any]]:
    require_permission(ctx, "run:read")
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
        {
            "id": v.id,
            "version": v.version,
            "sha256": v.sha256,
            "storage_uri": v.storage_uri,
            "page_count": v.page_count,
        }
        for v in versions
    ]


@router.get("/policies/{policy_id}/controls")
def list_policy_controls(
    db: DbDep,
    ctx: ActorDep,
    policy_id: str,
    policy_version_id: str | None = None,
) -> list[dict[str, Any]]:
    require_permission(ctx, "run:read")
    get_policy(db, ctx, policy_id)
    stmt = (
        select(ControlVersion)
        .join(Control, Control.id == ControlVersion.control_id)
        .where(Control.policy_id == policy_id, Control.workspace_id == ctx.workspace_id)
    )
    if policy_version_id is not None:
        stmt = stmt.where(ControlVersion.policy_version_id == policy_version_id)
    rows = db.execute(stmt.order_by(ControlVersion.version.desc())).scalars().all()
    return [
        {
            "control_version_id": cv.id,
            "policy_version_id": cv.policy_version_id,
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
    require_permission(ctx, "clarification:resolve")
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
