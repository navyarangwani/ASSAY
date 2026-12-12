"""Dataset registration, ASSAYBench generation, schema inspection, and quality endpoints."""

from dataclasses import asdict
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any, Literal

from fastapi import APIRouter, HTTPException, status
from pydantic import BaseModel
from sqlalchemy import select

from assaybench.generators.p2p_generator import GeneratorConfig, generate_dataset
from backend.app.api.deps import ActorDep, DbDep, require_permission
from backend.app.models.app_models import Dataset, DatasetSnapshot, new_id
from backend.app.services.data_quality import assess_p2p_data_quality_duckdb
from backend.app.services.storage import (
    open_verified_snapshot_duckdb,
    publish_immutable_snapshot,
)
from backend.app.tools.schema_tool import inspect_schema_duckdb

router = APIRouter(tags=["datasets"])


class RegisterDatasetRequest(BaseModel):
    name: str
    duckdb_path: str
    schema_name: str = "main"


class GenerateDatasetRequest(BaseModel):
    dataset_id: str = "assaybench-p2p-v1"
    seed: int = 42
    scenario: Literal["clean", "small", "standard", "large"] = "small"


@router.post("/datasets", status_code=status.HTTP_201_CREATED)
def register_dataset(db: DbDep, ctx: ActorDep, body: RegisterDatasetRequest) -> dict[str, Any]:
    require_permission(ctx, "dataset:register")
    src_path = Path(body.duckdb_path)
    if not src_path.is_file():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="Dataset file not found."
        )

    snapshot_id = new_id()
    try:
        immutable_path, content_hash = publish_immutable_snapshot(
            workspace_id=ctx.workspace_id,
            snapshot_id=snapshot_id,
            source_path=src_path,
        )
    except OSError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail=f"Failed to import snapshot: {exc}"
        ) from exc

    ds = Dataset(workspace_id=ctx.workspace_id, name=body.name)
    snap = DatasetSnapshot(
        id=snapshot_id,
        dataset_id=ds.id,
        workspace_id=ctx.workspace_id,
        version=1,
        schema_name=body.schema_name,
        schema_fingerprint="",
        content_hash=content_hash,
        manifest={
            "duckdb_path": str(immutable_path),
            "artifact_uri": immutable_path.as_uri(),
            "file_sha256": content_hash,
            "source_name": src_path.name,
        },
    )

    try:
        conn = open_verified_snapshot_duckdb(snap)
        try:
            schema = inspect_schema_duckdb(conn, allowed_tables=None)
        finally:
            conn.close()
    except Exception as exc:
        immutable_path.unlink(missing_ok=True)
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail=f"Invalid DuckDB snapshot: {exc}"
        ) from exc

    authorized = [t for t in sorted(schema.tables) if not t.startswith("application_")]
    snap.manifest["authorized_tables"] = authorized
    snap.schema_fingerprint = schema.schema_fingerprint
    db.add(ds)
    db.flush()
    snap.dataset_id = ds.id
    db.add(snap)
    db.commit()
    return {
        "dataset_id": ds.id,
        "snapshot_id": snap.id,
        "schema_fingerprint": snap.schema_fingerprint,
        "content_hash": snap.content_hash,
    }


@router.post("/datasets/generate", status_code=status.HTTP_201_CREATED)
def generate_synthetic_dataset(
    db: DbDep, ctx: ActorDep, body: GenerateDatasetRequest
) -> dict[str, Any]:
    require_permission(ctx, "dataset:register")
    snapshot_id = new_id()

    with TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)
        manifest = generate_dataset(
            GeneratorConfig(dataset_id=body.dataset_id, seed=body.seed, scenario=body.scenario),
            tmp_path,
            write_labels=False,
        )
        src_db = tmp_path / str(manifest["db_file"])
        immutable_path, content_hash = publish_immutable_snapshot(
            workspace_id=ctx.workspace_id,
            snapshot_id=snapshot_id,
            source_path=src_db,
        )

    ds = Dataset(workspace_id=ctx.workspace_id, name=f"{body.dataset_id}-{body.scenario}")
    db.add(ds)
    db.flush()

    snap = DatasetSnapshot(
        id=snapshot_id,
        dataset_id=ds.id,
        workspace_id=ctx.workspace_id,
        version=1,
        schema_name="main",
        schema_fingerprint="",
        content_hash=content_hash,
        manifest={
            **manifest,
            "db_file": immutable_path.name,
            "db_sha256": content_hash,
            "duckdb_path": str(immutable_path),
            "artifact_uri": immutable_path.as_uri(),
        },
    )
    conn = open_verified_snapshot_duckdb(snap)
    try:
        schema = inspect_schema_duckdb(conn)
    finally:
        conn.close()

    snap.schema_fingerprint = schema.schema_fingerprint
    db.add(snap)
    db.commit()
    return {
        "dataset_id": ds.id,
        "snapshot_id": snap.id,
        "content_hash": snap.content_hash,
        "manifest": snap.manifest,
    }


def _get_latest_snapshot(db: DbDep, workspace_id: str, dataset_id: str) -> DatasetSnapshot:
    snap = (
        db.execute(
            select(DatasetSnapshot)
            .where(
                DatasetSnapshot.dataset_id == dataset_id,
                DatasetSnapshot.workspace_id == workspace_id,
            )
            .order_by(DatasetSnapshot.version.desc())
        )
        .scalars()
        .first()
    )
    if snap is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Dataset snapshot not found."
        )
    return snap


def _allowed_tables_for_snapshot(snap: DatasetSnapshot) -> frozenset[str] | None:
    raw = snap.manifest.get("authorized_tables")
    if isinstance(raw, list) and raw:
        return frozenset(str(t) for t in raw)
    return None


@router.get("/datasets/{dataset_id}/schema")
def inspect_dataset_schema(db: DbDep, ctx: ActorDep, dataset_id: str) -> dict[str, Any]:
    require_permission(ctx, "run:read")
    snap = _get_latest_snapshot(db, ctx.workspace_id, dataset_id)
    try:
        conn = open_verified_snapshot_duckdb(snap)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    try:
        allowed = _allowed_tables_for_snapshot(snap)
        schema = inspect_schema_duckdb(
            conn, **({"allowed_tables": allowed} if allowed is not None else {})
        )
    finally:
        conn.close()
    return {
        "snapshot_id": snap.id,
        "content_hash": snap.content_hash,
        "schema_fingerprint": schema.schema_fingerprint,
        "tables": {k: asdict(v) for k, v in schema.tables.items()},
    }


@router.get("/datasets/{dataset_id}/quality")
def inspect_dataset_quality(db: DbDep, ctx: ActorDep, dataset_id: str) -> dict[str, Any]:
    require_permission(ctx, "run:read")
    snap = _get_latest_snapshot(db, ctx.workspace_id, dataset_id)
    try:
        conn = open_verified_snapshot_duckdb(snap)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    try:
        allowed = _allowed_tables_for_snapshot(snap)
        schema = inspect_schema_duckdb(
            conn, **({"allowed_tables": allowed} if allowed is not None else {})
        )
        report = assess_p2p_data_quality_duckdb(
            conn,
            schema,
            expected_po_count=snap.manifest.get("purchase_orders"),
            expected_months=snap.manifest.get("period_months"),
        )
    finally:
        conn.close()
    return {
        "snapshot_id": snap.id,
        "content_hash": snap.content_hash,
        "history_complete": report.history_complete,
        "blocking_errors": report.blocking_errors,
        "checks": [asdict(c) for c in report.checks],
    }
