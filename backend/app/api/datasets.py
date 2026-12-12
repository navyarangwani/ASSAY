"""Dataset registration, ASSAYBench generation, schema inspection, and quality endpoints."""

from dataclasses import asdict
from pathlib import Path
from typing import Any, Literal

import duckdb
from fastapi import APIRouter, HTTPException, status
from pydantic import BaseModel
from sqlalchemy import select

from assaybench.generators.p2p_generator import GeneratorConfig, generate_dataset
from backend.app.api.deps import ActorDep, DbDep, require_permission
from backend.app.models.app_models import Dataset, DatasetSnapshot
from backend.app.services.data_quality import assess_p2p_data_quality_duckdb
from backend.app.tools.schema_tool import inspect_schema_duckdb

router = APIRouter(tags=["datasets"])


class RegisterDatasetRequest(BaseModel):
    name: str
    duckdb_path: str
    schema_name: str = "main"


class GenerateDatasetRequest(BaseModel):
    dataset_id: str = "assaybench-p2p-v1"
    seed: int = 42
    scenario: Literal["clean", "small", "standard"] = "small"


@router.post("/datasets", status_code=status.HTTP_201_CREATED)
def register_dataset(db: DbDep, ctx: ActorDep, body: RegisterDatasetRequest) -> dict[str, Any]:
    require_permission(ctx, "dataset:register")
    db_path = Path(body.duckdb_path)
    if not db_path.exists():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="Dataset file not found."
        )

    conn = duckdb.connect(str(db_path), read_only=True)
    try:
        schema = inspect_schema_duckdb(conn)
    finally:
        conn.close()

    ds = Dataset(workspace_id=ctx.workspace_id, name=body.name)
    db.add(ds)
    db.flush()
    snap = DatasetSnapshot(
        dataset_id=ds.id,
        workspace_id=ctx.workspace_id,
        version=1,
        schema_name=body.schema_name,
        schema_fingerprint=schema.schema_fingerprint,
        content_hash=schema.schema_fingerprint,
        manifest={"duckdb_path": str(db_path.resolve())},
    )
    db.add(snap)
    db.commit()
    return {
        "dataset_id": ds.id,
        "snapshot_id": snap.id,
        "schema_fingerprint": snap.schema_fingerprint,
    }


@router.post("/datasets/generate", status_code=status.HTTP_201_CREATED)
def generate_synthetic_dataset(
    db: DbDep, ctx: ActorDep, body: GenerateDatasetRequest
) -> dict[str, Any]:
    require_permission(ctx, "dataset:register")
    out_dir = Path("assaybench/artifacts") / ctx.workspace_id
    manifest = generate_dataset(
        GeneratorConfig(dataset_id=body.dataset_id, seed=body.seed, scenario=body.scenario),
        out_dir,
    )
    db_path = out_dir / str(manifest["db_file"])
    conn = duckdb.connect(str(db_path), read_only=True)
    try:
        schema = inspect_schema_duckdb(conn)
    finally:
        conn.close()

    ds = Dataset(workspace_id=ctx.workspace_id, name=f"{body.dataset_id}-{body.scenario}")
    db.add(ds)
    db.flush()
    snap = DatasetSnapshot(
        dataset_id=ds.id,
        workspace_id=ctx.workspace_id,
        version=1,
        schema_name="main",
        schema_fingerprint=schema.schema_fingerprint,
        content_hash=str(manifest["db_sha256"]),
        manifest={**manifest, "duckdb_path": str(db_path.resolve())},
    )
    db.add(snap)
    db.commit()
    return {"dataset_id": ds.id, "snapshot_id": snap.id, "manifest": snap.manifest}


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


@router.get("/datasets/{dataset_id}/schema")
def inspect_dataset_schema(db: DbDep, ctx: ActorDep, dataset_id: str) -> dict[str, Any]:
    snap = _get_latest_snapshot(db, ctx.workspace_id, dataset_id)
    conn = duckdb.connect(str(snap.manifest["duckdb_path"]), read_only=True)
    try:
        schema = inspect_schema_duckdb(conn)
    finally:
        conn.close()
    return {
        "snapshot_id": snap.id,
        "schema_fingerprint": schema.schema_fingerprint,
        "tables": {k: asdict(v) for k, v in schema.tables.items()},
    }


@router.get("/datasets/{dataset_id}/quality")
def inspect_dataset_quality(db: DbDep, ctx: ActorDep, dataset_id: str) -> dict[str, Any]:
    snap = _get_latest_snapshot(db, ctx.workspace_id, dataset_id)
    conn = duckdb.connect(str(snap.manifest["duckdb_path"]), read_only=True)
    try:
        schema = inspect_schema_duckdb(conn)
        report = assess_p2p_data_quality_duckdb(
            conn, schema, expected_po_count=snap.manifest.get("purchase_orders")
        )
    finally:
        conn.close()
    return {
        "snapshot_id": snap.id,
        "history_complete": report.history_complete,
        "blocking_errors": report.blocking_errors,
        "checks": [asdict(c) for c in report.checks],
    }
