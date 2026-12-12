"""Immutable, workspace-scoped local artifact storage with atomic publishing and digest checks."""

import hmac
import os
from hashlib import sha256
from pathlib import Path
from tempfile import NamedTemporaryFile
from urllib.parse import unquote, urlparse
from urllib.request import url2pathname

import duckdb

from backend.app.config.settings import get_settings
from backend.app.models.app_models import DatasetSnapshot

_CHUNK_SIZE = 65536


def _storage_root(root: Path | None = None) -> Path:
    base = root if root is not None else Path(get_settings().artifact_storage_dir)
    return base.resolve()


def sha256_bytes(data: bytes) -> str:
    return sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(_CHUNK_SIZE):
            digest.update(chunk)
    return digest.hexdigest()


def safe_filename(filename: str) -> str:
    clean = Path(filename).name.strip()
    if not clean or clean in {".", ".."}:
        return "document.bin"
    return clean


def resolve_storage_uri(storage_uri: str) -> Path:
    parsed = urlparse(storage_uri)
    if parsed.scheme == "file":
        return Path(url2pathname(unquote(parsed.path)))
    return Path(storage_uri)


def store_policy_bytes(
    *,
    workspace_id: str,
    digest: str,
    filename: str,
    content: bytes,
    root: Path | None = None,
) -> tuple[str, Path]:
    """Atomically store immutable raw policy bytes keyed by workspace and SHA-256 digest."""
    actual = sha256_bytes(content)
    if not hmac.compare_digest(actual, digest):
        raise ValueError("Policy content digest mismatch before storage.")

    target_dir = _storage_root(root) / "policies" / Path(workspace_id).name / digest
    target_dir.mkdir(parents=True, exist_ok=True)
    target_path = target_dir / safe_filename(filename)

    if target_path.exists() and hmac.compare_digest(sha256_file(target_path), digest):
        return target_path.resolve().as_uri(), target_path

    with NamedTemporaryFile(dir=target_dir, prefix=".tmp_pol_", delete=False) as tmp:
        tmp_path = Path(tmp.name)
        tmp.write(content)
        tmp.flush()
        os.fsync(tmp.fileno())
    os.replace(tmp_path, target_path)
    return target_path.resolve().as_uri(), target_path


def read_verified_policy_bytes(storage_uri: str, expected_sha256: str) -> bytes:
    """Re-read stored raw policy bytes and verify integrity against expected SHA-256."""
    path = resolve_storage_uri(storage_uri)
    if not path.is_file():
        raise ValueError(f"Stored policy artifact not found: {storage_uri}")
    data = path.read_bytes()
    actual = sha256_bytes(data)
    if not hmac.compare_digest(actual, expected_sha256):
        raise ValueError("Stored policy artifact failed SHA-256 integrity check.")
    return data


def publish_immutable_snapshot(
    *,
    workspace_id: str,
    snapshot_id: str,
    source_path: Path,
    root: Path | None = None,
) -> tuple[Path, str]:
    """Atomically copy a DuckDB snapshot into immutable snapshot-ID storage and digest it."""
    if not source_path.is_file():
        raise ValueError("Source snapshot file does not exist.")

    snap_dir = _storage_root(root) / "snapshots" / Path(workspace_id).name / Path(snapshot_id).name
    snap_dir.mkdir(parents=True, exist_ok=True)
    target_path = snap_dir / "snapshot.duckdb"

    digest = sha256()
    with (
        source_path.open("rb") as src_fh,
        NamedTemporaryFile(dir=snap_dir, prefix=".tmp_snap_", delete=False) as tmp,
    ):
        tmp_path = Path(tmp.name)
        while chunk := src_fh.read(_CHUNK_SIZE):
            digest.update(chunk)
            tmp.write(chunk)
        tmp.flush()
        os.fsync(tmp.fileno())
    os.replace(tmp_path, target_path)

    content_hash = digest.hexdigest()
    return target_path.resolve(), content_hash


def open_verified_snapshot_duckdb(snapshot: DatasetSnapshot) -> duckdb.DuckDBPyConnection:
    """Verify snapshot content digest before opening DuckDB in read-only mode."""
    raw_path = snapshot.manifest.get("duckdb_path")
    if not raw_path:
        raise ValueError(f"Snapshot {snapshot.id} manifest missing duckdb_path.")
    db_path = Path(str(raw_path))
    if not db_path.is_file():
        raise ValueError(f"Snapshot DuckDB path unavailable: {db_path}")

    actual_digest = sha256_file(db_path)
    if not hmac.compare_digest(actual_digest, snapshot.content_hash):
        raise ValueError(
            f"Snapshot {snapshot.id} content digest mismatch: artifact modified or replaced."
        )
    return duckdb.connect(str(db_path), read_only=True)
