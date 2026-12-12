"""Restricted record retrieval tool for evidence collection and independent verification."""

import re
from typing import Any

import duckdb
from sqlalchemy import text
from sqlalchemy.orm import Session

from backend.app.compiler.ast_guard import DEFAULT_ALLOWED_TABLES

_SAFE_ID = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]*$")
_REDACT_COLS = frozenset({"account_id", "gstin", "pan", "email", "phone"})


def _sanitize_row(row: dict[str, Any]) -> dict[str, Any]:
    return {
        k: ("***REDACTED***" if k.lower() in _REDACT_COLS else str(v) if v is not None else None)
        for k, v in row.items()
    }


def get_records_duckdb(
    conn: duckdb.DuckDBPyConnection,
    *,
    table: str,
    key_column: str,
    entity_ids: list[str],
    limit: int = 200,
    allowed_tables: frozenset[str] | None = None,
) -> list[dict[str, Any]]:
    """Fetch bounded, sanitized evidence rows for specific entity IDs from DuckDB."""
    effective_tables = allowed_tables if allowed_tables is not None else DEFAULT_ALLOWED_TABLES
    if table not in effective_tables or not _SAFE_ID.match(key_column):
        raise PermissionError(f"Table or key column not allowlisted: {table}.{key_column}")
    if not entity_ids:
        return []

    ids = entity_ids[:limit]
    placeholders = ", ".join(["?"] * len(ids))
    cursor = conn.execute(
        f"SELECT * FROM {table} WHERE {key_column} IN ({placeholders}) LIMIT {int(limit)}",
        ids,
    )
    cols = [desc[0] for desc in cursor.description]
    return [_sanitize_row(dict(zip(cols, row, strict=True))) for row in cursor.fetchall()]


def get_records_postgres(
    session: Session,
    *,
    table: str,
    key_column: str,
    entity_ids: list[str],
    limit: int = 200,
    allowed_tables: frozenset[str] | None = None,
) -> list[dict[str, Any]]:
    """Fetch bounded, sanitized evidence rows for specific entity IDs from PostgreSQL."""
    effective_tables = allowed_tables if allowed_tables is not None else DEFAULT_ALLOWED_TABLES
    if table not in effective_tables or not _SAFE_ID.match(key_column):
        raise PermissionError(f"Table or key column not allowlisted: {table}.{key_column}")
    if not entity_ids:
        return []

    ids = entity_ids[:limit]
    result = session.execute(
        text(f"SELECT * FROM {table} WHERE {key_column} = ANY(:ids) LIMIT :lim"),
        {"ids": ids, "lim": int(limit)},
    )
    cols = list(result.keys())
    return [_sanitize_row(dict(zip(cols, row, strict=True))) for row in result.fetchall()]
