"""Schema inspection and sanitized column profiling tools over DuckDB or PostgreSQL."""

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any

import duckdb
from sqlalchemy import inspect as sa_inspect
from sqlalchemy import text
from sqlalchemy.orm import Session

from backend.app.compiler.ast_guard import DEFAULT_ALLOWED_TABLES

_SENSITIVE_COL_PATTERNS = re.compile(r"(account|bank|gstin|pan|tax_id|email|phone)", re.IGNORECASE)


@dataclass(frozen=True)
class TableSchemaInfo:
    table: str
    columns: list[dict[str, str]]
    primary_key: list[str]


@dataclass(frozen=True)
class SchemaInspection:
    tables: dict[str, TableSchemaInfo]
    schema_fingerprint: str


def _compute_fingerprint(tables: dict[str, TableSchemaInfo]) -> str:
    payload = {
        name: {"columns": info.columns, "pk": info.primary_key}
        for name, info in sorted(tables.items())
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def inspect_schema_duckdb(
    conn: duckdb.DuckDBPyConnection,
    allowed_tables: frozenset[str] | None = DEFAULT_ALLOWED_TABLES,
) -> SchemaInspection:
    """Inspect allowlisted table metadata and real PK constraints in DuckDB."""
    rows = conn.execute(
        "SELECT table_name, column_name, data_type FROM information_schema.columns "
        "WHERE table_schema = 'main' ORDER BY table_name, ordinal_position"
    ).fetchall()
    pk_rows = conn.execute(
        "SELECT table_name, constraint_column_names FROM duckdb_constraints() "
        "WHERE constraint_type = 'PRIMARY KEY'"
    ).fetchall()
    pk_by_table: dict[str, list[str]] = {
        str(tbl): [str(c) for c in cols] for tbl, cols in pk_rows if cols
    }

    grouped: dict[str, list[dict[str, str]]] = {}
    for tbl, col, dtype in rows:
        if allowed_tables is not None and tbl not in allowed_tables:
            continue
        grouped.setdefault(tbl, []).append({"name": col, "type": dtype})

    tables = {
        tbl: TableSchemaInfo(
            table=tbl,
            columns=cols,
            primary_key=pk_by_table.get(tbl) or ([cols[0]["name"]] if cols else []),
        )
        for tbl, cols in grouped.items()
    }
    return SchemaInspection(tables=tables, schema_fingerprint=_compute_fingerprint(tables))


def inspect_schema_postgres(
    session: Session,
    allowed_tables: frozenset[str] | None = DEFAULT_ALLOWED_TABLES,
) -> SchemaInspection:
    """Inspect allowlisted table metadata and primary keys in PostgreSQL."""
    inspector = sa_inspect(session.bind)
    tables: dict[str, TableSchemaInfo] = {}
    for tbl in sorted(inspector.get_table_names(schema="public")):
        if allowed_tables is not None and tbl not in allowed_tables:
            continue
        cols = [{"name": c["name"], "type": str(c["type"])} for c in inspector.get_columns(tbl)]
        pk = inspector.get_pk_constraint(tbl).get("constrained_columns") or []
        tables[tbl] = TableSchemaInfo(table=tbl, columns=cols, primary_key=list(pk))
    return SchemaInspection(tables=tables, schema_fingerprint=_compute_fingerprint(tables))


def profile_column_duckdb(
    conn: duckdb.DuckDBPyConnection, table: str, column: str
) -> dict[str, Any]:
    """Return sanitized aggregate column statistics without exposing raw sensitive records."""
    if not re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_]*", table) or not re.fullmatch(
        r"[a-zA-Z_][a-zA-Z0-9_]*", column
    ):
        raise ValueError("Invalid table or column identifier.")

    stats_row = conn.execute(
        f"SELECT COUNT(*), COUNT({column}), COUNT(DISTINCT {column}) FROM {table}"
    ).fetchone()
    assert stats_row is not None
    total, non_null, distinct_cnt = stats_row
    profile: dict[str, Any] = {
        "table": table,
        "column": column,
        "row_count": int(total),
        "null_count": int(total - non_null),
        "distinct_count": int(distinct_cnt),
        "sensitive_masked": bool(_SENSITIVE_COL_PATTERNS.search(column)),
    }
    if not profile["sensitive_masked"]:
        mm_row = conn.execute(f"SELECT MIN({column}), MAX({column}) FROM {table}").fetchone()
        assert mm_row is not None
        mn, mx = mm_row
        profile["min"] = str(mn) if mn is not None else None
        profile["max"] = str(mx) if mx is not None else None
    return profile


def profile_column_postgres(session: Session, table: str, column: str) -> dict[str, Any]:
    """PostgreSQL equivalent of sanitized column profiling."""
    if not re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_]*", table) or not re.fullmatch(
        r"[a-zA-Z_][a-zA-Z0-9_]*", column
    ):
        raise ValueError("Invalid table or column identifier.")

    row = session.execute(
        text(f"SELECT COUNT(*), COUNT({column}), COUNT(DISTINCT {column}) FROM {table}")
    ).one()
    total, non_null, distinct_cnt = int(row[0]), int(row[1]), int(row[2])
    return {
        "table": table,
        "column": column,
        "row_count": total,
        "null_count": total - non_null,
        "distinct_count": distinct_cnt,
        "sensitive_masked": bool(_SENSITIVE_COL_PATTERNS.search(column)),
    }
