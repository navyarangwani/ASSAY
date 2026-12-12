"""Restricted read-only SQL execution wrapper for PostgreSQL and DuckDB snapshots."""

import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

import duckdb
from sqlalchemy import text
from sqlalchemy.orm import Session

from backend.app.compiler.ast_guard import inspect_sql_ast
from backend.app.compiler.sql_compiler import CompiledQuery


@dataclass(frozen=True)
class ExecutionResult:
    control_id: str
    rows: list[dict[str, Any]]
    total_rows: int
    truncated: bool
    counts_summary: dict[str, int] = field(default_factory=dict)


def _summarize_and_paginate(
    control_id: str,
    all_rows: list[dict[str, Any]],
    max_rows: int,
    offset: int,
) -> ExecutionResult:
    """Compute exact full-population status counts before applying detail pagination."""
    counts = dict(Counter(str(r.get("test_status", "UNKNOWN")) for r in all_rows))
    page = all_rows[offset : offset + max_rows]
    return ExecutionResult(
        control_id=control_id,
        rows=page,
        total_rows=len(all_rows),
        truncated=(offset + len(page)) < len(all_rows),
        counts_summary=counts,
    )


def execute_readonly_postgres(
    session: Session,
    compiled: CompiledQuery,
    timeout_seconds: int = 30,
    max_rows: int = 5000,
    offset: int = 0,
) -> ExecutionResult:
    """Execute an AST-guarded query on a read-only PostgreSQL transaction session."""
    guard = inspect_sql_ast(compiled.sql, dialect="postgres")
    if not guard.allowed:
        raise PermissionError(guard.error or "SQL rejected by AST guard")

    session.execute(text(f"SET LOCAL statement_timeout = '{int(timeout_seconds) * 1000}'"))
    result = session.execute(text(compiled.sql), compiled.params)
    columns = list(result.keys())
    all_rows = [dict(zip(columns, row, strict=True)) for row in result.fetchall()]
    return _summarize_and_paginate(compiled.control_id, all_rows, max_rows, offset)


def _bind_positional_for_duckdb(sql: str, params: dict[str, Any]) -> tuple[str, list[Any]]:
    ordered_values: list[Any] = []

    def _repl(match: re.Match[str]) -> str:
        key = match.group(1)
        ordered_values.append(params[key])
        return "?"

    converted = re.sub(r":([a-zA-Z_][a-zA-Z0-9_]*)", _repl, sql)
    return converted, ordered_values


def execute_readonly_duckdb(
    conn: duckdb.DuckDBPyConnection,
    compiled: CompiledQuery,
    max_rows: int = 5000,
    offset: int = 0,
) -> ExecutionResult:
    """Execute an AST-guarded query against a DuckDB snapshot (for local fixtures/benchmarks)."""
    guard = inspect_sql_ast(compiled.sql, dialect="duckdb")
    if not guard.allowed:
        raise PermissionError(guard.error or "SQL rejected by AST guard")

    duck_sql, values = _bind_positional_for_duckdb(compiled.sql, compiled.params)
    cursor = conn.execute(duck_sql, values)
    columns = [desc[0] for desc in cursor.description]
    all_rows = [dict(zip(columns, row, strict=True)) for row in cursor.fetchall()]
    return _summarize_and_paginate(compiled.control_id, all_rows, max_rows, offset)
