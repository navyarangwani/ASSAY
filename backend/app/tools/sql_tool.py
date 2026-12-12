"""Restricted read-only SQL execution wrapper with batch streaming and resource caps."""

import re
import threading
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any

import duckdb
from sqlalchemy import text
from sqlalchemy.orm import Session

from backend.app.compiler.ast_guard import DEFAULT_ALLOWED_TABLES, inspect_sql_ast
from backend.app.compiler.sql_compiler import CompiledQuery

_MEM_LIMIT_RE = re.compile(r"^\d+(?:KB|MB|GB)$", re.IGNORECASE)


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
    max_rows: int | None,
    offset: int,
) -> ExecutionResult:
    """Compute exact full-population status counts before optional display pagination."""
    counts = dict(Counter(str(r.get("test_status", "UNKNOWN")) for r in all_rows))
    if max_rows is None:
        page = all_rows[offset:] if offset > 0 else all_rows
    else:
        page = all_rows[offset : offset + max_rows]
    return ExecutionResult(
        control_id=control_id,
        rows=page,
        total_rows=len(all_rows),
        truncated=(offset + len(page)) < len(all_rows),
        counts_summary=counts,
    )


def _guard_query(
    compiled: CompiledQuery,
    *,
    dialect: str,
    allowed_tables: frozenset[str] | None = None,
) -> None:
    guard = inspect_sql_ast(
        compiled.sql,
        dialect=dialect,
        allowed_tables=allowed_tables if allowed_tables is not None else DEFAULT_ALLOWED_TABLES,
    )
    if not guard.allowed:
        raise PermissionError(guard.error or "SQL rejected by AST guard")


def stream_readonly_postgres(
    session: Session,
    compiled: CompiledQuery,
    *,
    batch_size: int = 2000,
    timeout_seconds: int = 30,
    allowed_tables: frozenset[str] | None = None,
) -> Iterator[list[dict[str, Any]]]:
    """Stream AST-guarded query batches from a read-only PostgreSQL transaction session."""
    _guard_query(compiled, dialect="postgres", allowed_tables=allowed_tables)
    session.execute(text(f"SET LOCAL statement_timeout = '{int(timeout_seconds) * 1000}'"))
    result = session.execute(text(compiled.sql), compiled.params)
    columns = list(result.keys())
    while batch := result.fetchmany(batch_size):
        yield [dict(zip(columns, row, strict=True)) for row in batch]


def execute_readonly_postgres(
    session: Session,
    compiled: CompiledQuery,
    timeout_seconds: int = 30,
    max_rows: int | None = None,
    offset: int = 0,
    batch_size: int = 2000,
    allowed_tables: frozenset[str] | None = None,
) -> ExecutionResult:
    """Execute an AST-guarded query on a read-only PostgreSQL session via bounded batches."""
    all_rows: list[dict[str, Any]] = []
    for batch in stream_readonly_postgres(
        session,
        compiled,
        batch_size=batch_size,
        timeout_seconds=timeout_seconds,
        allowed_tables=allowed_tables,
    ):
        all_rows.extend(batch)
    return _summarize_and_paginate(compiled.control_id, all_rows, max_rows, offset)


def _bind_positional_for_duckdb(sql: str, params: dict[str, Any]) -> tuple[str, list[Any]]:
    ordered_values: list[Any] = []

    def _repl(match: re.Match[str]) -> str:
        key = match.group(1)
        ordered_values.append(params[key])
        return "?"

    converted = re.sub(r":([a-zA-Z_][a-zA-Z0-9_]*)", _repl, sql)
    return converted, ordered_values


def stream_readonly_duckdb(
    conn: duckdb.DuckDBPyConnection,
    compiled: CompiledQuery,
    *,
    batch_size: int = 2000,
    timeout_seconds: float = 30.0,
    memory_limit: str = "512MB",
    allowed_tables: frozenset[str] | None = None,
) -> Iterator[list[dict[str, Any]]]:
    """Stream AST-guarded query batches from DuckDB under timeout and memory caps."""
    _guard_query(compiled, dialect="duckdb", allowed_tables=allowed_tables)
    if not _MEM_LIMIT_RE.match(memory_limit):
        raise ValueError(f"Invalid DuckDB memory_limit specification: {memory_limit!r}")

    conn.execute(f"SET memory_limit = '{memory_limit}'")
    duck_sql, values = _bind_positional_for_duckdb(compiled.sql, compiled.params)

    timed_out = threading.Event()

    def _on_timeout() -> None:
        timed_out.set()
        conn.interrupt()

    timer = threading.Timer(float(timeout_seconds), _on_timeout)
    timer.start()
    try:
        cursor = conn.execute(duck_sql, values)
        columns = [desc[0] for desc in cursor.description]
        while batch := cursor.fetchmany(batch_size):
            yield [dict(zip(columns, row, strict=True)) for row in batch]
    except duckdb.InterruptException as exc:
        if timed_out.is_set():
            raise TimeoutError(f"DuckDB query timeout exceeded after {timeout_seconds}s.") from exc
        raise
    finally:
        timer.cancel()


def execute_readonly_duckdb(
    conn: duckdb.DuckDBPyConnection,
    compiled: CompiledQuery,
    max_rows: int | None = None,
    offset: int = 0,
    batch_size: int = 2000,
    timeout_seconds: float = 30.0,
    memory_limit: str = "512MB",
    allowed_tables: frozenset[str] | None = None,
) -> ExecutionResult:
    """Execute an AST-guarded query against DuckDB via bounded streaming batches."""
    all_rows: list[dict[str, Any]] = []
    for batch in stream_readonly_duckdb(
        conn,
        compiled,
        batch_size=batch_size,
        timeout_seconds=timeout_seconds,
        memory_limit=memory_limit,
        allowed_tables=allowed_tables,
    ):
        all_rows.extend(batch)
    return _summarize_and_paginate(compiled.control_id, all_rows, max_rows, offset)
