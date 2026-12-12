"""Pre-flight Data Quality Assessment (11 checks, Part 29) driving UNKNOWN vs FAIL completeness."""

from dataclasses import dataclass, field

import duckdb

from backend.app.schemas.enums import DataQualitySeverity
from backend.app.tools.schema_tool import SchemaInspection


@dataclass(frozen=True)
class DataQualityCheckResult:
    check_name: str
    passed: bool
    severity: DataQualitySeverity
    detail: str


@dataclass
class DataQualityReport:
    checks: list[DataQualityCheckResult] = field(default_factory=list)
    history_complete: bool = True
    blocking_errors: list[str] = field(default_factory=list)


def _scalar_int(conn: duckdb.DuckDBPyConnection, sql: str) -> int:
    row = conn.execute(sql).fetchone()
    return int(row[0]) if row is not None else 0


def assess_p2p_data_quality_duckdb(
    conn: duckdb.DuckDBPyConnection,
    schema: SchemaInspection,
    expected_po_count: int | None = None,
) -> DataQualityReport:
    """Run all 11 Part 29 data-quality checks against a DuckDB snapshot."""
    results: list[DataQualityCheckResult] = []
    required_tables = {
        "purchase_orders",
        "po_approvals",
        "employee_authorizations",
        "payment_allocations",
    }
    missing = sorted(required_tables - set(schema.tables))

    # 1. Schema completeness
    results.append(
        DataQualityCheckResult(
            "schema_completeness",
            len(missing) == 0,
            DataQualitySeverity.BLOCKING,
            "All required P2P tables present" if not missing else f"Missing tables: {missing}",
        )
    )
    if missing:
        return DataQualityReport(
            checks=results, history_complete=False, blocking_errors=[f"Missing: {missing}"]
        )

    # 2. Unique primary keys
    dup_po = _scalar_int(conn, "SELECT COUNT(*) - COUNT(DISTINCT po_id) FROM purchase_orders")
    results.append(
        DataQualityCheckResult(
            "unique_primary_keys",
            dup_po == 0,
            DataQualitySeverity.BLOCKING,
            f"Duplicate PO keys: {dup_po}",
        )
    )

    # 3. Referential integrity
    orphan_apr = _scalar_int(
        conn,
        "SELECT COUNT(*) FROM po_approvals a "
        "LEFT JOIN purchase_orders p ON p.po_id = a.po_id WHERE p.po_id IS NULL",
    )
    results.append(
        DataQualityCheckResult(
            "referential_integrity",
            orphan_apr == 0,
            DataQualitySeverity.WARNING,
            f"Orphan approval references: {orphan_apr}",
        )
    )

    # 4. Null distribution (approval timestamps)
    null_ts = _scalar_int(conn, "SELECT COUNT(*) FROM po_approvals WHERE approved_at IS NULL")
    results.append(
        DataQualityCheckResult(
            "null_distribution",
            null_ts == 0,
            DataQualitySeverity.WARNING,
            f"Missing approval timestamps: {null_ts}",
        )
    )

    # 5. Types (negative/null amounts)
    bad_amt = _scalar_int(
        conn, "SELECT COUNT(*) FROM purchase_orders WHERE amount IS NULL OR amount < 0"
    )
    results.append(
        DataQualityCheckResult(
            "types",
            bad_amt == 0,
            DataQualitySeverity.BLOCKING,
            f"Invalid/negative PO amounts: {bad_amt}",
        )
    )

    # 6. Dates (valid issued_at)
    null_dates = _scalar_int(conn, "SELECT COUNT(*) FROM purchase_orders WHERE issued_at IS NULL")
    results.append(
        DataQualityCheckResult(
            "dates",
            null_dates == 0,
            DataQualitySeverity.WARNING,
            f"Missing PO issuance timestamps: {null_dates}",
        )
    )

    # 7. Currency
    unknown_curr = _scalar_int(
        conn,
        "SELECT COUNT(*) FROM purchase_orders WHERE currency IS NULL OR LENGTH(currency) <> 3",
    )
    results.append(
        DataQualityCheckResult(
            "currency",
            unknown_curr == 0,
            DataQualitySeverity.INFORMATIONAL,
            f"Unrecognized currency codes: {unknown_curr}",
        )
    )

    # 8. Period coverage
    months = _scalar_int(
        conn, "SELECT COUNT(DISTINCT DATE_TRUNC('month', issued_at)) FROM purchase_orders"
    )
    results.append(
        DataQualityCheckResult(
            "period",
            months >= 1,
            DataQualitySeverity.INFORMATIONAL,
            f"Distinct months covered: {months}",
        )
    )

    # 9. Duplicate export rows (duplicate approval IDs)
    dup_apr = _scalar_int(conn, "SELECT COUNT(*) - COUNT(DISTINCT approval_id) FROM po_approvals")
    results.append(
        DataQualityCheckResult(
            "duplicate_records",
            dup_apr == 0,
            DataQualitySeverity.WARNING,
            f"Repeated approval export rows: {dup_apr}",
        )
    )

    # 10. Source reconciliation
    actual_pos = _scalar_int(conn, "SELECT COUNT(*) FROM purchase_orders")
    reconciled = expected_po_count is None or actual_pos == expected_po_count
    results.append(
        DataQualityCheckResult(
            "source_reconciliation",
            reconciled,
            DataQualitySeverity.BLOCKING if not reconciled else DataQualitySeverity.INFORMATIONAL,
            f"PO count={actual_pos}"
            + (f" vs manifest={expected_po_count}" if expected_po_count else ""),
        )
    )

    # 11. Operational completeness (approvals + authorizations non-empty for active POs)
    apr_cnt = _scalar_int(conn, "SELECT COUNT(*) FROM po_approvals")
    auth_cnt = _scalar_int(conn, "SELECT COUNT(*) FROM employee_authorizations")
    op_complete = (actual_pos == 0) or (apr_cnt > 0 and auth_cnt > 0)
    results.append(
        DataQualityCheckResult(
            "operational_completeness",
            op_complete,
            DataQualitySeverity.WARNING,
            f"Approvals={apr_cnt}, Authorizations={auth_cnt}",
        )
    )

    blocking = [
        r.detail for r in results if not r.passed and r.severity == DataQualitySeverity.BLOCKING
    ]
    history_complete = all(
        r.passed
        for r in results
        if r.severity in {DataQualitySeverity.BLOCKING, DataQualitySeverity.WARNING}
    )
    return DataQualityReport(
        checks=results, history_complete=history_complete, blocking_errors=blocking
    )
