"""Pre-flight Data Quality Assessment (11 checks, Part 29) with control-scoped completeness."""

from dataclasses import dataclass, field

import duckdb

from backend.app.compiler.control_ir import ControlIR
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
    domain_completeness: dict[str, bool] = field(default_factory=dict)

    def complete_for_control(self, ir: ControlIR) -> bool:
        """Return control-specific completeness without hiding missing control dependencies."""
        if self.blocking_errors:
            return False
        if not self.history_complete and not self.domain_completeness:
            return False
        if ir.family == "threshold" or ir.requirement.operation == "count_distinct":
            return self.domain_completeness.get("approvals", True) and self.domain_completeness.get(
                "authorizations", True
            )
        if ir.family == "segregation_of_duties":
            return self.domain_completeness.get("approvals", True)
        if ir.family == "temporal_ordering":
            if ir.population.entity == "purchase_order":
                return self.domain_completeness.get("approvals", True)
            if ir.population.entity == "payment_allocation":
                return self.domain_completeness.get("receipts", True)
        return self.history_complete


def _scalar_int(conn: duckdb.DuckDBPyConnection, sql: str) -> int:
    row = conn.execute(sql).fetchone()
    return int(row[0]) if row is not None else 0


def _tbl(mappings: dict[str, str] | None, logical: str, default: str) -> str:
    if not mappings:
        return default
    val = mappings.get(logical)
    if val and "." not in val:
        return val
    return default


def _col(mappings: dict[str, str] | None, logical: str, default: str) -> str:
    if not mappings:
        return default
    val = mappings.get(logical)
    return val.split(".")[-1] if val else default


def assess_p2p_data_quality_duckdb(
    conn: duckdb.DuckDBPyConnection,
    schema: SchemaInspection,
    expected_po_count: int | None = None,
    expected_months: int | None = None,
    mappings: dict[str, str] | None = None,
) -> DataQualityReport:
    """Run all 11 Part 29 data-quality checks against a DuckDB snapshot."""
    results: list[DataQualityCheckResult] = []

    po_tbl = _tbl(mappings, "purchase_order", "purchase_orders")
    apr_tbl = _tbl(mappings, "po_approvals", "po_approvals")
    auth_tbl = _tbl(mappings, "employee_authorizations", "employee_authorizations")
    pa_tbl = _tbl(mappings, "payment_allocation", "payment_allocations")
    gr_tbl = _tbl(mappings, "goods_receipts", "goods_receipts")

    po_pk = _col(mappings, "purchase_order.po_id", "po_id")
    po_amt = _col(mappings, "purchase_order.amount", "amount")
    po_issued = _col(mappings, "purchase_order.issued_at", "issued_at")
    po_curr = _col(mappings, "purchase_order.currency", "currency")
    apr_po = _col(mappings, "po_approvals.po_id", "po_id")
    apr_at = _col(mappings, "po_approvals.approved_at", "approved_at")
    apr_id = _col(mappings, "po_approvals.approval_id", "approval_id")

    required_tables = {po_tbl, apr_tbl, auth_tbl, pa_tbl}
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
            checks=results,
            history_complete=False,
            blocking_errors=[f"Missing: {missing}"],
            domain_completeness={"approvals": False, "authorizations": False, "receipts": False},
        )

    # 2. Unique primary keys
    dup_po = _scalar_int(conn, f"SELECT COUNT(*) - COUNT(DISTINCT {po_pk}) FROM {po_tbl}")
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
        f"SELECT COUNT(*) FROM {apr_tbl} a "
        f"LEFT JOIN {po_tbl} p ON p.{po_pk} = a.{apr_po} WHERE p.{po_pk} IS NULL",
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
    null_ts = _scalar_int(conn, f"SELECT COUNT(*) FROM {apr_tbl} WHERE {apr_at} IS NULL")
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
        conn, f"SELECT COUNT(*) FROM {po_tbl} WHERE {po_amt} IS NULL OR {po_amt} < 0"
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
    null_dates = _scalar_int(conn, f"SELECT COUNT(*) FROM {po_tbl} WHERE {po_issued} IS NULL")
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
        f"SELECT COUNT(*) FROM {po_tbl} WHERE {po_curr} IS NULL OR LENGTH({po_curr}) <> 3",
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
        conn, f"SELECT COUNT(DISTINCT DATE_TRUNC('month', {po_issued})) FROM {po_tbl}"
    )
    min_months = expected_months if expected_months is not None else 1
    period_ok = months >= min_months
    results.append(
        DataQualityCheckResult(
            "period",
            period_ok,
            (
                DataQualitySeverity.WARNING
                if expected_months is not None and not period_ok
                else DataQualitySeverity.INFORMATIONAL
            ),
            f"Distinct months covered: {months} (expected >= {min_months})",
        )
    )

    # 9. Duplicate export rows (duplicate approval IDs)
    dup_apr = _scalar_int(conn, f"SELECT COUNT(*) - COUNT(DISTINCT {apr_id}) FROM {apr_tbl}")
    results.append(
        DataQualityCheckResult(
            "duplicate_records",
            dup_apr == 0,
            DataQualitySeverity.WARNING,
            f"Repeated approval export rows: {dup_apr}",
        )
    )

    # 10. Source reconciliation
    actual_pos = _scalar_int(conn, f"SELECT COUNT(*) FROM {po_tbl}")
    reconciled = expected_po_count is None or actual_pos == expected_po_count
    results.append(
        DataQualityCheckResult(
            "source_reconciliation",
            reconciled,
            DataQualitySeverity.BLOCKING if not reconciled else DataQualitySeverity.INFORMATIONAL,
            f"PO count={actual_pos}"
            + (f" vs manifest={expected_po_count}" if expected_po_count is not None else ""),
        )
    )

    # 11. Operational & partial-export completeness (approvals, authorizations, receipts)
    apr_cnt = _scalar_int(conn, f"SELECT COUNT(*) FROM {apr_tbl}")
    apr_distinct_pos = _scalar_int(conn, f"SELECT COUNT(DISTINCT {apr_po}) FROM {apr_tbl}")
    auth_cnt = _scalar_int(conn, f"SELECT COUNT(*) FROM {auth_tbl}")
    pa_cnt = _scalar_int(conn, f"SELECT COUNT(*) FROM {pa_tbl}")
    gr_cnt = _scalar_int(conn, f"SELECT COUNT(*) FROM {gr_tbl}") if gr_tbl in schema.tables else 0

    approvals_ratio_ok = actual_pos <= 10 or apr_distinct_pos >= max(1, int(actual_pos * 0.5))
    approvals_complete = (
        (actual_pos == 0 or (apr_cnt > 0 and approvals_ratio_ok))
        and orphan_apr == 0
        and null_ts == 0
        and dup_apr == 0
        and period_ok
    )
    authorizations_complete = (actual_pos == 0 or auth_cnt > 0) and period_ok
    receipts_complete = (pa_cnt == 0 or gr_cnt > 0) and period_ok

    op_complete = approvals_complete and authorizations_complete and receipts_complete
    results.append(
        DataQualityCheckResult(
            "operational_completeness",
            op_complete,
            DataQualitySeverity.WARNING,
            f"POs={actual_pos}, ApprovalPOs={apr_distinct_pos}, Auths={auth_cnt}, "
            f"Allocations={pa_cnt}, Receipts={gr_cnt}",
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
        checks=results,
        history_complete=history_complete,
        blocking_errors=blocking,
        domain_completeness={
            "approvals": approvals_complete and not blocking,
            "authorizations": authorizations_complete and not blocking,
            "receipts": receipts_complete and not blocking,
        },
    )
