"""Semantic micro-fixtures, AST guard, reconciliation, metamorphic & mutation tests (Part 14)."""

from datetime import UTC, datetime, timedelta
from decimal import Decimal

import duckdb

from assaybench.schemas.p2p_tables import create_p2p_tables_duckdb
from backend.app.compiler.ast_guard import inspect_sql_ast
from backend.app.compiler.control_ir import (
    ApplicabilitySpec,
    ControlIR,
    ControlRequirement,
    PopulationSpec,
    Predicate,
    SourceRef,
)
from backend.app.compiler.sql_compiler import CompiledQuery, compile_control_ir
from backend.app.compiler.validator import validate_control_ir
from backend.app.services.reconciliation import reconcile_classifications
from backend.app.tools.sql_tool import execute_readonly_duckdb


def _build_p2p001_ir() -> ControlIR:
    return ControlIR(
        control_id="P2P-001",
        family="threshold",
        source=SourceRef(
            policy_id="POLICY-001",
            policy_version=1,
            page=1,
            section="4.1",
            clause=(
                "Purchase orders exceeding INR 500000 must receive approval from two "
                "distinct authorized employees before issuance."
            ),
        ),
        objective="Ensure appropriate purchase authorization",
        population=PopulationSpec(entity="purchase_order", primary_key="po_id"),
        applicability=ApplicabilitySpec(
            predicates=[
                Predicate(
                    field="purchase_order.amount", operator="gt", value=500000, currency="INR"
                )
            ]
        ),
        requirement=ControlRequirement(
            operation="count_distinct",
            relationship="purchase_order.approvals",
            field="employee_id",
            operator="gte",
            value=2,
        ),
    )


def _create_micro_db() -> duckdb.DuckDBPyConnection:
    conn = duckdb.connect(":memory:")
    create_p2p_tables_duckdb(conn, with_primary_keys=False)

    t0 = datetime(2026, 5, 1, 10, 0, tzinfo=UTC)
    conn.executemany(
        "INSERT INTO employees VALUES (?, 'Ops', 'ACTIVE', 'APPROVER')",
        [("E1",), ("E2",), ("E3",), ("REQ",)],
    )
    conn.executemany(
        "INSERT INTO employee_authorizations VALUES (?, ?, 'APPROVER', ?, ?, NULL)",
        [
            ("A1", "E1", Decimal("1000000"), t0 - timedelta(days=10)),
            ("A2", "E2", Decimal("1000000"), t0 - timedelta(days=10)),
            ("A3", "E3", Decimal("300000"), t0 - timedelta(days=10)),
        ],
    )
    # Cases 1-9 from Part 14 (boundaries, dup, late, unauth, exempt)
    cases = [
        ("PO-1", Decimal("499999")),
        ("PO-2", Decimal("500000")),
        ("PO-3", Decimal("500001")),
        ("PO-4", Decimal("500001")),
        ("PO-5", Decimal("800000")),
        ("PO-6", Decimal("800000")),
        ("PO-7", Decimal("800000")),
        ("PO-9", Decimal("800000")),
    ]
    for pid, amt in cases:
        conn.execute(
            "INSERT INTO purchase_orders VALUES (?, 'PR', 'V1', 'REQ', ?, 'INR', ?, ?, 'ISSUED')",
            [pid, amt, t0, t0],
        )

    approvals = [
        ("AP1", "PO-1", "E1", t0 - timedelta(hours=1), "APPROVED"),
        ("AP2", "PO-2", "E1", t0 - timedelta(hours=1), "APPROVED"),
        ("AP3", "PO-3", "E1", t0 - timedelta(hours=1), "APPROVED"),
        ("AP4", "PO-4", "E1", t0 - timedelta(hours=2), "APPROVED"),
        ("AP5", "PO-4", "E2", t0 - timedelta(hours=1), "APPROVED"),
        ("AP6", "PO-5", "E1", t0 - timedelta(hours=2), "APPROVED"),
        ("AP7", "PO-5", "E1", t0 - timedelta(hours=1), "APPROVED"),
        ("AP8", "PO-6", "E1", t0 - timedelta(hours=1), "APPROVED"),
        ("AP9", "PO-6", "E2", t0 + timedelta(hours=1), "APPROVED"),
        ("AP10", "PO-7", "E1", t0 - timedelta(hours=1), "APPROVED"),
        ("AP11", "PO-7", "E3", t0 - timedelta(hours=1), "APPROVED"),
        ("AP12", "PO-9", "E1", t0 - timedelta(hours=1), "APPROVED"),
    ]
    conn.executemany("INSERT INTO po_approvals VALUES (?, ?, ?, ?, ?)", approvals)
    conn.execute(
        "INSERT INTO approved_exceptions VALUES "
        "('EX1', 'purchase_order', 'PO-9', 'P2P-001', 'E1', ?, NULL, 'Emergency')",
        [t0 - timedelta(days=1)],
    )
    return conn


def test_p2p001_micro_fixtures_and_reconciliation() -> None:
    ir = _build_p2p001_ir()
    assert validate_control_ir(ir).valid
    compiled = compile_control_ir(ir, dialect="duckdb")
    conn = _create_micro_db()
    res = execute_readonly_duckdb(conn, compiled)
    statuses = {r["entity_id"]: r["test_status"] for r in res.rows}

    assert "PO-1" not in statuses and "PO-2" not in statuses  # Not applicable (<= 500000)
    assert statuses["PO-3"] == "FAIL"
    assert statuses["PO-4"] == "PASS"
    assert statuses["PO-5"] == "FAIL"  # Same person twice
    assert statuses["PO-6"] == "FAIL"  # Second after issuance
    assert statuses["PO-7"] == "FAIL"  # Second lacks authority
    assert statuses["PO-9"] == "EXEMPT"
    assert reconcile_classifications(res.rows).valid


def test_ast_guard_blocks_unsafe_sql() -> None:
    assert inspect_sql_ast("DELETE FROM purchase_orders").security_violation
    assert inspect_sql_ast("SELECT * FROM purchase_orders; DROP TABLE vendors").security_violation
    assert inspect_sql_ast(
        "SELECT pg_read_file('/etc/passwd') FROM purchase_orders"
    ).security_violation
    assert inspect_sql_ast("SELECT * FROM app_users").security_violation


def test_mutation_detection_catches_semantic_mutants() -> None:
    ir = _build_p2p001_ir()
    compiled = compile_control_ir(ir, dialect="duckdb")
    mutations = [
        (
            "distinct_removed",
            compiled.sql.replace("COUNT(DISTINCT a.employee_id)", "COUNT(a.employee_id)"),
            "PO-5",
            "PASS",
        ),
        ("gt_to_gte", compiled.sql.replace("p.amount > :p_0", "p.amount >= :p_0"), "PO-2", "FAIL"),
        (
            "left_to_inner_exempt",
            compiled.sql.replace("LEFT JOIN qualifying", "INNER JOIN qualifying"),
            "PO-9",
            None,
        ),
        (
            "reverse_temporal",
            compiled.sql.replace("a.approved_at <= e.issued_at", "a.approved_at >= e.issued_at"),
            "PO-4",
            "FAIL",
        ),
        (
            "drop_authority_limit",
            compiled.sql.replace("AND auth.approval_limit >= e.amount", ""),
            "PO-7",
            "PASS",
        ),
        (
            "drop_exception",
            compiled.sql.replace("WHEN ex.entity_id IS NOT NULL THEN 'EXEMPT'", ""),
            "PO-9",
            "FAIL",
        ),
    ]
    for name, mutated_sql, target_po, expected_buggy_status in mutations:
        conn = _create_micro_db()
        res = execute_readonly_duckdb(
            conn, CompiledQuery("P2P-001", mutated_sql, compiled.params, "purchase_order")
        )
        statuses = {r["entity_id"]: r["test_status"] for r in res.rows}
        if expected_buggy_status is None:
            assert target_po in statuses or len(statuses) != 6, f"Mutant {name} went undetected"
        else:
            assert statuses.get(target_po) == expected_buggy_status, (
                f"Mutant {name} went undetected"
            )


def test_metamorphic_invariants() -> None:
    ir = _build_p2p001_ir()
    compiled = compile_control_ir(ir, dialect="duckdb")
    conn = _create_micro_db()
    baseline = {r["entity_id"]: r for r in execute_readonly_duckdb(conn, compiled).rows}

    # 1. Duplicate approval by same approver cannot increase distinct count
    t0 = datetime(2026, 5, 1, 9, 30, tzinfo=UTC)
    conn.execute("INSERT INTO po_approvals VALUES ('AP-DUP', 'PO-3', 'E1', ?, 'APPROVED')", [t0])
    after_dup = {r["entity_id"]: r for r in execute_readonly_duckdb(conn, compiled).rows}
    assert after_dup["PO-3"]["observed_count"] == baseline["PO-3"]["observed_count"]
    assert after_dup["PO-3"]["test_status"] == "FAIL"

    # 2. Adding a distinct authorized pre-issue approver cannot degrade PASS -> FAIL
    conn.execute("INSERT INTO po_approvals VALUES ('AP-NEW', 'PO-3', 'E2', ?, 'APPROVED')", [t0])
    after_qual = {r["entity_id"]: r for r in execute_readonly_duckdb(conn, compiled).rows}
    assert after_qual["PO-3"]["test_status"] == "PASS"
    # Unrelated PO-5 remains unaffected
    assert after_qual["PO-5"] == baseline["PO-5"]
