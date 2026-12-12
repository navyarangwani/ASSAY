"""Stage 1 E2E tests across ASSAYBench, ControlIR compiler, fixtures, and scoring."""

import json
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path

import duckdb

from assaybench.generators.p2p_generator import GeneratorConfig, generate_dataset
from assaybench.metrics.scoring import score_predictions
from assaybench.schemas.p2p_tables import create_p2p_tables_duckdb
from backend.app.compiler.control_ir import (
    ApplicabilitySpec,
    ControlIR,
    ControlRequirement,
    PopulationSpec,
    Predicate,
    SourceRef,
)
from backend.app.compiler.sql_compiler import CompiledQuery, compile_control_ir
from backend.app.services.reconciliation import reconcile_classifications
from backend.app.tools.sql_tool import execute_readonly_duckdb


def _all_four_irs() -> list[ControlIR]:
    return [
        ControlIR(
            control_id="P2P-001",
            family="threshold",
            source=SourceRef(
                policy_id="POLICY-001",
                policy_version=1,
                page=1,
                section="4.1",
                clause="POs > INR 500000 require two distinct authorized approvals.",
            ),
            objective="Dual approval above threshold",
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
                relationship="po_approvals",
                field="employee_id",
                operator="gte",
                value=2,
            ),
        ),
        ControlIR(
            control_id="P2P-002",
            family="segregation_of_duties",
            source=SourceRef(
                policy_id="POLICY-001",
                policy_version=1,
                page=1,
                section="4.2",
                clause="Requester cannot approve their own PO.",
            ),
            objective="Segregation of duties",
            population=PopulationSpec(entity="purchase_order", primary_key="po_id"),
            requirement=ControlRequirement(operation="not_exists", relationship="po_approvals"),
        ),
        ControlIR(
            control_id="P2P-003",
            family="temporal_ordering",
            source=SourceRef(
                policy_id="POLICY-001",
                policy_version=1,
                page=1,
                section="4.3",
                clause="Approvals must occur before PO issuance.",
            ),
            objective="Pre-issuance approval",
            population=PopulationSpec(entity="purchase_order", primary_key="po_id"),
            requirement=ControlRequirement(operation="before", relationship="po_approvals"),
        ),
        ControlIR(
            control_id="P2P-004",
            family="temporal_ordering",
            source=SourceRef(
                policy_id="POLICY-001",
                policy_version=1,
                page=1,
                section="4.4",
                clause="Payments must not precede goods receipt.",
            ),
            objective="Receipt before payment",
            population=PopulationSpec(entity="payment_allocation", primary_key="allocation_id"),
            requirement=ControlRequirement(operation="after", relationship="goods_receipts"),
        ),
    ]


def test_generator_reproducibility_clean_set_and_fk_integrity(tmp_path: Path) -> None:
    dir_a = tmp_path / "run_a"
    dir_b = tmp_path / "run_b"
    m1 = generate_dataset(GeneratorConfig(seed=42, scenario="small"), dir_a)
    m2 = generate_dataset(GeneratorConfig(seed=42, scenario="small"), dir_b)

    assert m1["ground_truth_sha256"] == m2["ground_truth_sha256"]
    assert m1["total_labels"] == m2["total_labels"]
    assert m1["planted_fail_count"] > 0

    # Clean dataset must have zero unintended FAILs
    clean_dir = tmp_path / "clean"
    m_clean = generate_dataset(
        GeneratorConfig(seed=42, scenario="clean", purchase_orders=200), clean_dir
    )
    assert m_clean["planted_fail_count"] == 0

    # Verify zero orphan foreign keys in generated DuckDB
    conn = duckdb.connect(str(dir_a / m1["db_file"]), read_only=True)
    orphan_approvals = conn.execute(
        "SELECT COUNT(*) FROM po_approvals a "
        "LEFT JOIN purchase_orders p ON p.po_id = a.po_id WHERE p.po_id IS NULL"
    ).fetchone()[0]
    orphan_allocs = conn.execute(
        "SELECT COUNT(*) FROM payment_allocations pa "
        "LEFT JOIN invoices i ON i.invoice_id = pa.invoice_id WHERE i.invoice_id IS NULL"
    ).fetchone()[0]
    conn.close()
    assert orphan_approvals == 0
    assert orphan_allocs == 0


def test_compiler_matches_assaybench_ground_truth_100_percent(tmp_path: Path) -> None:
    manifest = generate_dataset(GeneratorConfig(seed=42, scenario="small"), tmp_path)
    labels = json.loads(
        (tmp_path / f"{manifest['dataset_id']}_{manifest['scenario']}_labels.json").read_text(
            encoding="utf-8"
        )
    )
    conn = duckdb.connect(str(tmp_path / manifest["db_file"]), read_only=True)

    predictions: list[dict[str, object]] = []
    for ir in _all_four_irs():
        compiled = compile_control_ir(ir, dialect="duckdb")
        res = execute_readonly_duckdb(conn, compiled)
        assert reconcile_classifications(res.rows).valid
        for row in res.rows:
            predictions.append(
                {
                    "rule_id": ir.control_id,
                    "entity_ids": [row["entity_id"]],
                    "predicted_status": row["test_status"],
                }
            )
    # Verify pagination caps detail rows without altering full-population counts_summary
    res_page = execute_readonly_duckdb(
        conn, compile_control_ir(_all_four_irs()[1], dialect="duckdb"), max_rows=50
    )
    assert res_page.total_rows == 200
    assert res_page.truncated is True
    assert len(res_page.rows) == 50
    assert sum(res_page.counts_summary.values()) == 200
    conn.close()

    metrics = score_predictions(labels, predictions)
    assert metrics["precision"] == 1.0
    assert metrics["recall"] == 1.0
    assert metrics["f1"] == 1.0
    assert metrics["decision_coverage"] == 1.0
    assert metrics["fp"] == 0 and metrics["fn"] == 0


def test_po_amendment_point_in_time_and_unknown_completeness() -> None:
    conn = duckdb.connect(":memory:")
    create_p2p_tables_duckdb(conn, with_primary_keys=False)

    t0 = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
    conn.executemany(
        "INSERT INTO employees VALUES (?, 'Ops', 'ACTIVE', 'APPROVER')",
        [("E1",), ("E2",), ("REQ",)],
    )
    conn.executemany(
        "INSERT INTO employee_authorizations VALUES (?, ?, 'APPROVER', ?, ?, NULL)",
        [
            ("A1", "E1", Decimal("1000000"), t0 - timedelta(days=5)),
            ("A2", "E2", Decimal("1000000"), t0 - timedelta(days=5)),
        ],
    )
    # PO initially 400k, amended to 700k before issuance -> eligible (>500k), needs 2 approvers
    conn.execute(
        "INSERT INTO purchase_orders VALUES "
        "('PO-AMEND', 'PR1', 'V1', 'REQ', 400000, 'INR', ?, ?, 'ISSUED')",
        [t0, t0],
    )
    conn.execute(
        "INSERT INTO po_amendments VALUES ('AMD-1', 'PO-AMEND', 400000, 700000, ?)",
        [t0 - timedelta(hours=3)],
    )
    conn.execute(
        "INSERT INTO po_approvals VALUES ('AP-1', 'PO-AMEND', 'E1', ?, 'APPROVED')",
        [t0 - timedelta(hours=1)],
    )

    ir = _all_four_irs()[0]
    compiled = compile_control_ir(ir, dialect="duckdb")
    res_complete = execute_readonly_duckdb(conn, compiled)
    assert res_complete.rows == [
        {"entity_id": "PO-AMEND", "observed_count": 1, "test_status": "FAIL"}
    ]

    # When approval history is incomplete, missing approvals must yield UNKNOWN, never FAIL
    incomplete_params = {**compiled.params, "history_complete": False}
    res_unknown = execute_readonly_duckdb(
        conn,
        CompiledQuery(compiled.control_id, compiled.sql, incomplete_params, compiled.entity_type),
    )
    assert res_unknown.rows == [
        {"entity_id": "PO-AMEND", "observed_count": 1, "test_status": "UNKNOWN"}
    ]


def test_scoring_prevents_abstention_gaming_and_zero_division() -> None:
    assert score_predictions([], [])["precision"] == 0.0
    gt = [
        {"rule_id": "P2P-001", "entity_ids": ["PO-1"], "expected_status": "FAIL"},
        {"rule_id": "P2P-001", "entity_ids": ["PO-2"], "expected_status": "PASS"},
    ]
    preds = [
        {"rule_id": "P2P-001", "entity_ids": ["PO-1"], "predicted_status": "UNKNOWN"},
        {"rule_id": "P2P-001", "entity_ids": ["PO-2"], "predicted_status": "PASS"},
    ]
    m = score_predictions(gt, preds)
    assert m["abstained"] == 1
    assert m["fn"] == 1
    assert m["recall"] == 0.0
    assert m["decision_coverage"] == 0.5
