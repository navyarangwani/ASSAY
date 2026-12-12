"""Exhaustive Wave 2 tests covering Blockers 04-05, High 10, 15-17, and Medium 18."""

import json
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from unittest.mock import patch

import duckdb
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from assaybench.generators.p2p_generator import GeneratorConfig, generate_dataset
from assaybench.metrics.scoring import score_predictions
from assaybench.schemas.p2p_tables import create_p2p_tables_duckdb
from backend.app.agents.query_repair import execute_control_with_repair
from backend.app.agents.test_designer import TestDesignerAgent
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
from backend.app.config.settings import get_settings
from backend.app.db.session import get_app_db
from backend.app.main import app
from backend.app.models.app_models import (
    AuditRun,
    Base,
    Classification,
    Control,
    ControlRun,
    ControlVersion,
    Dataset,
    DatasetSnapshot,
    Finding,
    Policy,
    PolicyVersion,
    User,
    Workspace,
    WorkspaceMembership,
)
from backend.app.orchestration.graph import run_audit_graph
from backend.app.schemas.enums import ExecutionErrorCode, RunStatus
from backend.app.services.auth import issue_access_token
from backend.app.services.budget_tracker import BudgetTracker
from backend.app.services.data_quality import assess_p2p_data_quality_duckdb
from backend.app.services.reconciliation import reconcile_classifications
from backend.app.services.storage import sha256_file
from backend.app.tools.schema_tool import inspect_schema_duckdb
from backend.app.tools.sql_tool import execute_readonly_duckdb


def _make_sqlite_factory() -> sessionmaker[Session]:
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def _seed_20k_plus_db(path: Path, count: int) -> None:
    conn = duckdb.connect(str(path))
    create_p2p_tables_duckdb(conn, with_primary_keys=False)
    t0 = datetime(2026, 6, 1, 10, 0, tzinfo=UTC)
    conn.execute("INSERT INTO employees VALUES ('REQ', 'Ops', 'ACTIVE', 'REQUESTER')")
    conn.execute("INSERT INTO employees VALUES ('APR1', 'Ops', 'ACTIVE', 'APPROVER')")
    conn.execute(
        f"INSERT INTO purchase_orders "
        f"SELECT 'PO-' || LPAD(CAST(i AS VARCHAR), 6, '0'), 'PR1', 'V1', 'REQ', "
        f"100000, 'INR', TIMESTAMP '2026-06-01 10:00:00+00', "
        f"TIMESTAMP '2026-06-01 11:00:00+00', 'ISSUED' "
        f"FROM range(1, {count + 1}) t(i)"
    )
    if count > 1:
        conn.execute(
            f"INSERT INTO po_approvals "
            f"SELECT 'AP-' || LPAD(CAST(i AS VARCHAR), 6, '0'), "
            f"'PO-' || LPAD(CAST(i AS VARCHAR), 6, '0'), 'APR1', "
            f"TIMESTAMP '2026-06-01 09:00:00+00', 'APPROVED' "
            f"FROM range(1, {count}) t(i)"
        )
    last_po = f"PO-{count:06d}"
    conn.execute(
        "INSERT INTO po_approvals VALUES (?, ?, 'REQ', ?, 'APPROVED')",
        [f"AP-{count:06d}", last_po, t0 - timedelta(hours=1)],
    )
    conn.close()


def test_wave2_full_population_20001_preserves_last_failing_row(tmp_path: Path) -> None:
    for pop_n in (19999, 20000, 20001):
        db_file = tmp_path / f"pop_{pop_n}.duckdb"
        _seed_20k_plus_db(db_file, pop_n)
        digest = sha256_file(db_file)

        SessionLocal = _make_sqlite_factory()
        with SessionLocal() as db:
            db.add(Workspace(id="WS-1", name="Acme"))
            db.add(Policy(id="POL-1", workspace_id="WS-1", title="P2P"))
            db.add(
                PolicyVersion(
                    id="PV-1",
                    policy_id="POL-1",
                    workspace_id="WS-1",
                    version=1,
                    sha256="p1",
                    storage_uri="file:///p1",
                    page_count=1,
                )
            )
            db.add(
                Control(
                    id="POL-1:P2P-002",
                    workspace_id="WS-1",
                    policy_id="POL-1",
                    family="segregation_of_duties",
                )
            )
            db.add(
                ControlVersion(
                    id="CV-1",
                    control_id="POL-1:P2P-002",
                    policy_version_id="PV-1",
                    version=1,
                    ir_payload={
                        "control_id": "P2P-002",
                        "control_version": 1,
                        "family": "segregation_of_duties",
                        "source": {
                            "policy_id": "POL-1",
                            "policy_version": 1,
                            "page": 1,
                            "section": "4.2",
                            "clause": "Requester cannot approve PO.",
                        },
                        "objective": "SoD",
                        "population": {"entity": "purchase_order", "primary_key": "po_id"},
                        "requirement": {"operation": "not_exists", "relationship": "po_approvals"},
                        "status": "VALIDATED",
                    },
                    status="VALIDATED",
                )
            )
            db.add(Dataset(id="DS-1", workspace_id="WS-1", name="scale"))
            db.add(
                DatasetSnapshot(
                    id="SNAP-1",
                    dataset_id="DS-1",
                    workspace_id="WS-1",
                    version=1,
                    schema_name="main",
                    schema_fingerprint="fp",
                    content_hash=digest,
                    manifest={"duckdb_path": str(db_file), "purchase_orders": pop_n},
                )
            )
            db.add(
                AuditRun(
                    id="RUN-1",
                    workspace_id="WS-1",
                    policy_version_id="PV-1",
                    dataset_snapshot_id="SNAP-1",
                    idempotency_key="k1",
                    status=RunStatus.CREATED.value,
                    budget_profile="DEMO",
                    budget_used={},
                )
            )
            db.commit()

            state = run_audit_graph(db, run_id="RUN-1")
            assert state["status"] == RunStatus.REVIEWING.value

            cr = db.execute(select(ControlRun)).scalar_one()
            assert cr.eligible_count == pop_n
            cls_total = db.execute(select(func.count(Classification.id))).scalar_one()
            assert cls_total == pop_n

            last_po = f"PO-{pop_n:06d}"
            findings = db.execute(select(Finding)).scalars().all()
            assert len(findings) == 1
            assert findings[0].entity_ids == [last_po]

    bad = reconcile_classifications(
        [{"entity_id": "PO-1", "test_status": "PASS"}],
        total_rows=2,
        truncated=True,
    )
    assert not bad.valid
    mismatch = reconcile_classifications(
        [{"entity_id": "PO-1", "test_status": "PASS"}],
        expected_population_keys={"PO-1", "PO-2"},
    )
    assert not mismatch.valid


def test_wave2_expired_exceptions_and_incomplete_partial_histories() -> None:
    conn = duckdb.connect(":memory:")
    create_p2p_tables_duckdb(conn, with_primary_keys=False)
    t_po = datetime(2026, 6, 1, 10, 0, tzinfo=UTC)
    conn.executemany(
        "INSERT INTO employees VALUES (?, 'Ops', 'ACTIVE', 'APPROVER')",
        [("E1",), ("REQ",)],
    )
    conn.execute(
        "INSERT INTO employee_authorizations VALUES "
        "('A1', 'E1', 'APPROVER', 2000000, TIMESTAMP '2019-01-01 00:00:00+00', NULL)"
    )
    conn.executemany(
        "INSERT INTO purchase_orders VALUES (?, 'PR', 'V1', 'REQ', 700000, 'INR', ?, ?, 'ISSUED')",
        [
            ("PO-EXPIRED", t_po, t_po),
            ("PO-FUTURE", t_po, t_po),
            ("PO-VALID", t_po, t_po),
        ],
    )
    conn.executemany(
        "INSERT INTO approved_exceptions VALUES "
        "(?, 'purchase_order', ?, 'P2P-001', 'E1', ?, ?, 'w')",
        [
            (
                "EX-OLD",
                "PO-EXPIRED",
                datetime(2020, 1, 1, tzinfo=UTC),
                datetime(2020, 2, 28, tzinfo=UTC),
            ),
            ("EX-FUT", "PO-FUTURE", datetime(2027, 1, 1, tzinfo=UTC), None),
            (
                "EX-OK",
                "PO-VALID",
                datetime(2026, 5, 1, tzinfo=UTC),
                datetime(2026, 7, 1, tzinfo=UTC),
            ),
        ],
    )

    ir_p01 = ControlIR(
        control_id="P2P-001",
        family="threshold",
        source=SourceRef(
            policy_id="POL",
            policy_version=1,
            page=1,
            section="4.1",
            clause="Two approvals > 500k.",
        ),
        objective="Threshold",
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
    )
    q1 = compile_control_ir(ir_p01, dialect="duckdb")
    statuses = {r["entity_id"]: r["test_status"] for r in execute_readonly_duckdb(conn, q1).rows}
    assert statuses["PO-EXPIRED"] == "FAIL"
    assert statuses["PO-FUTURE"] == "FAIL"
    assert statuses["PO-VALID"] == "EXEMPT"

    ir_p02 = ControlIR(
        control_id="P2P-002",
        family="segregation_of_duties",
        source=SourceRef(policy_id="POL", policy_version=1, page=1, section="4.2", clause="SoD."),
        objective="SoD",
        population=PopulationSpec(entity="purchase_order", primary_key="po_id"),
        requirement=ControlRequirement(operation="not_exists", relationship="po_approvals"),
    )
    q2 = compile_control_ir(ir_p02, dialect="duckdb")
    q2_inc = CompiledQuery(
        q2.control_id, q2.sql, {**q2.params, "history_complete": False}, q2.entity_type
    )
    assert all(r["test_status"] == "UNKNOWN" for r in execute_readonly_duckdb(conn, q2_inc).rows)

    conn2 = duckdb.connect(":memory:")
    create_p2p_tables_duckdb(conn2, with_primary_keys=False)
    conn2.execute(
        "INSERT INTO employees VALUES "
        "('REQ', 'Ops', 'ACTIVE', 'REQUESTER'), ('E1', 'Ops', 'ACTIVE', 'APPROVER')"
    )
    conn2.execute(
        "INSERT INTO employee_authorizations VALUES "
        "('A1', 'E1', 'APPROVER', 1000000, TIMESTAMP '2026-01-01 00:00:00+00', NULL)"
    )
    conn2.execute(
        "INSERT INTO purchase_orders SELECT 'PO-' || i, 'PR', 'V1', 'REQ', 100000, 'INR', "
        "TIMESTAMP '2026-06-01 10:00:00+00', TIMESTAMP '2026-06-01 11:00:00+00', 'ISSUED' "
        "FROM range(1, 21) t(i)"
    )
    conn2.execute(
        "INSERT INTO po_approvals VALUES "
        "('AP1', 'PO-1', 'E1', TIMESTAMP '2026-06-01 09:00:00+00', 'APPROVED')"
    )
    dq = assess_p2p_data_quality_duckdb(conn2, inspect_schema_duckdb(conn2))
    assert not dq.history_complete
    assert dq.domain_completeness["approvals"] is False
    assert dq.complete_for_control(ir_p02) is False


def test_wave2_renamed_schema_nonfirst_pk_end_to_end(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ARTIFACT_STORAGE_DIR", str(tmp_path / "artifacts"))
    get_settings.cache_clear()

    renamed_path = tmp_path / "renamed.duckdb"
    conn = duckdb.connect(str(renamed_path))
    conn.execute(
        "CREATE TABLE employees "
        "(employee_id VARCHAR PRIMARY KEY, department VARCHAR, status VARCHAR, role VARCHAR)"
    )
    conn.execute(
        "CREATE TABLE employee_authorizations "
        "(authorization_id VARCHAR PRIMARY KEY, employee_id VARCHAR, role VARCHAR, "
        "approval_limit DECIMAL(18,2), valid_from TIMESTAMPTZ, valid_to TIMESTAMPTZ)"
    )
    conn.execute(
        "CREATE TABLE po_header "
        "(notes VARCHAR, order_id VARCHAR PRIMARY KEY, supplier_ref VARCHAR, requested_by VARCHAR, "
        "net_value DECIMAL(18,2), curr VARCHAR, released_at TIMESTAMPTZ, "
        "ingested_at TIMESTAMPTZ, status VARCHAR)"
    )
    conn.execute(
        "CREATE TABLE po_approvals "
        "(approval_id VARCHAR PRIMARY KEY, po_id VARCHAR, employee_id VARCHAR, "
        "approved_at TIMESTAMPTZ, decision VARCHAR)"
    )
    conn.execute(
        "CREATE TABLE po_amendments "
        "(amendment_id VARCHAR PRIMARY KEY, po_id VARCHAR, prior_value DECIMAL(18,2), "
        "revised_value DECIMAL(18,2), effective_at TIMESTAMPTZ)"
    )
    conn.execute(
        "CREATE TABLE approved_exceptions "
        "(exception_id VARCHAR PRIMARY KEY, entity_type VARCHAR, entity_id VARCHAR, "
        "scope VARCHAR, approver_id VARCHAR, valid_from TIMESTAMPTZ, valid_to TIMESTAMPTZ, "
        "reason VARCHAR)"
    )
    conn.execute(
        "CREATE TABLE payment_allocations "
        "(allocation_id VARCHAR PRIMARY KEY, payment_id VARCHAR, invoice_id VARCHAR, "
        "allocated_amount DECIMAL(18,2))"
    )
    t0 = datetime(2026, 6, 1, 10, 0, tzinfo=UTC)
    conn.execute(
        "INSERT INTO employees VALUES "
        "('REQ', 'Ops', 'ACTIVE', 'REQUESTER'), "
        "('E1', 'Ops', 'ACTIVE', 'APPROVER'), "
        "('E2', 'Ops', 'ACTIVE', 'APPROVER')"
    )
    conn.execute(
        "INSERT INTO employee_authorizations VALUES "
        "('A1', 'E1', 'APPROVER', 2000000, ?, NULL), "
        "('A2', 'E2', 'APPROVER', 2000000, ?, NULL)",
        [t0 - timedelta(days=10), t0 - timedelta(days=10)],
    )
    conn.executemany(
        "INSERT INTO po_header VALUES ('note', ?, 'V1', 'REQ', ?, 'INR', ?, ?, 'ISSUED')",
        [("ORD-FAIL", Decimal("700000.00"), t0, t0), ("ORD-PASS", Decimal("700000.00"), t0, t0)],
    )
    conn.executemany(
        "INSERT INTO po_approvals VALUES (?, ?, ?, ?, 'APPROVED')",
        [
            ("AP1", "ORD-FAIL", "E1", t0 - timedelta(hours=1)),
            ("AP2", "ORD-PASS", "E1", t0 - timedelta(hours=2)),
            ("AP3", "ORD-PASS", "E2", t0 - timedelta(hours=1)),
        ],
    )
    conn.close()

    SessionLocal = _make_sqlite_factory()
    with SessionLocal() as db:
        db.add(Workspace(id="WS-1", name="Acme"))
        db.add(User(id="U-1", email="u1@t", display_name="Analyst"))
        db.add(WorkspaceMembership(workspace_id="WS-1", user_id="U-1", role="ANALYST"))
        db.commit()

    def _override_db():
        with SessionLocal() as s:
            yield s

    app.dependency_overrides[get_app_db] = _override_db
    try:
        with patch("backend.app.api.runs.AppSessionLocal", SessionLocal):
            client = TestClient(app)
            hdr = {
                "Authorization": f"Bearer {issue_access_token('U-1')}",
                "X-Workspace-ID": "WS-1",
            }
            reg = client.post(
                "/api/v1/datasets",
                headers=hdr,
                json={"name": "Renamed ERP", "duckdb_path": str(renamed_path)},
            )
            assert reg.status_code == 201
            ds_info = reg.json()
            schema_resp = client.get(
                f"/api/v1/datasets/{ds_info['dataset_id']}/schema", headers=hdr
            ).json()
            assert schema_resp["tables"]["po_header"]["primary_key"] == ["order_id"]

            clause = (
                b"Section 4.1\nPurchase orders exceeding INR 500000 must receive "
                b"two distinct authorized approvals."
            )
            pol = client.post(
                "/api/v1/policies",
                headers=hdr,
                data={"title": "P2P"},
                files={"file": ("p.txt", clause, "text/plain")},
            ).json()
            run_resp = client.post(
                "/api/v1/runs",
                headers=hdr,
                json={
                    "policy_version_id": pol["policy_version_id"],
                    "dataset_snapshot_id": ds_info["snapshot_id"],
                    "idempotency_key": "renamed-run-1",
                },
            )
            assert run_resp.status_code == 202
            run_id = run_resp.json()["run_id"]
            assert client.get(f"/api/v1/runs/{run_id}", headers=hdr).json()["status"] == "REVIEWING"
            findings = client.get(f"/api/v1/runs/{run_id}/findings", headers=hdr).json()
            assert [f["entity_ids"] for f in findings] == [["ORD-FAIL"]]
    finally:
        app.dependency_overrides.clear()
        get_settings.cache_clear()


def test_wave2_strict_compiler_all_any_currency_temporal_and_timeout() -> None:
    ir_all = ControlIR(
        control_id="C-ALL",
        family="segregation_of_duties",
        source=SourceRef(policy_id="P", policy_version=1, page=1, section="1", clause="SoD rule."),
        objective="SoD",
        population=PopulationSpec(entity="purchase_order", primary_key="po_id"),
        applicability=ApplicabilitySpec(
            mode="all",
            predicates=[
                Predicate(
                    field="purchase_order.amount", operator="gt", value=500000, currency="INR"
                ),
                Predicate(field="purchase_order.vendor_id", operator="eq", value="V-VIP"),
            ],
        ),
        requirement=ControlRequirement(operation="not_exists", relationship="po_approvals"),
    )
    ir_any = ir_all.model_copy(
        update={"applicability": ir_all.applicability.model_copy(update={"mode": "any"})}
    )
    q_all = compile_control_ir(ir_all, dialect="duckdb")
    q_any = compile_control_ir(ir_any, dialect="duckdb")
    assert q_all.sql != q_any.sql
    assert "AND" in q_all.sql and "OR" in q_any.sql

    ir_mixed = ir_all.model_copy(
        update={
            "applicability": ApplicabilitySpec(
                mode="all",
                predicates=[
                    Predicate(
                        field="purchase_order.amount", operator="gt", value=100, currency="INR"
                    ),
                    Predicate(
                        field="purchase_order.amount", operator="lt", value=999, currency="USD"
                    ),
                ],
            )
        }
    )
    assert not validate_control_ir(ir_mixed, strict_execution=False).valid
    assert not validate_control_ir(ir_all, strict_execution=True).valid

    ir_before = ControlIR(
        control_id="T1",
        family="temporal_ordering",
        source=SourceRef(policy_id="P", policy_version=1, page=1, section="1", clause="Before"),
        objective="T",
        population=PopulationSpec(entity="purchase_order", primary_key="po_id"),
        requirement=ControlRequirement(operation="before", relationship="po_approvals"),
    )
    ir_after = ir_before.model_copy(
        update={"requirement": ControlRequirement(operation="after", relationship="po_approvals")}
    )
    assert (
        compile_control_ir(ir_before, dialect="duckdb").sql
        != compile_control_ir(ir_after, dialect="duckdb").sql
    )

    conn = duckdb.connect(":memory:")
    create_p2p_tables_duckdb(conn, with_primary_keys=False)
    conn.execute(
        "INSERT INTO purchase_orders "
        "SELECT 'PO-' || i, 'PR', 'V1', 'REQ', 100, 'INR', "
        "TIMESTAMP '2026-06-01 10:00:00+00', TIMESTAMP '2026-06-01 11:00:00+00', 'ISSUED' "
        "FROM range(1, 5001) t(i)"
    )
    schema = inspect_schema_duckdb(conn)
    plan = TestDesignerAgent().design_plan(
        ir_before, {"purchase_order": "purchase_orders", "po_approvals": "po_approvals"}
    )
    timeout_out = execute_control_with_repair(
        ir=ir_before,
        plan=plan,
        schema=schema,
        execute_fn=lambda q: execute_readonly_duckdb(conn, q, timeout_seconds=0.005),
        budget=BudgetTracker.from_profile_name("DEMO"),
        dialect="duckdb",
        override_initial_query=CompiledQuery(
            "T1",
            "SELECT p1.po_id AS entity_id, 'PASS' AS test_status "
            "FROM purchase_orders p1, purchase_orders p2, purchase_orders p3",
            {},
            "purchase_order",
        ),
    )
    assert not timeout_out.succeeded
    assert timeout_out.attempts[-1].error_code == ExecutionErrorCode.QUERY_TIMEOUT


def test_wave2_assaybench_12_months_reproducible_isolation_and_scoring(tmp_path: Path) -> None:
    d1 = tmp_path / "b1"
    d2 = tmp_path / "b2"
    m1 = generate_dataset(GeneratorConfig(seed=42, scenario="small"), d1)
    m2 = generate_dataset(GeneratorConfig(seed=42, scenario="small"), d2)
    assert m1["canonical_data_sha256"] == m2["canonical_data_sha256"]
    assert m1["ground_truth_sha256"] == m2["ground_truth_sha256"]
    assert m1["period_months"] == 12

    conn = duckdb.connect(str(d1 / m1["db_file"]), read_only=True)
    row = conn.execute(
        "SELECT COUNT(DISTINCT DATE_TRUNC('month', issued_at)) FROM purchase_orders"
    ).fetchone()
    conn.close()
    assert row is not None and row[0] == 12

    d_nolbl = tmp_path / "api_iso"
    m_iso = generate_dataset(
        GeneratorConfig(seed=42, scenario="small"), d_nolbl, write_labels=False
    )
    assert "ground_truth_sha256" not in m_iso
    assert not list(d_nolbl.glob("*_labels.json"))

    gt = [{"rule_id": "P2P-001", "entity_ids": ["PO-1"], "expected_status": "FAIL"}]
    preds_excess = [
        {"rule_id": "P2P-001", "entity_ids": ["PO-1"], "predicted_status": "FAIL"},
        {"rule_id": "P2P-001", "entity_ids": ["PO-EXTRA"], "predicted_status": "FAIL"},
    ]
    res = score_predictions(gt, preds_excess)
    assert res["fp"] == 1
    assert res["precision"] == 0.5
    assert res["out_of_population"] == 1

    with pytest.raises(ValueError, match="Duplicate"):
        score_predictions(
            gt,
            [
                {"rule_id": "P2P-001", "entity_ids": ["PO-1"], "predicted_status": "FAIL"},
                {"rule_id": "P2P-001", "entity_ids": ["PO-1"], "predicted_status": "FAIL"},
            ],
        )

    f_base = tmp_path / "base.json"
    f_cand = tmp_path / "cand.json"
    f_base.write_text(
        json.dumps({"precision": 0.8, "recall": 0.9, "f1": 0.85, "decision_coverage": 1.0})
    )
    f_cand.write_text(
        json.dumps({"precision": 1.0, "recall": 1.0, "f1": 1.0, "decision_coverage": 1.0})
    )
    out = subprocess.check_output(
        [
            sys.executable,
            "-m",
            "assaybench.evaluate",
            "compare",
            "--baseline",
            str(f_base),
            "--candidate",
            str(f_cand),
        ],
        text=True,
    )
    parsed = json.loads(out)
    assert parsed["delta"]["precision"] == 0.2
