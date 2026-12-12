"""Stage 2 tests covering ingestion, Agents 1-4, tool gateway, repair loop, and LangGraph."""

import json
from pathlib import Path

import duckdb
import pymupdf
import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from assaybench.generators.p2p_generator import GeneratorConfig, generate_dataset
from backend.app.agents.ambiguity_detector import resolve_clarification
from backend.app.agents.query_repair import execute_control_with_repair
from backend.app.agents.schema_mapper import SchemaMapperAgent
from backend.app.agents.test_designer import TestDesignerAgent, validate_test_plan
from backend.app.compiler.control_ir import (
    ControlIR,
    ControlRequirement,
    PopulationSpec,
    SourceRef,
)
from backend.app.compiler.sql_compiler import CompiledQuery
from backend.app.models.app_models import (
    AuditRun,
    Base,
    Dataset,
    DatasetSnapshot,
    ExecutionAttempt,
    Workspace,
)
from backend.app.orchestration.graph import run_audit_graph
from backend.app.providers.llm import ModelProviderAdapter
from backend.app.schemas.enums import ExecutionErrorCode, Role, RunStatus
from backend.app.services.budget_tracker import BudgetTracker
from backend.app.services.data_quality import assess_p2p_data_quality_duckdb
from backend.app.services.ingestion import extract_document_pages, ingest_policy_document
from backend.app.tools.gateway import GatewayContext, ToolGateway
from backend.app.tools.schema_tool import inspect_schema_duckdb
from backend.app.tools.sql_tool import execute_readonly_duckdb


def _make_app_db() -> Session:
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    return Session(engine)


def test_ingestion_rejects_image_only_pdf_and_extracts_valid_pdf(tmp_path: Path) -> None:
    # Blank image-only PDF must be rejected with OCR unsupported
    blank_doc = pymupdf.open()
    blank_doc.new_page()
    blank_bytes = blank_doc.tobytes()
    blank_doc.close()
    with pytest.raises(ValueError, match="OCR is unsupported"):
        extract_document_pages("scan.pdf", blank_bytes)

    # Valid readable PDF
    doc = pymupdf.open()
    page = doc.new_page()
    page.insert_text(
        (72, 72), "Section 4.1\nPurchase orders exceeding INR 500000 must receive two approvals."
    )
    pdf_bytes = doc.tobytes()
    doc.close()

    db = _make_app_db()
    db.add(Workspace(id="WS-1", name="Acme"))
    db.commit()
    res1 = ingest_policy_document(
        db, workspace_id="WS-1", title="P2P", filename="p2p.pdf", content=pdf_bytes
    )
    res2 = ingest_policy_document(
        db,
        workspace_id="WS-1",
        title="P2P",
        filename="p2p.pdf",
        content=pdf_bytes,
        policy_id=res1.policy_id,
    )
    assert res1.reused is False
    assert res2.reused is True
    assert res1.coverage_report["TESTABLE_CONTROL"] == 1


def test_gateway_enforces_agent_allowlists() -> None:
    gw = ToolGateway()
    gw.register("run_sql", lambda: "ok")
    ctx = GatewayContext("RUN-1", "WS-1", "U-1", Role.SERVICE_ACCOUNT, "assay-policy-interpreter")
    with pytest.raises(PermissionError):
        gw.invoke(ctx, "run_sql")


def test_renamed_schema_mapping_and_data_quality_preflight(tmp_path: Path) -> None:
    conn = duckdb.connect(":memory:")
    conn.execute(
        "CREATE TABLE po_header "
        "(order_id VARCHAR, supplier_ref VARCHAR, net_value DECIMAL(18,2), released_at TIMESTAMPTZ)"
    )
    schema = inspect_schema_duckdb(conn, allowed_tables=None)

    def _mock_transport(model: str, sys_p: str, usr_p: str) -> tuple[str, int, int]:
        payload = json.dumps(
            {
                "logical_to_physical": {
                    "purchase_order": "po_header",
                    "purchase_order.po_id": "po_header.order_id",
                    "purchase_order.amount": "po_header.net_value",
                },
                "uncertain_fields": [],
            }
        )
        return payload, 100, 40

    ir = ControlIR(
        control_id="P2P-001",
        family="threshold",
        source=SourceRef(policy_id="P1", policy_version=1, page=1, section="4.1", clause="Test"),
        objective="Threshold check",
        population=PopulationSpec(entity="purchase_order", primary_key="po_id"),
        requirement=ControlRequirement(
            operation="count_distinct", relationship="po_approvals", value=2
        ),
    )
    # Remove po_approvals from ir requirement to isolate renamed table mapping
    ir_simple = ir.model_copy(update={"requirement": ControlRequirement(operation="exists")})
    mapped = SchemaMapperAgent(ModelProviderAdapter(_mock_transport)).map_control(ir_simple, schema)
    assert mapped.resolved
    assert mapped.mappings["purchase_order"] == "po_header"

    # Missing required tables triggers blocking data quality failure
    dq = assess_p2p_data_quality_duckdb(conn, schema)
    assert not dq.history_complete
    assert dq.blocking_errors


def test_bounded_repair_and_security_stop() -> None:
    conn = duckdb.connect(":memory:")
    conn.execute(
        "CREATE TABLE purchase_orders (po_id VARCHAR, requester_id VARCHAR, amount DECIMAL(18,2))"
    )
    conn.execute(
        "CREATE TABLE po_approvals "
        "(approval_id VARCHAR, po_id VARCHAR, employee_id VARCHAR, decision VARCHAR)"
    )
    schema = inspect_schema_duckdb(conn, allowed_tables=None)

    ir = ControlIR(
        control_id="P2P-002",
        family="segregation_of_duties",
        source=SourceRef(
            policy_id="P1", policy_version=1, page=1, section="4.2", clause="No self-approval."
        ),
        objective="SoD",
        population=PopulationSpec(entity="purchase_order", primary_key="po_id"),
        requirement=ControlRequirement(operation="not_exists", relationship="po_approvals"),
    )
    plan = TestDesignerAgent().design_plan(
        ir, {"purchase_order": "purchase_orders", "po_approvals": "po_approvals"}
    )
    assert validate_test_plan(plan, schema).valid

    # Security violation stops immediately without retry
    sec_out = execute_control_with_repair(
        ir=ir,
        plan=plan,
        schema=schema,
        execute_fn=lambda q: execute_readonly_duckdb(conn, q),
        budget=BudgetTracker.from_profile_name("DEMO"),
        dialect="duckdb",
        override_initial_query=CompiledQuery(
            "P2P-002", "DELETE FROM purchase_orders", {}, "purchase_order"
        ),
    )
    assert not sec_out.succeeded
    assert sec_out.terminal_error == ExecutionErrorCode.PERMISSION_DENIED
    assert len(sec_out.attempts) == 1

    # Syntax failure triggers repair and succeeds on attempt 2
    def _repair_transport(model: str, sys_p: str, usr_p: str) -> tuple[str, int, int]:
        sql = "SELECT po_id AS entity_id, 'PASS' AS test_status FROM purchase_orders ORDER BY po_id"
        return json.dumps({"sql": sql, "rationale": "Fixed syntax"}), 50, 20

    rep_out = execute_control_with_repair(
        ir=ir,
        plan=plan,
        schema=schema,
        execute_fn=lambda q: execute_readonly_duckdb(conn, q),
        budget=BudgetTracker.from_profile_name("DEMO"),
        dialect="duckdb",
        provider=ModelProviderAdapter(_repair_transport),
        override_initial_query=CompiledQuery(
            "P2P-002", "SELECT FROM WHERE ???", {}, "purchase_order"
        ),
    )
    assert rep_out.succeeded
    assert len(rep_out.attempts) == 2


def test_langgraph_partial_completion_clarification_and_crash_replay(tmp_path: Path) -> None:
    db = _make_app_db()
    db.add(Workspace(id="WS-1", name="Acme"))
    db.commit()

    policy_text = (
        b"Section 4.1\n"
        b"Purchase orders exceeding INR 500000 must receive two distinct authorized "
        b"approvals before issuance.\n\n"
        b"Section 4.5\n"
        b"Significant purchases must receive timely review by finance."
    )
    ing = ingest_policy_document(
        db, workspace_id="WS-1", title="P2P", filename="p2p.txt", content=policy_text
    )

    manifest = generate_dataset(GeneratorConfig(seed=42, scenario="small"), tmp_path)
    db_file = tmp_path / str(manifest["db_file"])
    ds = Dataset(id="DS-1", workspace_id="WS-1", name="small")
    db.add(ds)
    db.flush()
    snap = DatasetSnapshot(
        id="SNAP-1",
        dataset_id="DS-1",
        workspace_id="WS-1",
        version=1,
        schema_name="main",
        schema_fingerprint="fp",
        content_hash=str(manifest["db_sha256"]),
        manifest={**manifest, "duckdb_path": str(db_file)},
    )
    db.add(snap)
    run = AuditRun(
        id="RUN-1",
        workspace_id="WS-1",
        policy_version_id=ing.policy_version_id,
        dataset_snapshot_id="SNAP-1",
        idempotency_key="idem-run-1",
        status=RunStatus.CREATED.value,
        budget_profile="DEMO",
        budget_used={},
    )
    db.add(run)
    db.commit()

    final_state = run_audit_graph(db, run_id="RUN-1")
    # Independent control completes while ambiguous control pauses at H1 -> PARTIALLY_COMPLETED
    assert final_state["status"] == RunStatus.PARTIALLY_COMPLETED.value
    assert len(final_state["completed_control_ids"]) == 1
    assert len(final_state["blocked_control_ids"]) == 1
    assert len(final_state["pending_review_ids"]) == 1

    # Re-running the graph reuses committed ExecutionAttempt without duplicating rows
    attempts_before = len(db.execute(select(ExecutionAttempt)).scalars().all())
    run.status = RunStatus.RUNNING.value
    db.commit()
    run_audit_graph(db, run_id="RUN-1")
    attempts_after = len(db.execute(select(ExecutionAttempt)).scalars().all())
    assert attempts_before == attempts_after

    # Resolving H1 clarification increments ControlVersion
    clar_id = final_state["pending_review_ids"][0]
    new_cv = resolve_clarification(
        db,
        clarification_id=clar_id,
        reviewer_id="REV-1",
        reviewer_role=Role.REVIEWER,
        resolution_payload={"threshold": 250000},
    )
    assert new_cv.version == 2
