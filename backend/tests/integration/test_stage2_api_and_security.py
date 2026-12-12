"""Rigorous Stage 2 API, multi-tenant isolation, edge-case, and security tests."""

import json
from pathlib import Path
from unittest.mock import patch

import duckdb
import pymupdf
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from backend.app.agents.policy_interpreter import PolicyInterpreterAgent
from backend.app.agents.query_repair import execute_control_with_repair
from backend.app.agents.test_designer import TestDesignerAgent
from backend.app.compiler.control_ir import (
    ControlIR,
    ControlRequirement,
    PopulationSpec,
    SourceRef,
)
from backend.app.compiler.sql_compiler import CompiledQuery
from backend.app.db.session import get_app_db
from backend.app.main import app
from backend.app.models.app_models import (
    Base,
    ToolCall,
    User,
    Workspace,
    WorkspaceMembership,
)
from backend.app.providers.llm import ModelProviderAdapter
from backend.app.schemas.enums import Role, RunStatus
from backend.app.services.auth import issue_access_token
from backend.app.services.budget_tracker import BudgetExhaustedError, BudgetTracker
from backend.app.services.ingestion import chunk_pages_into_clauses, extract_document_pages
from backend.app.tools.gateway import GatewayContext, ToolGateway
from backend.app.tools.schema_tool import inspect_schema_duckdb, profile_column_duckdb
from backend.app.tools.sql_tool import execute_readonly_duckdb


def _make_shared_sqlite_factory() -> sessionmaker[Session]:
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def test_ingestion_negative_cases_and_compound_splitting() -> None:
    with pytest.raises(ValueError, match="empty or exceeds"):
        extract_document_pages("empty.txt", b"")
    with pytest.raises(ValueError, match="Invalid PDF"):
        extract_document_pages("bad.pdf", b"not-a-pdf")
    with pytest.raises(ValueError, match="Unsupported policy format"):
        extract_document_pages("bad.docx", b"hello")
    with pytest.raises(ValueError, match="UTF-8"):
        extract_document_pages("bad.txt", b"\xff\xfe\xfd")

    # Encrypted PDF rejection
    doc = pymupdf.open()
    page = doc.new_page()
    page.insert_text((72, 72), "Secret policy")
    enc_bytes = doc.tobytes(
        encryption=pymupdf.PDF_ENCRYPT_AES_256, owner_pw="owner", user_pw="user"
    )
    doc.close()
    with pytest.raises(ValueError, match="Encrypted PDFs"):
        extract_document_pages("encrypted.pdf", enc_bytes)

    # Compound clause splits into two atomic controls (threshold + SoD)
    compound = (
        "Section 4.1\n"
        "Orders above INR 500000 require two authorized approvers, "
        "and the requester cannot approve."
    )
    pages = extract_document_pages("compound.txt", compound.encode("utf-8"))
    clauses = chunk_pages_into_clauses(pages)
    ext = PolicyInterpreterAgent().interpret_clauses(
        policy_id="POL-C", policy_version=1, clauses=clauses
    )
    assert len(ext.accepted) == 2
    families = {ir.family for ir in ext.accepted}
    assert families == {"threshold", "segregation_of_duties"}


def test_llm_structured_retry_and_hallucinated_quote_rejection() -> None:
    calls = {"n": 0}

    def _flaky_transport(model: str, sys_p: str, usr_p: str) -> tuple[str, int, int]:
        calls["n"] += 1
        if calls["n"] == 1:
            return "{not valid json", 20, 5
        return (
            json.dumps(
                {
                    "controls": [
                        {
                            "control_id": "P2P-900",
                            "family": "threshold",
                            "source": {
                                "policy_id": "P1",
                                "policy_version": 1,
                                "page": 1,
                                "section": "4.1",
                                "clause": "Exact fabricated quote not in doc.",
                            },
                            "objective": "Test",
                            "population": {"entity": "purchase_order", "primary_key": "po_id"},
                            "requirement": {"operation": "exists"},
                        }
                    ]
                }
            ),
            30,
            40,
        )

    pages = extract_document_pages("p.txt", b"Section 4.1\nOrders must be approved.")
    clauses = chunk_pages_into_clauses(pages)
    out = PolicyInterpreterAgent(ModelProviderAdapter(_flaky_transport)).interpret_clauses(
        policy_id="P1", policy_version=1, clauses=clauses
    )
    assert calls["n"] == 2
    assert len(out.accepted) == 0
    assert len(out.rejected) == 1
    assert "C1:" in out.rejected[0]["error"]


def test_gateway_audit_logging_and_sensitive_column_masking() -> None:
    SessionLocal = _make_shared_sqlite_factory()
    with SessionLocal() as db:
        gw = ToolGateway(app_db=db)
        gw.register("run_sql", lambda: "ok")
        ctx = GatewayContext(
            "RUN-1", "WS-1", "U-1", Role.SERVICE_ACCOUNT, "assay-policy-interpreter"
        )
        with pytest.raises(PermissionError):
            gw.invoke(ctx, "run_sql")
        db.commit()
        logged = db.query(ToolCall).all()
        assert len(logged) == 1
        assert logged[0].authorized is False

    conn = duckdb.connect(":memory:")
    conn.execute(
        "CREATE TABLE vendor_bank_accounts "
        "(id VARCHAR, bank_account_id VARCHAR, amount DECIMAL(18,2))"
    )
    conn.execute("INSERT INTO vendor_bank_accounts VALUES ('1', 'SECRET-ACCT-999', 100.00)")
    masked = profile_column_duckdb(conn, "vendor_bank_accounts", "bank_account_id")
    assert masked["sensitive_masked"] is True
    assert "min" not in masked and "max" not in masked
    with pytest.raises(ValueError):
        profile_column_duckdb(conn, "vendor_bank_accounts; DROP TABLE x", "id")


def test_repair_loop_halts_on_identical_sql_and_budget_exhaustion() -> None:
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
            policy_id="P1", policy_version=1, page=1, section="4.2", clause="No self approval."
        ),
        objective="SoD",
        population=PopulationSpec(entity="purchase_order", primary_key="po_id"),
        requirement=ControlRequirement(operation="not_exists", relationship="po_approvals"),
    )
    plan = TestDesignerAgent().design_plan(
        ir, {"purchase_order": "purchase_orders", "po_approvals": "po_approvals"}
    )

    # Identical SQL returned by LLM triggers early loop break
    def _same_bad_sql(model: str, sys_p: str, usr_p: str) -> tuple[str, int, int]:
        return json.dumps({"sql": "SELECT FROM WHERE ???", "rationale": "repeat"}), 10, 10

    out = execute_control_with_repair(
        ir=ir,
        plan=plan,
        schema=schema,
        execute_fn=lambda q: execute_readonly_duckdb(conn, q),
        budget=BudgetTracker.from_profile_name("DEMO"),
        dialect="duckdb",
        provider=ModelProviderAdapter(_same_bad_sql),
        override_initial_query=CompiledQuery(
            "P2P-002", "SELECT FROM WHERE ???", {}, "purchase_order"
        ),
    )
    assert not out.succeeded
    assert "Repeated identical SQL" in (out.terminal_reason or "")

    # BudgetTracker rejects over-budget reservation without mutating spent
    bt = BudgetTracker.from_profile_name("DEMO")
    with pytest.raises(BudgetExhaustedError):
        bt.reserve(bt.profile.max_run_cost_inr + 1)


def test_api_end_to_end_and_cross_tenant_isolation(tmp_path: Path) -> None:
    SessionLocal = _make_shared_sqlite_factory()
    with SessionLocal() as db:
        db.add_all([Workspace(id="WS-A", name="Alpha"), Workspace(id="WS-B", name="Beta")])
        db.add_all(
            [
                User(id="U-A", email="ua@alpha.test", display_name="User A"),
                User(id="U-B", email="ub@beta.test", display_name="User B"),
                User(id="REV-A", email="reva@alpha.test", display_name="Reviewer A"),
            ]
        )
        db.add_all(
            [
                WorkspaceMembership(workspace_id="WS-A", user_id="U-A", role="ANALYST"),
                WorkspaceMembership(workspace_id="WS-B", user_id="U-B", role="ANALYST"),
                WorkspaceMembership(workspace_id="WS-A", user_id="REV-A", role="REVIEWER"),
            ]
        )
        db.commit()

    def _override_db():
        with SessionLocal() as s:
            yield s

    app.dependency_overrides[get_app_db] = _override_db
    try:
        with patch("backend.app.api.runs.AppSessionLocal", SessionLocal):
            client = TestClient(app)
            hdr_a = {
                "Authorization": f"Bearer {issue_access_token('U-A')}",
                "X-Workspace-ID": "WS-A",
            }
            hdr_b = {
                "Authorization": f"Bearer {issue_access_token('U-B')}",
                "X-Workspace-ID": "WS-B",
            }
            hdr_rev_a = {
                "Authorization": f"Bearer {issue_access_token('REV-A')}",
                "X-Workspace-ID": "WS-A",
            }

            # Auth header checks
            assert client.get("/api/v1/policies").status_code == 401

            # Upload real PDF to WS-A and WS-B (tests scoped control IDs!)
            pdf = pymupdf.open()
            pg = pdf.new_page()
            pg.insert_text(
                (72, 72),
                "Section 4.1\n"
                "Purchase orders exceeding INR 500000 must receive two distinct "
                "authorized approvals before issuance.\n\n"
                "Section 4.2\n"
                "The employee requesting a purchase order cannot approve that purchase order.",
            )
            pdf_bytes = pdf.tobytes()
            pdf.close()

            up_a = client.post(
                "/api/v1/policies",
                headers=hdr_a,
                data={"title": "P2P Alpha"},
                files={"file": ("policy.pdf", pdf_bytes, "application/pdf")},
            )
            assert up_a.status_code == 201
            pol_a = up_a.json()
            assert pol_a["extracted_controls"] == 2

            up_b = client.post(
                "/api/v1/policies",
                headers=hdr_b,
                data={"title": "P2P Beta"},
                files={"file": ("policy.pdf", pdf_bytes, "application/pdf")},
            )
            assert up_b.status_code == 201
            assert up_b.json()["extracted_controls"] == 2

            # Cross-tenant isolation (WS-B cannot read WS-A's policy, versions, or controls)
            assert (
                client.get(f"/api/v1/policies/{pol_a['policy_id']}", headers=hdr_b).status_code
                == 404
            )
            assert (
                client.get(
                    f"/api/v1/policies/{pol_a['policy_id']}/versions", headers=hdr_b
                ).status_code
                == 404
            )
            assert (
                client.get(
                    f"/api/v1/policies/{pol_a['policy_id']}/controls", headers=hdr_b
                ).status_code
                == 404
            )

            # Generate dataset via API + inspect schema & quality
            gen = client.post(
                "/api/v1/datasets/generate",
                headers=hdr_a,
                json={"dataset_id": "assaybench-p2p-v1", "seed": 42, "scenario": "small"},
            )
            assert gen.status_code == 201
            ds_id = gen.json()["dataset_id"]
            snap_id = gen.json()["snapshot_id"]
            assert client.get(f"/api/v1/datasets/{ds_id}/schema", headers=hdr_a).status_code == 200
            qual = client.get(f"/api/v1/datasets/{ds_id}/quality", headers=hdr_a)
            assert qual.status_code == 200 and qual.json()["history_complete"] is True
            assert client.get(f"/api/v1/datasets/{ds_id}/quality", headers=hdr_b).status_code == 404

            # Start async run (TestClient runs BackgroundTasks synchronously before returning)
            run_resp = client.post(
                "/api/v1/runs",
                headers=hdr_a,
                json={
                    "policy_version_id": pol_a["policy_version_id"],
                    "dataset_snapshot_id": snap_id,
                    "idempotency_key": "api-run-1",
                    "budget_profile": "DEMO",
                },
            )
            assert run_resp.status_code == 202
            run_id = run_resp.json()["run_id"]

            # Idempotent replay returns same run_id
            replay = client.post(
                "/api/v1/runs",
                headers=hdr_a,
                json={
                    "policy_version_id": pol_a["policy_version_id"],
                    "dataset_snapshot_id": snap_id,
                    "idempotency_key": "api-run-1",
                },
            )
            assert replay.json()["idempotent_replay"] is True
            assert replay.json()["run_id"] == run_id

            # Verify completed execution enters REVIEWING until H5/H8 gates clear
            status_a = client.get(f"/api/v1/runs/{run_id}", headers=hdr_a)
            assert status_a.status_code == 200
            assert status_a.json()["status"] == RunStatus.REVIEWING.value
            assert client.get(f"/api/v1/runs/{run_id}", headers=hdr_b).status_code == 404

            ctrls = client.get(f"/api/v1/runs/{run_id}/controls", headers=hdr_a).json()
            assert len(ctrls) == 2
            assert all(c["status"] == "COMPLETED" for c in ctrls)

            sse = client.get(f"/api/v1/runs/{run_id}/events", headers=hdr_a)
            assert sse.status_code == 200
            assert "RUN_FINALIZED" in sse.text
            assert "CONTROL_EXECUTION_COMPLETED" in sse.text

            # SSE reconnect replay using Last-Event-ID skips earlier events
            sse_tail = client.get(
                f"/api/v1/runs/{run_id}/events",
                headers={**hdr_a, "Last-Event-ID": "999"},
            )
            assert sse_tail.status_code == 200
            assert sse_tail.text == ""
            assert client.get(f"/api/v1/runs/{run_id}/events", headers=hdr_b).status_code == 404

            # Pause / Cancel endpoints enforce tenant scope
            assert client.post(f"/api/v1/runs/{run_id}/pause", headers=hdr_b).status_code == 404
            assert (
                client.post(f"/api/v1/runs/{run_id}/pause", headers=hdr_a).json()["status"]
                == "PAUSED"
            )

            # Analyst cannot resolve clarifications (RBAC)
            assert (
                client.post(
                    "/api/v1/clarifications/NONEXISTENT/resolve",
                    headers=hdr_a,
                    json={"resolution": {"threshold": 100}},
                ).status_code
                == 403
            )
            assert (
                client.post(
                    "/api/v1/clarifications/NONEXISTENT/resolve",
                    headers=hdr_rev_a,
                    json={"resolution": {"threshold": 100}},
                ).status_code
                == 400
            )
    finally:
        app.dependency_overrides.clear()
