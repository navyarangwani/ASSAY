"""Exhaustive Stage 3 edge-case tests: integrity, verifier safety, RBAC, and 3-stage E2E."""

import json
from datetime import UTC, datetime, timedelta, timezone
from decimal import Decimal
from unittest.mock import patch

import duckdb
import pymupdf
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from backend.app.agents.verifier import AdversarialVerifierAgent
from backend.app.compiler.control_ir import (
    ControlIR,
    ControlRequirement,
    PopulationSpec,
    SourceRef,
)
from backend.app.db.session import get_app_db
from backend.app.main import app
from backend.app.models.app_models import (
    AuditRun,
    Base,
    EvidenceEvent,
    Finding,
    User,
    Workspace,
    WorkspaceMembership,
)
from backend.app.providers.llm import ModelProviderAdapter
from backend.app.schemas.enums import LessonStatus, Role
from backend.app.services.auth import issue_access_token
from backend.app.services.evidence import collect_and_seal_evidence
from backend.app.services.integrity import (
    CheckpointSigner,
    canonical_bytes,
    compute_merkle_root,
    verify_run_integrity,
)
from backend.app.services.memory import (
    approve_lesson,
    mark_lessons_for_revalidation,
    propose_lesson,
    retrieve_applicable_lessons,
)
from backend.app.tools.evidence_tool import get_records_duckdb
from backend.app.tools.schema_tool import inspect_schema_duckdb
from backend.app.tools.sql_tool import execute_readonly_duckdb


def _make_shared_sqlite() -> sessionmaker[Session]:
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def test_canonical_edge_cases_timezones_large_decimals_and_negative_zero() -> None:
    ist = timezone(timedelta(hours=5, minutes=30))
    dt_ist = datetime(2026, 6, 1, 15, 30, 0, tzinfo=ist)
    dt_utc = datetime(2026, 6, 1, 10, 0, 0, tzinfo=UTC)
    assert canonical_bytes({"t": dt_ist}) == canonical_bytes({"t": dt_utc})

    assert canonical_bytes({"d": Decimal("-0.00")}) == canonical_bytes({"d": Decimal("0")})
    assert canonical_bytes({"d": Decimal("1E+20")}) == canonical_bytes(
        {"d": Decimal("100000000000000000000.00")}
    )

    with pytest.raises(ValueError, match="Non-finite"):
        canonical_bytes({"x": float("inf")})
    with pytest.raises(ValueError, match="Non-finite"):
        canonical_bytes({"x": Decimal("NaN")})
    with pytest.raises(ValueError, match="Duplicate canonical key"):
        canonical_bytes({1: "a", "1": "b"})


def test_tamper_deletion_reordering_empty_and_wrong_key() -> None:
    SessionLocal = _make_shared_sqlite()
    signer = CheckpointSigner()
    other_key = Ed25519PrivateKey.generate().public_key()

    with SessionLocal() as db:
        db.add(Workspace(id="WS-1", name="Acme"))
        db.add(
            AuditRun(
                id="RUN-EMPTY",
                workspace_id="WS-1",
                policy_version_id="PV-1",
                dataset_snapshot_id="DS-1",
                idempotency_key="k0",
                status="COMPLETED",
                budget_profile="DEMO",
            )
        )
        db.add(
            AuditRun(
                id="RUN-TAMPER",
                workspace_id="WS-1",
                policy_version_id="PV-1",
                dataset_snapshot_id="DS-1",
                idempotency_key="k1",
                status="COMPLETED",
                budget_profile="DEMO",
            )
        )
        for i in (1, 2, 3):
            db.add(
                Finding(
                    id=f"F-{i}",
                    audit_run_id="RUN-TAMPER",
                    control_run_id="CR-1",
                    workspace_id="WS-1",
                    entity_type="purchase_order",
                    entity_ids=[f"PO-{i}"],
                    lifecycle_status="AWAITING_REVIEW",
                    summary="Test",
                )
            )
        db.flush()

        # Empty unanchored run explicitly reports EMPTY_UNANCHORED and anchored=False
        empty_rep = verify_run_integrity(db, audit_run_id="RUN-EMPTY", public_key=signer.public_key)
        assert empty_rep.records_checked == 0
        assert empty_rep.status == "EMPTY_UNANCHORED"
        assert empty_rep.anchored is False
        assert empty_rep.checkpoint_signature_valid is False

        for i in (1, 2, 3):
            collect_and_seal_evidence(
                db,
                finding_id=f"F-{i}",
                audit_run_id="RUN-TAMPER",
                control_id="P2P-001",
                control_version=1,
                policy_hash="ph",
                snapshot_id="DS-1",
                query_hash="qh",
                entity_type="purchase_order",
                entity_id=f"PO-{i}",
                observed={"n": i},
                expected={"n": 2},
                source_record_ids=[f"PO-{i}"],
                classification="FAIL",
                verification_status="CONFIRMED",
                signer=signer,
            )
        db.commit()

        # Wrong public key rejects checkpoint signatures
        wrong_key_rep = verify_run_integrity(db, audit_run_id="RUN-TAMPER", public_key=other_key)
        assert wrong_key_rep.chain_valid is True
        assert wrong_key_rep.checkpoint_signature_valid is False

        # Reorder events 1 <-> 2 (swap sequences via temp 99) -> chain_valid False
        ev1 = db.execute(select(EvidenceEvent).where(EvidenceEvent.sequence == 1)).scalar_one()
        ev2 = db.execute(select(EvidenceEvent).where(EvidenceEvent.sequence == 2)).scalar_one()
        ev1.sequence = 99
        db.flush()
        ev2.sequence = 1
        db.flush()
        ev1.sequence = 2
        db.commit()
        reordered = verify_run_integrity(
            db, audit_run_id="RUN-TAMPER", public_key=signer.public_key
        )
        assert reordered.chain_valid is False

        # Restore order and delete middle event (seq=2) -> missing_sequences == [2]
        ev2.sequence = 98
        db.flush()
        ev1.sequence = 1
        db.flush()
        db.delete(ev2)
        db.commit()
        deleted_rep = verify_run_integrity(
            db, audit_run_id="RUN-TAMPER", public_key=signer.public_key
        )
        assert deleted_rep.chain_valid is False
        assert deleted_rep.missing_sequences == [2]


def test_merkle_root_odd_leaves_and_verifier_blocks_unsafe_sql() -> None:
    h1, h2, h3 = "a" * 64, "b" * 64, "c" * 64
    r_odd = compute_merkle_root([h1, h2, h3])
    r_explicit_dup = compute_merkle_root([h1, h2, h3, h3])
    assert r_odd == r_explicit_dup

    conn = duckdb.connect(":memory:")
    conn.execute("CREATE TABLE purchase_orders (po_id VARCHAR, requester_id VARCHAR)")
    conn.execute("CREATE TABLE po_approvals (po_id VARCHAR, employee_id VARCHAR, decision VARCHAR)")
    conn.execute("INSERT INTO purchase_orders VALUES ('PO-1', 'REQ1'), ('PO-2', 'REQ2')")
    conn.execute(
        "INSERT INTO po_approvals VALUES ('PO-1', 'E9', 'APPROVED'), ('PO-2', 'REQ2', 'APPROVED')"
    )
    schema = inspect_schema_duckdb(conn, allowed_tables=None)

    # Evidence tool redacts PII/bank columns and blocks unallowlisted tables
    conn.execute("CREATE TABLE vendor_bank_accounts (id VARCHAR, account_id VARCHAR)")
    conn.execute("INSERT INTO vendor_bank_accounts VALUES ('VB-1', 'ACCT-SECRET-123')")
    recs = get_records_duckdb(
        conn, table="vendor_bank_accounts", key_column="id", entity_ids=["VB-1"]
    )
    assert recs == [{"id": "VB-1", "account_id": "***REDACTED***"}]
    with pytest.raises(PermissionError):
        get_records_duckdb(conn, table="application_users", key_column="id", entity_ids=["1"])

    ir = ControlIR(
        control_id="P2P-002",
        family="segregation_of_duties",
        source=SourceRef(
            policy_id="P1", policy_version=1, page=1, section="4.2", clause="No self approval"
        ),
        objective="SoD",
        population=PopulationSpec(entity="purchase_order", primary_key="po_id"),
        requirement=ControlRequirement(operation="not_exists", relationship="po_approvals"),
    )

    # Malicious verifier LLM returns DROP TABLE -> AST guard rejects and safe fallback executes
    def _evil_verifier(model: str, sys_p: str, usr_p: str) -> tuple[str, int, int]:
        return json.dumps({"sql": "DROP TABLE purchase_orders", "methodology": "inject"}), 10, 10

    summary = AdversarialVerifierAgent(ModelProviderAdapter(_evil_verifier)).verify_control(
        ir=ir,
        schema=schema,
        executor_rows=[
            {"entity_id": "PO-1", "test_status": "PASS"},
            {"entity_id": "PO-2", "test_status": "FAIL"},
        ],
        execute_fn=lambda q: execute_readonly_duckdb(conn, q),
        dialect="duckdb",
        full_population=False,
        pass_sample_size=1,
    )
    assert summary.sampled is True
    assert summary.confirmed == 1  # PO-2 confirmed even in sampled mode


def test_memory_boundary_validation_and_policy_revalidation() -> None:
    SessionLocal = _make_shared_sqlite()
    with SessionLocal() as db:
        db.add(Workspace(id="WS-1", name="Acme"))
        db.add(Workspace(id="WS-2", name="Other"))
        db.add(
            AuditRun(
                id="RUN-1",
                workspace_id="WS-1",
                policy_version_id="PV-1",
                dataset_snapshot_id="DS-1",
                idempotency_key="k1",
                status="REVIEWING",
                budget_profile="DEMO",
            )
        )
        db.add(
            Finding(
                id="F-1",
                audit_run_id="RUN-1",
                control_run_id="CR-1",
                workspace_id="WS-1",
                entity_type="purchase_order",
                entity_ids=["PO-1"],
                lifecycle_status="AWAITING_REVIEW",
                summary="Test",
            )
        )
        from backend.app.models.app_models import Review

        rev = Review(
            id="REV-1",
            finding_id="F-1",
            finding_version=1,
            reviewer_id="U-1",
            decision="REJECT",
            reason_code="EX",
            reason_text="Valid",
            supporting_evidence_refs=["EV-1"],
        )
        db.add(rev)
        db.commit()

        t_start = datetime(2026, 6, 1, 0, 0, tzinfo=UTC)
        t_end = datetime(2026, 6, 30, 0, 0, tzinfo=UTC)

        with pytest.raises(ValueError, match="valid_until"):
            propose_lesson(
                db,
                workspace_id="WS-1",
                control_id="P2P-001",
                policy_version=1,
                pattern={"vendor_id": "V1"},
                required_conditions=["cond"],
                source_review_id="REV-1",
                valid_from=t_end,
                valid_until=t_start,
            )

        with pytest.raises(ValueError, match="workspace"):
            propose_lesson(
                db,
                workspace_id="WS-2",
                control_id="P2P-001",
                policy_version=1,
                pattern={"vendor_id": "V1"},
                required_conditions=["cond"],
                source_review_id="REV-1",
                valid_from=t_start,
                valid_until=t_end,
            )

        lesson = propose_lesson(
            db,
            workspace_id="WS-1",
            control_id="P2P-001",
            policy_version=1,
            pattern={"vendor_id": "V1"},
            required_conditions=["cond"],
            source_review_id="REV-1",
            valid_from=t_start,
            valid_until=t_end,
        )
        approve_lesson(
            db, workspace_id="WS-1", lesson_id=lesson.id, actor_id="U-1", actor_role=Role.REVIEWER
        )

        # Boundary inclusivity: exact start and exact end match; +1s outside does not
        assert (
            len(
                retrieve_applicable_lessons(
                    db,
                    workspace_id="WS-1",
                    control_id="P2P-001",
                    policy_version=1,
                    entity_context={
                        "vendor_id": "V1",
                        "verified_conditions": ["cond"],
                        "supporting_evidence_ids": ["EV-1"],
                    },
                    as_of=t_end,
                ).applicable_lessons
            )
            == 1
        )
        assert (
            len(
                retrieve_applicable_lessons(
                    db,
                    workspace_id="WS-1",
                    control_id="P2P-001",
                    policy_version=1,
                    entity_context={
                        "vendor_id": "V1",
                        "verified_conditions": ["cond"],
                        "supporting_evidence_ids": ["EV-1"],
                    },
                    as_of=t_end + timedelta(seconds=1),
                ).applicable_lessons
            )
            == 0
        )

        # Policy update invalidates old policy_version lessons
        invalidated = mark_lessons_for_revalidation(
            db, workspace_id="WS-1", control_id="P2P-001", current_policy_version=2
        )
        assert invalidated == 1
        db.refresh(lesson)
        assert lesson.status == LessonStatus.REQUIRES_REVALIDATION.value


def test_full_three_stage_api_pipeline_end_to_end() -> None:
    SessionLocal = _make_shared_sqlite()
    with SessionLocal() as db:
        db.add_all([Workspace(id="WS-A", name="Alpha"), Workspace(id="WS-B", name="Beta")])
        db.add_all(
            [
                User(id="U-A", email="ua3@alpha.test", display_name="User A"),
                User(id="REV-A", email="reva3@alpha.test", display_name="Reviewer A"),
                User(id="MGR-A", email="mgra3@alpha.test", display_name="Manager A"),
                User(id="REV-B", email="revb3@beta.test", display_name="Reviewer B"),
            ]
        )
        db.add_all(
            [
                WorkspaceMembership(workspace_id="WS-A", user_id="U-A", role="ANALYST"),
                WorkspaceMembership(workspace_id="WS-A", user_id="REV-A", role="REVIEWER"),
                WorkspaceMembership(workspace_id="WS-A", user_id="MGR-A", role="MANAGER"),
                WorkspaceMembership(workspace_id="WS-B", user_id="REV-B", role="REVIEWER"),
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
            hdr_rev_a = {
                "Authorization": f"Bearer {issue_access_token('REV-A')}",
                "X-Workspace-ID": "WS-A",
            }
            hdr_mgr_a = {
                "Authorization": f"Bearer {issue_access_token('MGR-A')}",
                "X-Workspace-ID": "WS-A",
            }
            hdr_rev_b = {
                "Authorization": f"Bearer {issue_access_token('REV-B')}",
                "X-Workspace-ID": "WS-B",
            }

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

            pol = client.post(
                "/api/v1/policies",
                headers=hdr_a,
                data={"title": "P2P Policy"},
                files={"file": ("p2p.pdf", pdf_bytes, "application/pdf")},
            ).json()
            snap = client.post(
                "/api/v1/datasets/generate",
                headers=hdr_a,
                json={"dataset_id": "assaybench-p2p-v1", "seed": 42, "scenario": "small"},
            ).json()
            run_id = client.post(
                "/api/v1/runs",
                headers=hdr_a,
                json={
                    "policy_version_id": pol["policy_version_id"],
                    "dataset_snapshot_id": snap["snapshot_id"],
                    "idempotency_key": "full-3stage-run",
                },
            ).json()["run_id"]

            # Findings, evidence, and cryptographic integrity all populated automatically
            findings = client.get(f"/api/v1/runs/{run_id}/findings", headers=hdr_a).json()
            assert len(findings) >= 2
            fid = findings[0]["id"]
            assert findings[0]["lifecycle_status"] == "AWAITING_REVIEW"

            ev_list = client.get(f"/api/v1/findings/{fid}/evidence", headers=hdr_a).json()
            assert len(ev_list) == 1
            assert ev_list[0]["checkpoint_signed"] is True

            integ = client.get(f"/api/v1/runs/{run_id}/integrity", headers=hdr_a).json()
            assert integ["records_checked"] == len(findings)
            assert integ["chain_valid"] is True
            assert integ["checkpoint_signature_valid"] is True

            # Cross-tenant isolation across Stage 3 endpoints
            assert (
                client.get(f"/api/v1/runs/{run_id}/findings", headers=hdr_rev_b).status_code == 404
            )
            assert client.get(f"/api/v1/findings/{fid}", headers=hdr_rev_b).status_code == 404
            assert (
                client.get(f"/api/v1/findings/{fid}/evidence", headers=hdr_rev_b).status_code == 404
            )
            assert (
                client.get(f"/api/v1/runs/{run_id}/integrity", headers=hdr_rev_b).status_code == 404
            )
            assert client.get("/api/v1/reviews/pending", headers=hdr_rev_b).json() == {
                "clarifications": [],
                "findings": [],
                "lessons": [],
            }

            # Multi-round append-only reviews (v1 -> v2 -> v3) + lesson RBAC
            pending = client.get("/api/v1/reviews/pending", headers=hdr_rev_a).json()
            assert len(pending["findings"]) == len(findings)

            r1 = client.post(
                f"/api/v1/findings/{fid}/reviews",
                headers=hdr_rev_a,
                json={
                    "decision": "REJECT",
                    "reason_code": "APPROVED_EXCEPTION",
                    "reason_text": "Round 1",
                    "supporting_evidence_refs": [ev_list[0]["evidence_id"]],
                    "finding_version": 1,
                },
            )
            assert r1.status_code == 201 and r1.json()["new_finding_version"] == 2
            r2 = client.post(
                f"/api/v1/findings/{fid}/reviews",
                headers=hdr_mgr_a,
                json={
                    "decision": "ESCALATE",
                    "reason_code": "MANAGER_AUDIT",
                    "reason_text": "Round 2",
                    "finding_version": 2,
                },
            )
            assert r2.status_code == 201 and r2.json()["new_finding_version"] == 3

            detail = client.get(f"/api/v1/findings/{fid}", headers=hdr_a).json()
            assert len(detail["reviews"]) == 2
            assert detail["lifecycle_status"] == "ESCALATED"

            # Propose -> Approve (Reviewer) -> Reviewer denied Revoke (403) -> Manager Revokes (200)
            ls = client.post(
                "/api/v1/lessons",
                headers=hdr_rev_a,
                json={
                    "control_id": "P2P-001",
                    "policy_version": 1,
                    "pattern": {"vendor_id": "VND-0001"},
                    "required_conditions": ["valid_waiver"],
                    "source_review_id": r1.json()["review_id"],
                    "valid_from": "2026-01-01T00:00:00Z",
                    "valid_until": "2026-12-31T23:59:59Z",
                },
            ).json()
            lid = ls["lesson_id"]
            assert (
                client.post(f"/api/v1/lessons/{lid}/approve", headers=hdr_rev_a).status_code == 200
            )
            assert (
                client.post(f"/api/v1/lessons/{lid}/revoke", headers=hdr_rev_a).status_code == 403
            )
            assert (
                client.post(f"/api/v1/lessons/{lid}/revoke", headers=hdr_mgr_a).json()["status"]
                == "REVOKED"
            )
    finally:
        app.dependency_overrides.clear()
