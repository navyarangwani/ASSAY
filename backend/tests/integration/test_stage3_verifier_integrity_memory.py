"""Stage 3 tests: Agent 5 blind verifier, hash chain, HITL 409 reviews, and memory."""

import json
from datetime import UTC, datetime, timedelta
from decimal import Decimal

import duckdb
import pytest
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
from backend.app.schemas.enums import Role, VerificationStatus
from backend.app.services.auth import issue_access_token
from backend.app.services.evidence import collect_and_seal_evidence
from backend.app.services.integrity import (
    CheckpointSigner,
    canonical_bytes,
    compute_merkle_root,
    evidence_hash,
    verify_run_integrity,
)
from backend.app.services.memory import (
    approve_lesson,
    propose_lesson,
    retrieve_applicable_lessons,
    revoke_lesson,
)
from backend.app.tools.schema_tool import inspect_schema_duckdb
from backend.app.tools.sql_tool import execute_readonly_duckdb


def _make_db_factory() -> sessionmaker[Session]:
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def test_canonical_json_decimal_timestamp_and_nan_rejection() -> None:
    d1 = {"amount": Decimal("500000.00"), "ts": datetime(2026, 6, 1, 10, 0, tzinfo=UTC)}
    d2 = {"ts": datetime(2026, 6, 1, 10, 0, tzinfo=UTC), "amount": Decimal("500000")}
    assert canonical_bytes(d1) == canonical_bytes(d2)
    assert evidence_hash(d1) == evidence_hash(d2)

    with pytest.raises(ValueError, match="Non-finite"):
        canonical_bytes({"bad": float("nan")})


def test_blind_verifier_detects_disagreement_and_missed_violation() -> None:
    conn = duckdb.connect(":memory:")
    conn.execute("CREATE TABLE purchase_orders (po_id VARCHAR, requester_id VARCHAR)")
    conn.execute("CREATE TABLE po_approvals (po_id VARCHAR, employee_id VARCHAR, decision VARCHAR)")
    conn.executemany(
        "INSERT INTO purchase_orders VALUES (?, ?)",
        [("PO-1", "REQ1"), ("PO-2", "REQ2"), ("PO-3", "REQ3")],
    )
    conn.executemany(
        "INSERT INTO po_approvals VALUES (?, ?, ?)",
        [("PO-1", "E2", "APPROVED"), ("PO-2", "REQ2", "APPROVED"), ("PO-3", "E9", "APPROVED")],
    )
    schema = inspect_schema_duckdb(conn, allowed_tables=None)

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

    # Independent verifier finds PO-2=FAIL and PO-1=PASS, while executor had PO-1=FAIL and PO-2=PASS
    def _verifier_transport(model: str, sys_p: str, usr_p: str) -> tuple[str, int, int]:
        assert "PO-1" not in usr_p  # Executor output must be withheld in Stage 1
        sql = (
            "SELECT p.po_id AS entity_id, "
            "CASE WHEN EXISTS (SELECT 1 FROM po_approvals a WHERE a.po_id = p.po_id "
            "AND a.employee_id = p.requester_id AND a.decision = 'APPROVED') "
            "THEN 'FAIL' ELSE 'PASS' END AS test_status "
            "FROM purchase_orders p ORDER BY p.po_id"
        )
        return json.dumps({"sql": sql, "methodology": "Independent EXISTS check"}), 40, 30

    executor_rows = [
        {"entity_id": "PO-1", "test_status": "FAIL"},
        {"entity_id": "PO-2", "test_status": "PASS"},
        {"entity_id": "PO-3", "test_status": "PASS"},
    ]
    summary = AdversarialVerifierAgent(ModelProviderAdapter(_verifier_transport)).verify_control(
        ir=ir,
        schema=schema,
        executor_rows=executor_rows,
        execute_fn=lambda q: execute_readonly_duckdb(conn, q),
        dialect="duckdb",
        full_population=True,
    )
    assert summary.rejected == 1  # PO-1 false positive caught
    assert summary.missed_violations_found == 1  # PO-2 false negative recovered
    by_id = {v.entity_id: v for v in summary.verifications}
    assert by_id["PO-1"].verification_status == VerificationStatus.REJECTED
    assert by_id["PO-2"].verification_status == VerificationStatus.DISPUTED


def test_evidence_hash_chain_and_tamper_detection_e2e_007() -> None:
    SessionLocal = _make_db_factory()
    signer = CheckpointSigner()
    with SessionLocal() as db:
        db.add(Workspace(id="WS-1", name="Acme"))
        db.add_all(
            [
                User(id="REV-1", email="rev1@acme.test", display_name="Reviewer 1"),
                User(id="ADM-1", email="adm1@acme.test", display_name="Admin 1"),
            ]
        )
        db.add_all(
            [
                WorkspaceMembership(workspace_id="WS-1", user_id="REV-1", role="REVIEWER"),
                WorkspaceMembership(workspace_id="WS-1", user_id="ADM-1", role="ADMINISTRATOR"),
            ]
        )
        db.add(
            AuditRun(
                id="RUN-1",
                workspace_id="WS-1",
                policy_version_id="PV-1",
                dataset_snapshot_id="DS-1",
                idempotency_key="k1",
                status="RUNNING",
                budget_profile="DEMO",
            )
        )
        f1 = Finding(
            id="F-1",
            audit_run_id="RUN-1",
            control_run_id="CR-1",
            workspace_id="WS-1",
            entity_type="purchase_order",
            entity_ids=["PO-1"],
            lifecycle_status="AWAITING_REVIEW",
            summary="Missing second approval",
        )
        f2 = Finding(
            id="F-2",
            audit_run_id="RUN-1",
            control_run_id="CR-1",
            workspace_id="WS-1",
            entity_type="purchase_order",
            entity_ids=["PO-2"],
            lifecycle_status="AWAITING_REVIEW",
            summary="Missing second approval",
        )
        db.add_all([f1, f2])
        db.flush()

        rec1, _ = collect_and_seal_evidence(
            db,
            finding_id="F-1",
            audit_run_id="RUN-1",
            control_id="P2P-001",
            control_version=1,
            policy_hash="polhash",
            snapshot_id="DS-1",
            query_hash="qhash",
            entity_type="purchase_order",
            entity_id="PO-1",
            observed={"approvers": 1},
            expected={"minimum_approvers": 2},
            source_record_ids=["PO-1", "APR-1"],
            classification="FAIL",
            verification_status="CONFIRMED",
            signer=signer,
        )
        rec2, ev2 = collect_and_seal_evidence(
            db,
            finding_id="F-2",
            audit_run_id="RUN-1",
            control_id="P2P-001",
            control_version=1,
            policy_hash="polhash",
            snapshot_id="DS-1",
            query_hash="qhash",
            entity_type="purchase_order",
            entity_id="PO-2",
            observed={"approvers": 1},
            expected={"minimum_approvers": 2},
            source_record_ids=["PO-2"],
            classification="FAIL",
            verification_status="CONFIRMED",
            signer=signer,
        )
        db.commit()

        clean = verify_run_integrity(db, audit_run_id="RUN-1", public_key=signer.public_key)
        assert clean.records_checked == 2
        assert clean.chain_valid is True
        assert clean.checkpoint_signature_valid is True
        assert clean.merkle_root == compute_merkle_root([rec1.record_hash, rec2.record_hash])

        # Tamper 1: Modify payload amount/observed without updating chain -> chain_valid False
        tampered_payload = dict(rec1.payload)
        tampered_payload["observed"] = {"approvers": 2}
        rec1.payload = tampered_payload
        db.commit()
        tampered_rep = verify_run_integrity(db, audit_run_id="RUN-1", public_key=signer.public_key)
        assert tampered_rep.chain_valid is False
        assert rec1.id in tampered_rep.modified_records

        # Tamper 2: Recompute entire local chain without private signing key -> signature fails!
        new_h1 = evidence_hash(rec1.payload)
        rec1.record_hash = new_h1
        ev1 = db.execute(select(EvidenceEvent).where(EvidenceEvent.sequence == 1)).scalar_one()
        ev1.record_hash = new_h1
        from backend.app.services.integrity import GENESIS_HASH, compute_chain_hash

        ev1.chain_hash = compute_chain_hash(1, GENESIS_HASH, new_h1)
        ev2.previous_chain_hash = ev1.chain_hash
        ev2.chain_hash = compute_chain_hash(2, ev1.chain_hash, ev2.record_hash)
        db.commit()
        forged_rep = verify_run_integrity(db, audit_run_id="RUN-1", public_key=signer.public_key)
        assert forged_rep.chain_valid is True  # Local hashes consistent, BUT:
        assert forged_rep.checkpoint_signature_valid is False  # External signed checkpoint fails!


def test_hitl_review_409_locking_and_scoped_memory_e2e_006() -> None:
    SessionLocal = _make_db_factory()
    with SessionLocal() as db:
        db.add(Workspace(id="WS-1", name="Acme"))
        db.add_all(
            [
                User(id="REV-1", email="rev1@acme.test", display_name="Reviewer 1"),
                User(id="ADM-1", email="adm1@acme.test", display_name="Admin 1"),
            ]
        )
        db.add_all(
            [
                WorkspaceMembership(workspace_id="WS-1", user_id="REV-1", role="REVIEWER"),
                WorkspaceMembership(workspace_id="WS-1", user_id="ADM-1", role="ADMINISTRATOR"),
            ]
        )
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
                id="F-10",
                audit_run_id="RUN-1",
                control_run_id="CR-1",
                workspace_id="WS-1",
                entity_type="purchase_order",
                entity_ids=["PO-10"],
                lifecycle_status="AWAITING_REVIEW",
                version=1,
                summary="Emergency repair PO",
            )
        )
        db.commit()

    def _override_db():
        with SessionLocal() as s:
            yield s

    app.dependency_overrides[get_app_db] = _override_db
    try:
        client = TestClient(app)
        hdr_rev = {
            "Authorization": f"Bearer {issue_access_token('REV-1')}",
            "X-Workspace-ID": "WS-1",
        }
        hdr_adm = {
            "Authorization": f"Bearer {issue_access_token('ADM-1')}",
            "X-Workspace-ID": "WS-1",
        }

        # Admin cannot submit finding reviews
        assert (
            client.post(
                "/api/v1/findings/F-10/reviews",
                headers=hdr_adm,
                json={
                    "decision": "REJECT",
                    "reason_code": "X",
                    "reason_text": "Y",
                    "finding_version": 1,
                },
            ).status_code
            == 403
        )

        # Reviewer submits v1 -> succeeds and advances version to 2
        ok_resp = client.post(
            "/api/v1/findings/F-10/reviews",
            headers=hdr_rev,
            json={
                "decision": "REJECT",
                "reason_code": "APPROVED_EXCEPTION",
                "reason_text": "Valid emergency repair authorization",
                "supporting_evidence_refs": ["EV-10"],
                "finding_version": 1,
            },
        )
        assert ok_resp.status_code == 201
        review_id = ok_resp.json()["review_id"]
        assert ok_resp.json()["new_finding_version"] == 2

        # Stale finding_version=1 returns HTTP 409 with fresh finding state
        stale_resp = client.post(
            "/api/v1/findings/F-10/reviews",
            headers=hdr_rev,
            json={
                "decision": "ACCEPT",
                "reason_code": "LATE",
                "reason_text": "Stale",
                "finding_version": 1,
            },
        )
        assert stale_resp.status_code == 409
        assert stale_resp.json()["current_finding"]["version"] == 2

        # Scoped memory lifecycle & safety
        with SessionLocal() as db:
            now = datetime(2026, 6, 1, tzinfo=UTC)
            lesson = propose_lesson(
                db,
                workspace_id="WS-1",
                control_id="P2P-009",
                policy_version=3,
                pattern={"vendor_id": "V-0042", "purchase_category": "EMERGENCY_REPAIR"},
                required_conditions=["valid_emergency_authorization"],
                source_review_id=review_id,
                valid_from=now - timedelta(days=30),
                valid_until=now + timedelta(days=30),
            )
            approve_lesson(
                db,
                workspace_id="WS-1",
                lesson_id=lesson.id,
                actor_id="REV-1",
                actor_role=Role.REVIEWER,
            )

            # Exact match within valid window -> applied
            hit = retrieve_applicable_lessons(
                db,
                workspace_id="WS-1",
                control_id="P2P-009",
                policy_version=3,
                entity_context={
                    "vendor_id": "V-0042",
                    "purchase_category": "EMERGENCY_REPAIR",
                    "verified_conditions": ["valid_emergency_authorization"],
                    "supporting_evidence_ids": ["EV-10"],
                },
                as_of=now,
            )
            assert len(hit.applicable_lessons) == 1

            # Same vendor WITHOUT valid emergency authorization -> NOT suppressed (context-only)
            unsafe = retrieve_applicable_lessons(
                db,
                workspace_id="WS-1",
                control_id="P2P-009",
                policy_version=3,
                entity_context={
                    "vendor_id": "V-0042",
                    "purchase_category": "EMERGENCY_REPAIR",
                    "verified_conditions": [],
                    "supporting_evidence_ids": [],
                },
                as_of=now,
            )
            assert len(unsafe.applicable_lessons) == 0
            assert len(unsafe.context_only_lessons) == 1

            # Expired date or revoked lesson -> excluded
            expired = retrieve_applicable_lessons(
                db,
                workspace_id="WS-1",
                control_id="P2P-009",
                policy_version=3,
                entity_context={
                    "vendor_id": "V-0042",
                    "purchase_category": "EMERGENCY_REPAIR",
                    "verified_conditions": ["valid_emergency_authorization"],
                    "supporting_evidence_ids": ["EV-10"],
                },
                as_of=now + timedelta(days=90),
            )
            assert len(expired.applicable_lessons) == 0

            revoke_lesson(db, workspace_id="WS-1", lesson_id=lesson.id, actor_role=Role.MANAGER)
            revoked = retrieve_applicable_lessons(
                db,
                workspace_id="WS-1",
                control_id="P2P-009",
                policy_version=3,
                entity_context={
                    "vendor_id": "V-0042",
                    "purchase_category": "EMERGENCY_REPAIR",
                    "verified_conditions": ["valid_emergency_authorization"],
                    "supporting_evidence_ids": ["EV-10"],
                },
                as_of=now,
            )
            assert len(revoked.applicable_lessons) == 0
    finally:
        app.dependency_overrides.clear()
