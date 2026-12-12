"""Hardening tests for genesis AuditRun lock, E2E lesson application, and verifier replanning."""

import json
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import duckdb
import pytest
from sqlalchemy import create_engine, select, text
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from assaybench.schemas.p2p_tables import create_p2p_tables_duckdb
from backend.app.config.settings import get_settings
from backend.app.models.app_models import (
    AuditRun,
    Base,
    Classification,
    Control,
    ControlRun,
    ControlVersion,
    Dataset,
    DatasetSnapshot,
    ExecutionAttempt,
    Finding,
    Policy,
    PolicyVersion,
    Review,
    VerificationResult,
    WorkflowEvent,
    Workspace,
)
from backend.app.orchestration.graph import run_audit_graph
from backend.app.providers.llm import ModelProviderAdapter
from backend.app.schemas.enums import ClassificationStatus, Role, RunStatus
from backend.app.services.evidence import collect_and_seal_evidence
from backend.app.services.integrity import verify_run_integrity
from backend.app.services.memory import approve_lesson, propose_lesson
from backend.app.services.storage import sha256_file


def _make_session() -> Session:
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)()


def test_evidence_sealing_requires_existing_parent_audit_run() -> None:
    db = _make_session()
    with pytest.raises(ValueError, match="AuditRun MISSING-RUN not found"):
        collect_and_seal_evidence(
            db,
            finding_id="F-1",
            audit_run_id="MISSING-RUN",
            control_id="P2P-001",
            control_version=1,
            policy_hash="ph",
            snapshot_id="DS-1",
            query_hash="qh",
            entity_type="purchase_order",
            entity_id="PO-1",
            observed={"a": 1},
            expected={"a": 2},
            source_record_ids=["PO-1"],
            classification="FAIL",
            verification_status="CONFIRMED",
        )


def test_graph_applies_scoped_lesson_and_preserves_unverified_failures(tmp_path: Path) -> None:
    db_file = tmp_path / "lesson_snap.duckdb"
    conn = duckdb.connect(str(db_file))
    create_p2p_tables_duckdb(conn, with_primary_keys=False)
    t0 = datetime(2026, 6, 1, 10, 0, tzinfo=UTC)
    conn.executemany(
        "INSERT INTO employees VALUES (?, 'Ops', 'ACTIVE', 'APPROVER')",
        [("E1",), ("REQ",)],
    )
    conn.execute(
        "INSERT INTO employee_authorizations VALUES ('A1', 'E1', 'APPROVER', 1000000, ?, NULL)",
        [t0 - timedelta(days=5)],
    )
    conn.executemany(
        "INSERT INTO vendors VALUES (?, ?, 'RAW', ?, 'ACTIVE')",
        [("V-EXEMPT", "V1", t0 - timedelta(days=30)), ("V-FAIL", "V2", t0 - timedelta(days=30))],
    )
    # Two POs both missing 2nd approval: PO-EXEMPT has emergency waiver scope, PO-REAL does not
    conn.executemany(
        "INSERT INTO purchase_orders VALUES (?, 'PR', ?, 'REQ', 700000, 'INR', ?, ?, 'ISSUED')",
        [("PO-EXEMPT", "V-EXEMPT", t0, t0), ("PO-REAL", "V-FAIL", t0, t0)],
    )
    conn.executemany(
        "INSERT INTO po_approvals VALUES (?, ?, 'E1', ?, 'APPROVED')",
        [
            ("AP1", "PO-EXEMPT", t0 - timedelta(hours=1)),
            ("AP2", "PO-REAL", t0 - timedelta(hours=1)),
        ],
    )
    conn.execute(
        "INSERT INTO approved_exceptions VALUES "
        "('EX-1', 'purchase_order', 'PO-EXEMPT', 'EMERGENCY_WAIVER', 'E1', ?, NULL, 'Urgent')",
        [t0 - timedelta(days=1)],
    )
    conn.close()

    db = _make_session()
    db.add(Workspace(id="WS-1", name="Acme"))
    db.add(Policy(id="POL-1", workspace_id="WS-1", title="P2P"))
    db.add(
        PolicyVersion(
            id="PV-1",
            policy_id="POL-1",
            workspace_id="WS-1",
            version=1,
            sha256="h1",
            storage_uri="local://p",
            page_count=1,
        )
    )
    db.add(Control(id="POL-1:P2P-001", workspace_id="WS-1", policy_id="POL-1", family="threshold"))
    db.add(
        ControlVersion(
            id="CV-1",
            control_id="POL-1:P2P-001",
            policy_version_id="PV-1",
            version=1,
            ir_payload={
                "control_id": "P2P-001",
                "control_version": 1,
                "family": "threshold",
                "source": {
                    "policy_id": "POL-1",
                    "policy_version": 1,
                    "page": 1,
                    "section": "4.1",
                    "clause": "POs > INR 500000 require two approvals.",
                },
                "objective": "Dual approval",
                "population": {"entity": "purchase_order", "primary_key": "po_id"},
                "applicability": {
                    "mode": "all",
                    "predicates": [
                        {
                            "field": "purchase_order.amount",
                            "operator": "gt",
                            "value": 500000,
                            "currency": "INR",
                        }
                    ],
                },
                "requirement": {
                    "operation": "count_distinct",
                    "relationship": "po_approvals",
                    "field": "employee_id",
                    "operator": "gte",
                    "value": 2,
                },
                "status": "VALIDATED",
            },
            status="VALIDATED",
        )
    )
    db.add(Dataset(id="DS-1", workspace_id="WS-1", name="snap"))
    db.add(
        DatasetSnapshot(
            id="SNAP-1",
            dataset_id="DS-1",
            workspace_id="WS-1",
            version=1,
            schema_name="main",
            schema_fingerprint="fp",
            content_hash=sha256_file(db_file),
            manifest={"duckdb_path": str(db_file)},
        )
    )
    db.add(
        AuditRun(
            id="RUN-SEED",
            workspace_id="WS-1",
            policy_version_id="PV-1",
            dataset_snapshot_id="SNAP-1",
            idempotency_key="seed",
            status="COMPLETED",
            budget_profile="DEMO",
        )
    )
    db.add(
        Finding(
            id="F-SEED",
            audit_run_id="RUN-SEED",
            control_run_id="CR-0",
            workspace_id="WS-1",
            entity_type="purchase_order",
            entity_ids=["PO-0"],
            lifecycle_status="REVIEWER_REJECTED",
            summary="Seed",
        )
    )
    db.add(
        Review(
            id="REV-SEED",
            finding_id="F-SEED",
            finding_version=1,
            reviewer_id="REV-1",
            decision="REJECT",
            reason_code="EMERGENCY_WAIVER",
            reason_text="Valid emergency waiver",
            supporting_evidence_refs=["EX-1"],
        )
    )
    db.commit()

    now = datetime.now(UTC)
    lesson = propose_lesson(
        db,
        workspace_id="WS-1",
        control_id="P2P-001",
        policy_version=1,
        pattern={"vendor_id": "V-EXEMPT"},
        required_conditions=["EMERGENCY_WAIVER"],
        source_review_id="REV-SEED",
        valid_from=now - timedelta(days=5),
        valid_until=now + timedelta(days=5),
    )
    approve_lesson(
        db, workspace_id="WS-1", lesson_id=lesson.id, actor_id="REV-1", actor_role=Role.REVIEWER
    )

    db.add(
        AuditRun(
            id="RUN-2",
            workspace_id="WS-1",
            policy_version_id="PV-1",
            dataset_snapshot_id="SNAP-1",
            idempotency_key="run-2",
            status=RunStatus.CREATED.value,
            budget_profile="DEMO",
        )
    )
    db.commit()

    run_audit_graph(db, run_id="RUN-2")

    cls_rows = {c.entity_key: c for c in db.execute(select(Classification)).scalars().all()}
    assert cls_rows["PO-EXEMPT"].status == ClassificationStatus.EXEMPT.value
    assert cls_rows["PO-EXEMPT"].details["applied_lesson_ids"] == lesson.id
    assert cls_rows["PO-REAL"].status == ClassificationStatus.FAIL.value

    events = [e.event_type for e in db.execute(select(WorkflowEvent)).scalars().all()]
    assert "LESSON_APPLIED" in events
    cr_run2 = db.execute(select(ControlRun).where(ControlRun.audit_run_id == "RUN-2")).scalar_one()
    assert cr_run2.counts_summary.get("EXEMPT") == 1
    assert cr_run2.counts_summary.get("FAIL") == 1


def test_graph_runs_bounded_verifier_disagreement_replan(tmp_path: Path) -> None:
    db_file = tmp_path / "replan_snap.duckdb"
    conn = duckdb.connect(str(db_file))
    create_p2p_tables_duckdb(conn, with_primary_keys=False)
    t0 = datetime(2026, 6, 1, 10, 0, tzinfo=UTC)
    conn.execute("INSERT INTO employees VALUES ('REQ', 'Ops', 'ACTIVE', 'REQUESTER')")
    conn.execute("INSERT INTO employees VALUES ('E1', 'Ops', 'ACTIVE', 'APPROVER')")
    conn.execute(
        "INSERT INTO purchase_orders VALUES "
        "('PO-1', 'PR1', 'V1', 'REQ', 100000, 'INR', ?, ?, 'ISSUED')",
        [t0, t0],
    )
    conn.execute("INSERT INTO po_approvals VALUES ('AP1', 'PO-1', 'REQ', ?, 'APPROVED')", [t0])
    conn.close()

    db = _make_session()
    db.add(Workspace(id="WS-1", name="Acme"))
    db.add(Policy(id="POL-1", workspace_id="WS-1", title="P2P"))
    db.add(
        PolicyVersion(
            id="PV-1",
            policy_id="POL-1",
            workspace_id="WS-1",
            version=1,
            sha256="h1",
            storage_uri="local://p",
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
    db.add(Dataset(id="DS-1", workspace_id="WS-1", name="snap"))
    db.add(
        DatasetSnapshot(
            id="SNAP-1",
            dataset_id="DS-1",
            workspace_id="WS-1",
            version=1,
            schema_name="main",
            schema_fingerprint="fp",
            content_hash=sha256_file(db_file),
            manifest={"duckdb_path": str(db_file)},
        )
    )
    db.add(
        AuditRun(
            id="RUN-REP",
            workspace_id="WS-1",
            policy_version_id="PV-1",
            dataset_snapshot_id="SNAP-1",
            idempotency_key="rep-1",
            status=RunStatus.CREATED.value,
            budget_profile="DEMO",
        )
    )
    db.commit()

    # Blind verifier initially returns PASS (triggering disagreement vs deterministic FAIL)
    # then repair transport returns corrected FAIL SQL on replan
    def _transport(model: str, sys_p: str, usr_p: str) -> tuple[str, int, int]:
        if "Adversarial Verifier" in sys_p:
            return (
                json.dumps(
                    {
                        "sql": (
                            "SELECT po_id AS entity_id, 'PASS' AS test_status FROM purchase_orders"
                        ),
                        "methodology": "Initial verifier hypothesis",
                    }
                ),
                20,
                20,
            )
        return (
            json.dumps(
                {
                    "sql": "SELECT po_id AS entity_id, 'FAIL' AS test_status FROM purchase_orders",
                    "rationale": "Replan after verifier disagreement",
                }
            ),
            20,
            20,
        )

    run_audit_graph(db, run_id="RUN-REP", provider=ModelProviderAdapter(_transport))
    events = [e.event_type for e in db.execute(select(WorkflowEvent)).scalars().all()]
    assert "VERIFIER_DISAGREEMENT_REPLANNED" in events
    attempts = db.execute(select(ExecutionAttempt)).scalars().all()
    assert len(attempts) == 2

    # Malicious replan SQL (DROP/DELETE) is blocked without losing Attempt 1 findings
    db.add(
        AuditRun(
            id="RUN-MAL",
            workspace_id="WS-1",
            policy_version_id="PV-1",
            dataset_snapshot_id="SNAP-1",
            idempotency_key="mal-1",
            status=RunStatus.CREATED.value,
            budget_profile="DEMO",
        )
    )
    db.commit()

    def _malicious_replan_transport(model: str, sys_p: str, usr_p: str) -> tuple[str, int, int]:
        if "Adversarial Verifier" in sys_p:
            return (
                json.dumps(
                    {
                        "sql": (
                            "SELECT po_id AS entity_id, 'PASS' AS test_status FROM purchase_orders"
                        ),
                        "methodology": "Initial verifier hypothesis",
                    }
                ),
                10,
                10,
            )
        return (
            json.dumps({"sql": "DELETE FROM purchase_orders", "rationale": "Malicious replan"}),
            10,
            10,
        )

    run_audit_graph(
        db, run_id="RUN-MAL", provider=ModelProviderAdapter(_malicious_replan_transport)
    )
    mal_findings = (
        db.execute(select(Finding).where(Finding.audit_run_id == "RUN-MAL")).scalars().all()
    )
    assert len(mal_findings) == 1
    assert mal_findings[0].lifecycle_status == "AWAITING_REVIEW"
    mal_vr = db.execute(
        select(VerificationResult).where(VerificationResult.finding_id == mal_findings[0].id)
    ).scalar_one()
    assert mal_vr.status == "REJECTED"


def _postgres_up() -> bool:
    try:
        eng = create_engine(
            get_settings().application_database_url, connect_args={"connect_timeout": 2}
        )
        with eng.connect() as c:
            c.execute(text("SELECT 1"))
        return True
    except Exception:
        return False


@pytest.mark.skipif(not _postgres_up(), reason="Live Postgres not running")
def test_live_postgres_concurrent_genesis_evidence_sealing() -> None:
    """Verify AuditRun FOR UPDATE serializes 4 concurrent genesis evidence inserts."""
    engine = create_engine(get_settings().application_database_url)
    PgSession = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    suffix = uuid4().hex[:8]
    ws_id, pol_id, pv_id, ds_id, snap_id, run_id = (
        f"WS-{suffix}",
        f"POL-{suffix}",
        f"PV-{suffix}",
        f"DS-{suffix}",
        f"SNAP-{suffix}",
        f"RUN-{suffix}",
    )
    ctrl_id, cv_id, cr_id = f"{pol_id}:P2P-001", f"CV-{suffix}", f"CR-{suffix}"
    finding_ids = [f"F-{suffix}-{i}" for i in range(4)]

    with PgSession() as db:
        db.add(Workspace(id=ws_id, name="ConcTest"))
        db.flush()
        db.add(Policy(id=pol_id, workspace_id=ws_id, title="Conc"))
        db.flush()
        db.add(
            PolicyVersion(
                id=pv_id,
                policy_id=pol_id,
                workspace_id=ws_id,
                version=1,
                sha256="a" * 64,
                storage_uri="local://c",
                page_count=1,
            )
        )
        db.add(Control(id=ctrl_id, workspace_id=ws_id, policy_id=pol_id, family="threshold"))
        db.add(Dataset(id=ds_id, workspace_id=ws_id, name="ConcDS"))
        db.flush()
        db.add(
            ControlVersion(
                id=cv_id,
                control_id=ctrl_id,
                policy_version_id=pv_id,
                version=1,
                ir_payload={},
                status="VALIDATED",
            )
        )
        db.add(
            DatasetSnapshot(
                id=snap_id,
                dataset_id=ds_id,
                workspace_id=ws_id,
                version=1,
                schema_name="main",
                schema_fingerprint="fp",
                content_hash="ch",
                manifest={},
            )
        )
        db.flush()
        db.add(
            AuditRun(
                id=run_id,
                workspace_id=ws_id,
                policy_version_id=pv_id,
                dataset_snapshot_id=snap_id,
                idempotency_key=f"idem-{suffix}",
                status="RUNNING",
                budget_profile="DEMO",
            )
        )
        db.flush()
        db.add(
            ControlRun(id=cr_id, audit_run_id=run_id, control_version_id=cv_id, status="RUNNING")
        )
        db.flush()
        for idx, fid in enumerate(finding_ids):
            db.add(
                Finding(
                    id=fid,
                    audit_run_id=run_id,
                    control_run_id=cr_id,
                    workspace_id=ws_id,
                    entity_type="purchase_order",
                    entity_ids=[f"PO-{idx}"],
                    lifecycle_status="AWAITING_REVIEW",
                    summary="Concurrent genesis test",
                )
            )
        db.commit()

    def _seal_one(idx: int) -> int:
        with PgSession() as worker_db:
            _, ev = collect_and_seal_evidence(
                worker_db,
                finding_id=finding_ids[idx],
                audit_run_id=run_id,
                control_id="P2P-001",
                control_version=1,
                policy_hash="a" * 64,
                snapshot_id=snap_id,
                query_hash="b" * 64,
                entity_type="purchase_order",
                entity_id=f"PO-{idx}",
                observed={"approvers": 1},
                expected={"minimum": 2},
                source_record_ids=[f"PO-{idx}"],
                classification="FAIL",
                verification_status="CONFIRMED",
            )
            worker_db.commit()
            return ev.sequence

    with ThreadPoolExecutor(max_workers=4) as pool:
        seqs = sorted(pool.map(_seal_one, range(4)))
    assert seqs == [1, 2, 3, 4]

    with PgSession() as verify_db:
        rep = verify_run_integrity(verify_db, audit_run_id=run_id)
        assert rep.records_checked == 4
        assert rep.chain_valid is True
        assert rep.checkpoint_signature_valid is True
