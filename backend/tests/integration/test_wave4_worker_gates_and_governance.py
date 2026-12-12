"""Wave 4 tests: outbox worker, Postgres 409 lock, H1-H8 gates, lessons, DI & ToolGateway."""

import json
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

import duckdb
import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from assaybench.schemas.p2p_tables import create_p2p_tables_duckdb
from backend.app.compiler.sql_compiler import CompiledQuery
from backend.app.config.settings import get_settings
from backend.app.db.session import get_app_db
from backend.app.main import app
from backend.app.models.app_models import (
    AuditRun,
    Base,
    CheckpointGate,
    Classification,
    Control,
    ControlRun,
    ControlVersion,
    Dataset,
    DatasetSnapshot,
    ExecutionAttempt,
    Finding,
    LangGraphCheckpoint,
    LangGraphCheckpointBlob,
    LangGraphCheckpointWrite,
    ModelCall,
    Policy,
    PolicyVersion,
    Review,
    ReviewerLesson,
    RunJob,
    ToolCall,
    User,
    WorkflowEvent,
    Workpaper,
    Workspace,
    WorkspaceMembership,
)
from backend.app.orchestration.graph import _build_fixture_check_fn, run_audit_graph
from backend.app.providers.llm import ModelProviderAdapter, get_model_provider
from backend.app.schemas.enums import ClassificationStatus, LessonStatus, Role, RunStatus
from backend.app.services.auth import issue_access_token
from backend.app.services.memory import (
    approve_lesson,
    propose_lesson,
    retrieve_applicable_lessons,
)
from backend.app.services.storage import sha256_file
from backend.app.tools.schema_tool import inspect_schema_duckdb
from backend.app.worker import claim_next_run_job, process_one_job


def _make_shared_sqlite_factory() -> sessionmaker[Session]:
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def _postgres_available() -> bool:
    try:
        eng = create_engine(
            get_settings().application_database_url, connect_args={"connect_timeout": 2}
        )
        with eng.connect() as conn:
            conn.exec_driver_sql("SELECT 1")
        return True
    except Exception:
        return False


def _seed_workspace_users(db: Session, ws_id: str = "WS-1") -> None:
    db.add(Workspace(id=ws_id, name=f"Workspace {ws_id}"))
    db.add_all(
        [
            User(id=f"ANA-{ws_id}", email=f"ana@{ws_id}.test", display_name="Analyst"),
            User(id=f"REV-{ws_id}", email=f"rev@{ws_id}.test", display_name="Reviewer"),
            User(id=f"MGR-{ws_id}", email=f"mgr@{ws_id}.test", display_name="Manager"),
        ]
    )
    db.add_all(
        [
            WorkspaceMembership(workspace_id=ws_id, user_id=f"ANA-{ws_id}", role="ANALYST"),
            WorkspaceMembership(workspace_id=ws_id, user_id=f"REV-{ws_id}", role="REVIEWER"),
            WorkspaceMembership(workspace_id=ws_id, user_id=f"MGR-{ws_id}", role="MANAGER"),
        ]
    )
    db.commit()


def test_wave4_outbox_worker_lease_crash_recovery_and_retry_idempotency(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("INLINE_WORKER_EXECUTION", "false")
    get_settings.cache_clear()

    SessionLocal = _make_shared_sqlite_factory()
    with SessionLocal() as db:
        _seed_workspace_users(db)

    def _override_db():
        with SessionLocal() as s:
            yield s

    app.dependency_overrides[get_app_db] = _override_db
    try:
        with patch("backend.app.api.runs.AppSessionLocal", SessionLocal):
            client = TestClient(app)
            hdr_ana = {
                "Authorization": f"Bearer {issue_access_token('ANA-WS-1')}",
                "X-Workspace-ID": "WS-1",
            }
            hdr_rev = {
                "Authorization": f"Bearer {issue_access_token('REV-WS-1')}",
                "X-Workspace-ID": "WS-1",
            }
            hdr_mgr = {
                "Authorization": f"Bearer {issue_access_token('MGR-WS-1')}",
                "X-Workspace-ID": "WS-1",
            }

            pol = client.post(
                "/api/v1/policies",
                headers=hdr_ana,
                data={"title": "P2P Policy"},
                files={
                    "file": (
                        "p2p.txt",
                        b"Section 4.1\nPurchase orders exceeding INR 500000 must receive two "
                        b"distinct authorized approvals before issuance.",
                        "text/plain",
                    )
                },
            ).json()
            snap = client.post(
                "/api/v1/datasets/generate",
                headers=hdr_ana,
                json={"dataset_id": "assaybench-p2p-v1", "seed": 42, "scenario": "small"},
            ).json()

            # 1. Pure outbox dispatch: API queues PENDING RunJob and does NOT execute in-process
            create_resp = client.post(
                "/api/v1/runs",
                headers=hdr_ana,
                json={
                    "policy_version_id": pol["policy_version_id"],
                    "dataset_snapshot_id": snap["snapshot_id"],
                    "idempotency_key": "outbox-key-1",
                    "budget_profile": "DEMO",
                },
            )
            assert create_resp.status_code == 202
            run_id = create_resp.json()["run_id"]
            assert create_resp.json()["status"] == RunStatus.CREATED.value

            # Idempotency mismatch -> 409 Conflict
            mismatch = client.post(
                "/api/v1/runs",
                headers=hdr_ana,
                json={
                    "policy_version_id": pol["policy_version_id"],
                    "dataset_snapshot_id": snap["snapshot_id"],
                    "idempotency_key": "outbox-key-1",
                    "budget_profile": "STANDARD",
                },
            )
            assert mismatch.status_code == 409

            with SessionLocal() as db:
                job = db.execute(select(RunJob).where(RunJob.audit_run_id == run_id)).scalar_one()
                assert job.status == "PENDING"

                # Simulate worker 1 crash after claiming lease (expired lease)
                claimed = claim_next_run_job(db, worker_id="dead-worker-1", lease_seconds=60)
                assert claimed is not None and claimed.attempt == 1
                claimed.lease_expires_at = datetime.now(UTC) - timedelta(seconds=5)
                db.commit()

            # 2. Worker 2 steals expired lease and completes automated pipeline + DB checkpoints
            worked = process_one_job(SessionLocal, worker_id="live-worker-2", lease_seconds=60)
            assert worked is True

            with SessionLocal() as db:
                job_after = db.execute(
                    select(RunJob).where(RunJob.audit_run_id == run_id)
                ).scalar_one()
                assert job_after.status == "COMPLETED"
                assert job_after.attempt == 2
                assert job_after.lease_owner == "live-worker-2"

                cp_count = len(
                    db.execute(
                        select(LangGraphCheckpoint).where(LangGraphCheckpoint.thread_id == run_id)
                    )
                    .scalars()
                    .all()
                )
                blob_count = len(
                    db.execute(
                        select(LangGraphCheckpointBlob).where(
                            LangGraphCheckpointBlob.thread_id == run_id
                        )
                    )
                    .scalars()
                    .all()
                )
                write_count = len(
                    db.execute(
                        select(LangGraphCheckpointWrite).where(
                            LangGraphCheckpointWrite.thread_id == run_id
                        )
                    )
                    .scalars()
                    .all()
                )
                assert cp_count >= 1
                assert blob_count >= 1
                assert write_count >= 1

                # Simulate repair attempt #1 failed, #2 succeeded -> replay reuses #2
                cr = db.execute(
                    select(ControlRun).where(ControlRun.audit_run_id == run_id)
                ).scalar_one()
                att1 = db.execute(
                    select(ExecutionAttempt).where(ExecutionAttempt.control_run_id == cr.id)
                ).scalar_one()
                att1.succeeded = False
                att1.attempt_number = 1
                db.add(
                    ExecutionAttempt(
                        control_run_id=cr.id,
                        test_plan_id=att1.test_plan_id,
                        attempt_number=2,
                        idempotency_key=att1.idempotency_key.replace(":1:execute", ":2:execute"),
                        sql_hash=att1.sql_hash,
                        repair_rationale="Simulated attempt #2 repair success",
                        succeeded=True,
                        duration_ms=5,
                    )
                )
                db.commit()
                attempts_before = len(db.execute(select(ExecutionAttempt)).scalars().all())
                run_audit_graph(db, run_id=run_id)
                attempts_after = len(db.execute(select(ExecutionAttempt)).scalars().all())
                assert attempts_before == attempts_after
                ev_types = [
                    e.event_type
                    for e in db.execute(
                        select(WorkflowEvent).where(WorkflowEvent.audit_run_id == run_id)
                    )
                    .scalars()
                    .all()
                ]
                assert "CONTROL_REUSED_CHECKPOINT" in ev_types

            # 3. Complete reviews + H8 signoff -> COMPLETED, then invalid transitions return 409
            findings = client.get(f"/api/v1/runs/{run_id}/findings", headers=hdr_ana).json()
            for f in findings:
                r = client.post(
                    f"/api/v1/findings/{f['id']}/reviews",
                    headers=hdr_rev,
                    json={
                        "decision": "ACCEPT",
                        "reason_code": "CONFIRMED",
                        "reason_text": "Verified exception",
                        "finding_version": f["version"],
                    },
                )
                assert r.status_code == 201

            signoff = client.post(
                f"/api/v1/runs/{run_id}/signoff",
                headers=hdr_mgr,
                json={"rationale": "All checks reviewed"},
            )
            assert signoff.status_code == 200
            assert signoff.json()["status"] == RunStatus.COMPLETED.value

            assert client.post(f"/api/v1/runs/{run_id}/pause", headers=hdr_ana).status_code == 409
            assert client.post(f"/api/v1/runs/{run_id}/resume", headers=hdr_ana).status_code == 409
            assert client.post(f"/api/v1/runs/{run_id}/cancel", headers=hdr_ana).status_code == 409

            sse = client.get(
                f"/api/v1/runs/{run_id}/events?follow=true&poll_timeout_seconds=0.2",
                headers=hdr_ana,
            )
            assert sse.status_code == 200
            assert "WORKPAPER_SIGNED_OFF" in sse.text
    finally:
        app.dependency_overrides.clear()


@pytest.mark.skipif(not _postgres_available(), reason="Live Docker Compose Postgres not running")
def test_wave4_concurrent_reviews_postgres_409_and_h1_to_h8_gates() -> None:
    command.upgrade(Config("alembic.ini"), "head")
    db_url = get_settings().application_database_url
    engine = create_engine(db_url, pool_pre_ping=True, future=True)
    PgSession = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)

    suffix = uuid4().hex[:8]
    ws_id = f"WS-W4-{suffix}"
    pv_id = f"PV-W4-{suffix}"
    ds_id = f"DS-W4-{suffix}"
    snap_id = f"SNAP-W4-{suffix}"
    run_id = f"RUN-W4-{suffix}"
    finding_id = f"F-W4-{suffix}"

    with PgSession() as db:
        _seed_workspace_users(db, ws_id=ws_id)
        db.add(Policy(id=f"POL-{suffix}", workspace_id=ws_id, title="Pg Race Policy"))
        db.flush()
        db.add(
            PolicyVersion(
                id=pv_id,
                policy_id=f"POL-{suffix}",
                workspace_id=ws_id,
                version=1,
                sha256="a" * 64,
                storage_uri="local://pg-test",
                page_count=1,
            )
        )
        db.add(Dataset(id=ds_id, workspace_id=ws_id, name="pg-snap"))
        db.flush()
        db.add(
            DatasetSnapshot(
                id=snap_id,
                dataset_id=ds_id,
                workspace_id=ws_id,
                version=1,
                schema_name="main",
                schema_fingerprint="fp",
                content_hash="b" * 64,
                manifest={},
            )
        )
        db.add(
            Control(
                id=f"POL-{suffix}:P2P-001",
                workspace_id=ws_id,
                policy_id=f"POL-{suffix}",
                family="threshold",
            )
        )
        db.flush()
        db.add(
            ControlVersion(
                id=f"CV-{suffix}",
                control_id=f"POL-{suffix}:P2P-001",
                policy_version_id=pv_id,
                version=1,
                ir_payload={},
                status="VALIDATED",
            )
        )
        db.add(
            AuditRun(
                id=run_id,
                workspace_id=ws_id,
                policy_version_id=pv_id,
                dataset_snapshot_id=snap_id,
                idempotency_key=f"idem-{suffix}",
                status=RunStatus.REVIEWING.value,
                budget_profile="DEMO",
                budget_used={},
            )
        )
        db.flush()
        db.add(
            ControlRun(
                id=f"CR-{suffix}",
                audit_run_id=run_id,
                control_version_id=f"CV-{suffix}",
                status="COMPLETED",
            )
        )
        db.flush()
        db.add(
            Finding(
                id=finding_id,
                audit_run_id=run_id,
                control_run_id=f"CR-{suffix}",
                workspace_id=ws_id,
                entity_type="purchase_order",
                entity_ids=["PO-RACE"],
                lifecycle_status="AWAITING_REVIEW",
                version=1,
                summary="Concurrent review race target",
            )
        )
        db.add(
            CheckpointGate(
                audit_run_id=run_id,
                workspace_id=ws_id,
                gate_code="H5",
                target_type="finding",
                target_id=finding_id,
                status="PENDING",
                required=True,
            )
        )
        db.commit()

    def _override_pg():
        with PgSession() as s:
            yield s

    app.dependency_overrides[get_app_db] = _override_pg
    try:
        client = TestClient(app)
        hdr_rev = {
            "Authorization": f"Bearer {issue_access_token(f'REV-{ws_id}')}",
            "X-Workspace-ID": ws_id,
        }
        hdr_mgr = {
            "Authorization": f"Bearer {issue_access_token(f'MGR-{ws_id}')}",
            "X-Workspace-ID": ws_id,
        }

        # H8 signoff blocked before H5 finding review resolves
        blocked_signoff = client.post(
            f"/api/v1/runs/{run_id}/signoff",
            headers=hdr_mgr,
            json={"rationale": "Premature"},
        )
        assert blocked_signoff.status_code == 409

        # Simultaneous 2-thread reviewer race on version=1 against live PostgreSQL
        def _submit(idx: int) -> int:
            local_client = TestClient(app)
            resp = local_client.post(
                f"/api/v1/findings/{finding_id}/reviews",
                headers=hdr_rev,
                json={
                    "decision": "ACCEPT",
                    "reason_code": f"CONF_{idx}",
                    "reason_text": "Simultaneous check",
                    "finding_version": 1,
                },
            )
            return resp.status_code

        with ThreadPoolExecutor(max_workers=2) as pool:
            statuses = list(pool.map(_submit, [1, 2]))

        assert sorted(statuses) == [201, 409]
        with PgSession() as db:
            revs = db.execute(select(Review).where(Review.finding_id == finding_id)).scalars().all()
            assert len(revs) == 1
            f_after = db.get(Finding, finding_id)
            assert f_after is not None and f_after.version == 2

        # Analyst/Reviewer cannot perform H8 signoff -> 403; Manager succeeds -> 200 COMPLETED
        assert (
            client.post(
                f"/api/v1/runs/{run_id}/signoff", headers=hdr_rev, json={"rationale": "Denied"}
            ).status_code
            == 403
        )
        ok_sign = client.post(
            f"/api/v1/runs/{run_id}/signoff",
            headers=hdr_mgr,
            json={"rationale": "Approved after H5"},
        )
        assert ok_sign.status_code == 200
        assert ok_sign.json()["status"] == RunStatus.COMPLETED.value
        with PgSession() as db:
            wps = (
                db.execute(select(Workpaper).where(Workpaper.audit_run_id == run_id))
                .scalars()
                .all()
            )
            assert len(wps) == 1
    finally:
        app.dependency_overrides.clear()


def test_wave4_lesson_authority_scoping_typed_ambiguity_and_reject_expire(
    tmp_path: Path,
) -> None:
    db_file = tmp_path / "lesson_scope.duckdb"
    conn = duckdb.connect(str(db_file))
    create_p2p_tables_duckdb(conn, with_primary_keys=False)
    t0 = datetime(2026, 6, 15, 10, 0, tzinfo=UTC)
    conn.executemany(
        "INSERT INTO employees VALUES (?, 'Ops', 'ACTIVE', 'APPROVER')",
        [("E-VALID",), ("E-EXPIRED",), ("REQ",)],
    )
    # E-VALID has active auth covering t0; E-EXPIRED expired 10 days before t0
    conn.executemany(
        "INSERT INTO employee_authorizations VALUES (?, ?, 'APPROVER', 1000000, ?, ?)",
        [
            ("AUTH-1", "E-VALID", t0 - timedelta(days=30), None),
            ("AUTH-2", "E-EXPIRED", t0 - timedelta(days=30), t0 - timedelta(days=10)),
        ],
    )
    conn.execute("INSERT INTO vendors VALUES ('V-SAME', 'Vendor X', 'OPS', ?, 'ACTIVE')", [t0])
    # All 3 FAIL dual-approval rule; ONLY PO-OK has valid active & authorized exception at t0
    conn.executemany(
        "INSERT INTO purchase_orders VALUES "
        "(?, 'PR', 'V-SAME', 'REQ', 700000, 'INR', ?, ?, 'ISSUED')",
        [
            ("PO-OK", t0, t0),
            ("PO-EXP-EXC", t0, t0),
            ("PO-BAD-AUTH", t0, t0),
        ],
    )
    conn.executemany(
        "INSERT INTO po_approvals VALUES (?, ?, 'E-VALID', ?, 'APPROVED')",
        [
            ("AP1", "PO-OK", t0 - timedelta(hours=1)),
            ("AP2", "PO-EXP-EXC", t0 - timedelta(hours=1)),
            ("AP3", "PO-BAD-AUTH", t0 - timedelta(hours=1)),
        ],
    )
    conn.executemany(
        "INSERT INTO approved_exceptions VALUES "
        "(?, 'purchase_order', ?, 'EMERGENCY_WAIVER', ?, ?, ?, 'Urgent')",
        [
            ("EX-OK", "PO-OK", "E-VALID", t0 - timedelta(days=1), t0 + timedelta(days=1)),
            (
                "EX-EXP",
                "PO-EXP-EXC",
                "E-VALID",
                t0 - timedelta(days=10),
                t0 - timedelta(days=2),
            ),
            (
                "EX-AUTH",
                "PO-BAD-AUTH",
                "E-EXPIRED",
                t0 - timedelta(days=1),
                t0 + timedelta(days=1),
            ),
        ],
    )
    conn.close()

    SessionLocal = _make_shared_sqlite_factory()
    with SessionLocal() as db:
        _seed_workspace_users(db)
        db.add(Policy(id="POL-1", workspace_id="WS-1", title="P2P"))
        db.flush()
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
            Control(id="POL-1:P2P-001", workspace_id="WS-1", policy_id="POL-1", family="threshold")
        )
        db.flush()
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
        db.flush()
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
                budget_used={},
            )
        )
        db.flush()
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
        db.flush()
        db.add(
            Review(
                id="REV-SEED",
                finding_id="F-SEED",
                finding_version=1,
                reviewer_id="REV-WS-1",
                decision="REJECT",
                reason_code="EMERGENCY_WAIVER",
                reason_text="Waiver",
                supporting_evidence_refs=["EX-OK"],
            )
        )
        db.commit()

        now_op = datetime.now(UTC)
        lesson = propose_lesson(
            db,
            workspace_id="WS-1",
            control_id="P2P-001",
            policy_version=1,
            pattern={"vendor_id": "V-SAME"},
            required_conditions=["EMERGENCY_WAIVER"],
            source_review_id="REV-SEED",
            valid_from=now_op - timedelta(days=5),
            valid_until=now_op + timedelta(days=5),
        )
        approve_lesson(
            db,
            workspace_id="WS-1",
            lesson_id=lesson.id,
            actor_id="REV-WS-1",
            actor_role=Role.REVIEWER,
        )
        # Vacuous {} pattern row in DB must NEVER match
        empty_lesson = ReviewerLesson(
            workspace_id="WS-1",
            control_id="POL-1:P2P-001",
            policy_version=1,
            pattern={},
            required_conditions=["EMERGENCY_WAIVER"],
            source_review_id="REV-SEED",
            approved_by="REV-WS-1",
            valid_from=now_op - timedelta(days=5),
            valid_until=now_op + timedelta(days=5),
            status=LessonStatus.ACTIVE.value,
        )
        db.add(empty_lesson)
        db.add(
            AuditRun(
                id="RUN-L1",
                workspace_id="WS-1",
                policy_version_id="PV-1",
                dataset_snapshot_id="SNAP-1",
                idempotency_key="run-l1",
                status="CREATED",
                budget_profile="DEMO",
                budget_used={},
            )
        )
        db.commit()

        run_audit_graph(db, run_id="RUN-L1")

        cls_by_key = {c.entity_key: c for c in db.execute(select(Classification)).scalars().all()}
        assert cls_by_key["PO-OK"].status == ClassificationStatus.EXEMPT.value
        assert cls_by_key["PO-OK"].details["original_classification"] == "FAIL"
        assert cls_by_key["PO-OK"].details["applied_lesson_ids"] == lesson.id
        assert cls_by_key["PO-OK"].details["exemption_evidence_ids"] == "EX-OK"
        # Expired exception & expired authorizer NEVER exempt!
        assert cls_by_key["PO-EXP-EXC"].status == ClassificationStatus.FAIL.value
        assert cls_by_key["PO-BAD-AUTH"].status == ClassificationStatus.FAIL.value

        vacuous_check = retrieve_applicable_lessons(
            db,
            workspace_id="WS-1",
            control_id="POL-1:P2P-001",
            policy_version=1,
            entity_context={
                "vendor_id": "V-UNRELATED",
                "verified_conditions": ["EMERGENCY_WAIVER"],
                "supporting_evidence_ids": ["EX-1"],
            },
            as_of=t0,
        )
        assert empty_lesson.id not in [x.id for x in vacuous_check.applicable_lessons]

    # Typed ambiguity validation + /lessons reject/expire endpoints
    def _override_db():
        with SessionLocal() as s:
            yield s

    app.dependency_overrides[get_app_db] = _override_db
    try:
        with patch("backend.app.api.runs.AppSessionLocal", SessionLocal):
            client = TestClient(app)
            hdr_ana = {
                "Authorization": f"Bearer {issue_access_token('ANA-WS-1')}",
                "X-Workspace-ID": "WS-1",
            }
            hdr_rev = {
                "Authorization": f"Bearer {issue_access_token('REV-WS-1')}",
                "X-Workspace-ID": "WS-1",
            }
            hdr_mgr = {
                "Authorization": f"Bearer {issue_access_token('MGR-WS-1')}",
                "X-Workspace-ID": "WS-1",
            }

            pol_amb = client.post(
                "/api/v1/policies",
                headers=hdr_ana,
                data={"title": "Ambiguous Policy"},
                files={
                    "file": (
                        "amb.txt",
                        b"Section 9.1\nSignificant purchases require finance approval.",
                        "text/plain",
                    )
                },
            ).json()
            snap_res = client.post(
                "/api/v1/datasets/generate",
                headers=hdr_ana,
                json={"dataset_id": "assaybench-p2p-v1", "seed": 42, "scenario": "small"},
            ).json()
            run_amb = client.post(
                "/api/v1/runs",
                headers=hdr_ana,
                json={
                    "policy_version_id": pol_amb["policy_version_id"],
                    "dataset_snapshot_id": snap_res["snapshot_id"],
                    "idempotency_key": "amb-run",
                },
            )
            assert run_amb.status_code == 202
            pending = client.get("/api/v1/reviews/pending", headers=hdr_rev).json()
            clar_id = pending["clarifications"][0]["id"]

            # Negative/empty resolution rejected with 400 by typed ThresholdResolution
            bad_clar = client.post(
                f"/api/v1/clarifications/{clar_id}/resolve",
                headers=hdr_rev,
                json={"resolution": {"threshold": -50}},
            )
            assert bad_clar.status_code == 400

            good_clar = client.post(
                f"/api/v1/clarifications/{clar_id}/resolve",
                headers=hdr_rev,
                json={"resolution": {"threshold": 250000, "currency": "INR", "operator": "gt"}},
            )
            assert good_clar.status_code == 200
            assert good_clar.json()["new_version"] == 2

            # Reject + Expire endpoints on lessons
            prop = client.post(
                "/api/v1/lessons",
                headers=hdr_rev,
                json={
                    "control_id": "P2P-001",
                    "policy_version": 1,
                    "pattern": {"vendor_id": "V-REJ"},
                    "required_conditions": ["COND"],
                    "source_review_id": "REV-SEED",
                    "valid_from": "2026-01-01T00:00:00Z",
                    "valid_until": "2026-12-31T00:00:00Z",
                },
            ).json()
            assert (
                client.post(f"/api/v1/lessons/{prop['lesson_id']}/reject", headers=hdr_rev).json()[
                    "status"
                ]
                == "REJECTED"
            )
            assert (
                client.post(f"/api/v1/lessons/{lesson.id}/expire", headers=hdr_mgr).json()["status"]
                == "EXPIRED"
            )
    finally:
        app.dependency_overrides.clear()


def test_wave4_provider_di_tool_gateway_fixture_check_and_model_tool_calls(
    tmp_path: Path,
) -> None:
    # 1. Semantic fixture pre-flight catches bad SQL cleanly before execution
    conn = duckdb.connect(":memory:")
    create_p2p_tables_duckdb(conn, with_primary_keys=False)
    schema = inspect_schema_duckdb(conn, allowed_tables=None)
    conn.close()
    fix_fn = _build_fixture_check_fn(schema, frozenset(schema.tables))
    assert fix_fn(
        CompiledQuery(
            "P2P-001",
            "SELECT nonexistent_col AS entity_id, 'PASS' AS test_status FROM purchase_orders",
            {},
            "purchase_order",
        )
    )
    assert (
        fix_fn(
            CompiledQuery(
                "P2P-001",
                "SELECT po_id AS entity_id, 'PASS' AS test_status FROM purchase_orders",
                {},
                "purchase_order",
            )
        )
        == []
    )

    # 2. FastAPI DI provider injection on /policies + ToolGateway + ModelCall persistence
    seen_tiers: list[str] = []

    def _mock_transport(model: str, sys_p: str, usr_p: str) -> tuple[str, int, int]:
        seen_tiers.append(model)
        if "verifier" in model.lower():
            return (
                json.dumps(
                    {
                        "sql": (
                            "SELECT p.po_id AS entity_id, "
                            "CASE WHEN EXISTS (SELECT 1 FROM po_approvals a "
                            "WHERE a.po_id = p.po_id AND a.employee_id = p.requester_id "
                            "AND a.decision = 'APPROVED') "
                            "THEN 'FAIL' ELSE 'PASS' END AS test_status "
                            "FROM purchase_orders p ORDER BY p.po_id"
                        ),
                        "methodology": "Independent SoD verification",
                    }
                ),
                35,
                25,
            )
        return (
            json.dumps(
                {
                    "controls": [
                        {
                            "control_id": "P2P-002",
                            "family": "segregation_of_duties",
                            "source": {
                                "policy_id": json.loads(usr_p)["policy_id"],
                                "policy_version": 1,
                                "page": 1,
                                "section": "4.2",
                                "clause": (
                                    "The employee requesting a purchase order cannot approve "
                                    "that purchase order."
                                ),
                            },
                            "objective": "Prevent self approval",
                            "population": {"entity": "purchase_order", "primary_key": "po_id"},
                            "requirement": {
                                "operation": "not_exists",
                                "relationship": "po_approvals",
                            },
                        }
                    ]
                }
            ),
            50,
            40,
        )

    provider = ModelProviderAdapter(_mock_transport)
    SessionLocal = _make_shared_sqlite_factory()
    with SessionLocal() as db:
        _seed_workspace_users(db)

    def _override_db():
        with SessionLocal() as s:
            yield s

    app.dependency_overrides[get_app_db] = _override_db
    app.dependency_overrides[get_model_provider] = lambda: provider
    try:
        client = TestClient(app)
        hdr_ana = {
            "Authorization": f"Bearer {issue_access_token('ANA-WS-1')}",
            "X-Workspace-ID": "WS-1",
        }
        pol = client.post(
            "/api/v1/policies",
            headers=hdr_ana,
            data={"title": "DI Policy"},
            files={
                "file": (
                    "sod.txt",
                    b"Section 4.2\nThe employee requesting a purchase order cannot approve "
                    b"that purchase order.",
                    "text/plain",
                )
            },
        )
        assert pol.status_code == 201
        assert "fast-structured-model" in seen_tiers

        snap = client.post(
            "/api/v1/datasets/generate",
            headers=hdr_ana,
            json={"dataset_id": "assaybench-p2p-v1", "seed": 42, "scenario": "small"},
        ).json()

        with SessionLocal() as db:
            run_obj = AuditRun(
                id="RUN-GW-1",
                workspace_id="WS-1",
                policy_version_id=pol.json()["policy_version_id"],
                dataset_snapshot_id=snap["snapshot_id"],
                idempotency_key="gw-1",
                status="CREATED",
                budget_profile="DEMO",
                budget_used={},
            )
            db.add(run_obj)
            db.commit()

            run_audit_graph(db, run_id="RUN-GW-1", provider=provider)

            tool_names = {
                tc.tool_name
                for tc in db.execute(select(ToolCall).where(ToolCall.audit_run_id == "RUN-GW-1"))
                .scalars()
                .all()
            }
            assert {
                "inspect_schema",
                "validate_test_plan",
                "run_sql",
                "get_records",
                "search_lessons",
            }.issubset(tool_names)

            model_calls = (
                db.execute(select(ModelCall).where(ModelCall.audit_run_id == "RUN-GW-1"))
                .scalars()
                .all()
            )
            assert len(model_calls) >= 1
    finally:
        app.dependency_overrides.clear()
