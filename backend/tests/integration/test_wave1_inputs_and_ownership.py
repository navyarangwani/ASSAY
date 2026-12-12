"""Exhaustive Wave 1 tests for identity, atomic revisions, offsets, and immutable snapshots."""

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

import duckdb
import pymupdf
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from assaybench.schemas.p2p_tables import create_p2p_tables_duckdb
from backend.app.config.settings import get_settings
from backend.app.db.session import get_app_db
from backend.app.main import app
from backend.app.models.app_models import (
    AuditRun,
    Base,
    ControlVersion,
    DatasetSnapshot,
    PolicyVersion,
    User,
    Workspace,
    WorkspaceMembership,
)
from backend.app.orchestration.graph import run_audit_graph
from backend.app.services.auth import issue_access_token
from backend.app.services.ingestion import chunk_pages_into_clauses, extract_document_pages
from backend.app.services.storage import read_verified_policy_bytes


def _make_sqlite_factory() -> sessionmaker[Session]:
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def _auth_headers(
    workspace_id: str, user_id: str, extra: dict[str, str] | None = None
) -> dict[str, str]:
    hdr = {
        "Authorization": f"Bearer {issue_access_token(user_id)}",
        "X-Workspace-ID": workspace_id,
    }
    if extra:
        hdr.update(extra)
    return hdr


def _make_policy_pdf(text: str) -> bytes:
    doc = pymupdf.open()
    page = doc.new_page()
    page.insert_text((72, 72), text)
    data = doc.tobytes()
    doc.close()
    return data


def _make_p2p_duckdb(path: Path, po_id: str, amount: int) -> None:
    conn = duckdb.connect(str(path))
    create_p2p_tables_duckdb(conn, with_primary_keys=True)
    conn.execute("INSERT INTO employees VALUES ('E1', 'Ops', 'ACTIVE', 'APPROVER')")
    conn.execute("INSERT INTO employees VALUES ('REQ', 'Ops', 'ACTIVE', 'REQUESTER')")
    conn.execute(
        "INSERT INTO employee_authorizations VALUES "
        "('A1', 'E1', 'APPROVER', 2000000, '2026-01-01T00:00:00+00:00', NULL)"
    )
    conn.execute(
        "INSERT INTO vendors VALUES ('V1', 'Acme', 'IT', '2026-01-01T00:00:00+00:00', 'ACTIVE')"
    )
    conn.execute(
        "INSERT INTO purchase_requisitions VALUES "
        "('PR1', 'REQ', '2026-01-02T00:00:00+00:00', ?, 'Ops')",
        [amount],
    )
    conn.execute(
        "INSERT INTO purchase_orders VALUES "
        "(?, 'PR1', 'V1', 'REQ', ?, 'INR', '2026-01-05T10:00:00+00:00', "
        "'2026-01-05T11:00:00+00:00', 'ISSUED')",
        [po_id, amount],
    )
    conn.execute(
        "INSERT INTO po_approvals VALUES ('AP1', ?, 'E1', '2026-01-05T09:00:00+00:00', 'APPROVED')",
        [po_id],
    )
    conn.execute("INSERT INTO payment_allocations VALUES ('AL1', 'P1', 'I1', ?)", [amount])
    conn.close()


def test_wave1_identity_membership_ownership_and_all_role_permissions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ARTIFACT_STORAGE_DIR", str(tmp_path / "artifacts"))
    get_settings.cache_clear()
    SessionLocal = _make_sqlite_factory()
    with SessionLocal() as db:
        db.add_all([Workspace(id="WS-A", name="Alpha"), Workspace(id="WS-B", name="Beta")])
        db.add_all(
            [
                User(id="ANA-A", email="ana_a@t", display_name="Analyst A"),
                User(id="REV-A", email="rev_a@t", display_name="Reviewer A"),
                User(id="MGR-A", email="mgr_a@t", display_name="Manager A"),
                User(id="ADM-A", email="adm_a@t", display_name="Admin A"),
                User(id="SVC-A", email="svc_a@t", display_name="Service A"),
                User(id="ANA-B", email="ana_b@t", display_name="Analyst B"),
            ]
        )
        db.add_all(
            [
                WorkspaceMembership(workspace_id="WS-A", user_id="ANA-A", role="ANALYST"),
                WorkspaceMembership(workspace_id="WS-A", user_id="REV-A", role="REVIEWER"),
                WorkspaceMembership(workspace_id="WS-A", user_id="MGR-A", role="MANAGER"),
                WorkspaceMembership(workspace_id="WS-A", user_id="ADM-A", role="ADMINISTRATOR"),
                WorkspaceMembership(workspace_id="WS-A", user_id="SVC-A", role="SERVICE_ACCOUNT"),
                WorkspaceMembership(workspace_id="WS-B", user_id="ANA-B", role="ANALYST"),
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

            # 1. Credential & header spoofing checks
            spoof_hdr = {
                "X-Workspace-ID": "WS-A",
                "X-User-ID": "ANA-A",
                "X-User-Role": "ANALYST",
            }
            assert client.get("/api/v1/policies", headers=spoof_hdr).status_code == 401
            bad_tok = {"Authorization": "Bearer bad.token", "X-Workspace-ID": "WS-A"}
            assert client.get("/api/v1/policies", headers=bad_tok).status_code == 401

            expired_tok = issue_access_token("ANA-A", ttl_seconds=1)
            with patch("backend.app.services.auth.time.time", return_value=9999999999):
                exp_hdr = {"Authorization": f"Bearer {expired_tok}", "X-Workspace-ID": "WS-A"}
                assert client.get("/api/v1/policies", headers=exp_hdr).status_code == 401

            esc_hdr = _auth_headers("WS-A", "ANA-A", {"X-User-Role": "MANAGER"})
            assert client.get("/api/v1/policies", headers=esc_hdr).status_code == 403
            sub_hdr = _auth_headers("WS-A", "ANA-A", {"X-User-ID": "REV-A"})
            assert client.get("/api/v1/policies", headers=sub_hdr).status_code == 403
            assert (
                client.get("/api/v1/policies", headers=_auth_headers("WS-B", "ANA-A")).status_code
                == 403
            )

            # Seed WS-A & WS-B artifacts
            pdf_bytes = _make_policy_pdf(
                "Section 4.1\nPurchase orders exceeding INR 500000 must receive two "
                "distinct authorized approvals before issuance."
            )
            pol_a = client.post(
                "/api/v1/policies",
                headers=_auth_headers("WS-A", "ANA-A"),
                data={"title": "Alpha Policy"},
                files={"file": ("alpha.pdf", pdf_bytes, "application/pdf")},
            )
            assert pol_a.status_code == 201
            pol_a_id = pol_a.json()["policy_id"]
            pv_a_id = pol_a.json()["policy_version_id"]

            pol_b = client.post(
                "/api/v1/policies",
                headers=_auth_headers("WS-B", "ANA-B"),
                data={"title": "Beta Policy"},
                files={"file": ("beta.pdf", pdf_bytes, "application/pdf")},
            )
            assert pol_b.status_code == 201
            pv_b_id = pol_b.json()["policy_version_id"]

            snap_a = client.post(
                "/api/v1/datasets/generate",
                headers=_auth_headers("WS-A", "ANA-A"),
                json={"dataset_id": "assaybench-p2p-v1", "seed": 42, "scenario": "small"},
            ).json()
            snap_b = client.post(
                "/api/v1/datasets/generate",
                headers=_auth_headers("WS-B", "ANA-B"),
                json={"dataset_id": "assaybench-p2p-v1", "seed": 43, "scenario": "small"},
            ).json()

            # 2. Cross-workspace relationship hijack attempts return 404
            hijack = client.post(
                "/api/v1/policies",
                headers=_auth_headers("WS-B", "ANA-B"),
                data={"title": "Hijack", "policy_id": pol_a_id},
                files={"file": ("hijack.txt", b"Section 1\nOrders must pass.", "text/plain")},
            )
            assert hijack.status_code == 404
            cross_pv = client.post(
                "/api/v1/runs",
                headers=_auth_headers("WS-B", "ANA-B"),
                json={
                    "policy_version_id": pv_a_id,
                    "dataset_snapshot_id": snap_b["snapshot_id"],
                    "idempotency_key": "cross-ws-pv",
                },
            )
            assert cross_pv.status_code == 404
            cross_snap = client.post(
                "/api/v1/runs",
                headers=_auth_headers("WS-B", "ANA-B"),
                json={
                    "policy_version_id": pv_b_id,
                    "dataset_snapshot_id": snap_a["snapshot_id"],
                    "idempotency_key": "cross-ws-snap",
                },
            )
            assert cross_snap.status_code == 404

            # Create legitimate WS-A run
            run_a = client.post(
                "/api/v1/runs",
                headers=_auth_headers("WS-A", "ANA-A"),
                json={
                    "policy_version_id": pv_a_id,
                    "dataset_snapshot_id": snap_a["snapshot_id"],
                    "idempotency_key": "ws-a-run-1",
                },
            )
            assert run_a.status_code == 202
            run_id = run_a.json()["run_id"]
            findings = client.get(
                f"/api/v1/runs/{run_id}/findings", headers=_auth_headers("WS-A", "ANA-A")
            ).json()
            assert len(findings) >= 1
            fid = findings[0]["id"]

            # 3. Exhaustive Role Matrix across reads & writes
            for restricted_uid in ("ADM-A", "SVC-A"):
                hdr = _auth_headers("WS-A", restricted_uid)
                for path in (
                    "/api/v1/policies",
                    f"/api/v1/policies/{pol_a_id}",
                    f"/api/v1/datasets/{snap_a['dataset_id']}/schema",
                    "/api/v1/runs",
                    f"/api/v1/runs/{run_id}/findings",
                    f"/api/v1/findings/{fid}/evidence",
                    "/api/v1/reviews/pending",
                    "/api/v1/lessons",
                ):
                    assert client.get(path, headers=hdr).status_code == 403
                denied_up = client.post(
                    "/api/v1/policies",
                    headers=hdr,
                    data={"title": "X"},
                    files={"file": ("x.txt", b"Section 1\nOrders must pass.", "text/plain")},
                )
                assert denied_up.status_code == 403

            for uid in ("REV-A", "MGR-A"):
                hdr = _auth_headers("WS-A", uid)
                assert client.get("/api/v1/policies", headers=hdr).status_code == 200
                assert client.get(f"/api/v1/runs/{run_id}/findings", headers=hdr).status_code == 200
                denied_run = client.post(
                    "/api/v1/runs",
                    headers=hdr,
                    json={
                        "policy_version_id": pv_a_id,
                        "dataset_snapshot_id": snap_a["snapshot_id"],
                        "idempotency_key": f"denied-{uid}",
                    },
                )
                assert denied_run.status_code == 403
    finally:
        app.dependency_overrides.clear()
        get_settings.cache_clear()


def test_wave1_policy_bytes_offsets_size_limit_and_corrupt_pdf(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ARTIFACT_STORAGE_DIR", str(tmp_path / "artifacts"))
    get_settings.cache_clear()

    raw_txt = (
        "Section 4.1\n"
        "Purchase orders exceeding INR 500000 must receive two distinct authorized approvals.\n\n"
        "Section 4.2\n"
        "The employee requesting a purchase order cannot approve that purchase order."
    )
    pages = extract_document_pages("p.txt", raw_txt.encode("utf-8"))
    clauses = chunk_pages_into_clauses(pages)
    assert len(clauses) == 2
    for ch in clauses:
        assert pages[ch.page_number - 1].text[ch.char_start : ch.char_end] == ch.raw_text

    SessionLocal = _make_sqlite_factory()
    with SessionLocal() as db:
        db.add(Workspace(id="WS-1", name="Acme"))
        db.add(User(id="U-1", email="u1@t", display_name="User 1"))
        db.add(WorkspaceMembership(workspace_id="WS-1", user_id="U-1", role="ANALYST"))
        db.commit()

    def _override_db():
        with SessionLocal() as s:
            yield s

    app.dependency_overrides[get_app_db] = _override_db
    try:
        client = TestClient(app)
        hdr = _auth_headers("WS-1", "U-1")

        # Corrupt / truncated PDF with valid %PDF- header returns 400 (not 500)
        corrupt = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n"
        bad_resp = client.post(
            "/api/v1/policies",
            headers=hdr,
            data={"title": "Truncated PDF"},
            files={"file": ("broken.pdf", corrupt, "application/pdf")},
        )
        assert bad_resp.status_code == 400

        # Oversize upload > 10 MB returns 413 cleanly
        big_bytes = b"Section 1\nOrders must pass.\n" + (b"x" * (10 * 1024 * 1024 + 10))
        big_resp = client.post(
            "/api/v1/policies",
            headers=hdr,
            data={"title": "Too Big"},
            files={"file": ("huge.txt", big_bytes, "text/plain")},
        )
        assert big_resp.status_code == 413

        # Valid upload persists exact original bytes verified by SHA-256
        pdf_bytes = _make_policy_pdf(raw_txt)
        ok_resp = client.post(
            "/api/v1/policies",
            headers=hdr,
            data={"title": "Valid PDF"},
            files={"file": ("valid.pdf", pdf_bytes, "application/pdf")},
        )
        assert ok_resp.status_code == 201
        body = ok_resp.json()
        assert read_verified_policy_bytes(body["storage_uri"], body["sha256"]) == pdf_bytes
    finally:
        app.dependency_overrides.clear()
        get_settings.cache_clear()


def test_wave1_policy_revision_atomic_retry_and_concurrency_postgres(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ARTIFACT_STORAGE_DIR", str(tmp_path / "pg_artifacts"))
    get_settings.cache_clear()

    settings = get_settings()
    engine = create_engine(settings.application_database_url)
    PgSession = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)

    ws_id = f"WS-REV-{uuid4().hex[:8]}"
    user_id = f"USR-REV-{uuid4().hex[:8]}"
    with PgSession() as db:
        db.add(Workspace(id=ws_id, name="PG Revision Test"))
        db.add(User(id=user_id, email=f"{user_id}@test.local", display_name="PG Analyst"))
        db.add(WorkspaceMembership(workspace_id=ws_id, user_id=user_id, role="ANALYST"))
        db.commit()

    def _override_db():
        with PgSession() as s:
            yield s

    app.dependency_overrides[get_app_db] = _override_db
    try:
        client = TestClient(app, raise_server_exceptions=False)
        hdr = _auth_headers(ws_id, user_id)

        v1_pdf = _make_policy_pdf(
            "Section 4.1\nPurchase orders exceeding INR 500000 must receive two distinct "
            "authorized approvals.\n\n"
            "Section 4.2\nThe employee requesting a purchase order cannot approve that order."
        )
        r1 = client.post(
            "/api/v1/policies",
            headers=hdr,
            data={"title": "P2P Policy"},
            files={"file": ("p_v1.pdf", v1_pdf, "application/pdf")},
        )
        assert r1.status_code == 201
        d1 = r1.json()
        assert d1["version"] == 1
        assert d1["extracted_controls"] == 2
        policy_id = d1["policy_id"]

        # Failed changed upload rolls back completely (zero partial v2 PolicyVersion committed!)
        v2_pdf = _make_policy_pdf(
            "Section 4.1\nPurchase orders exceeding INR 250000 must receive two distinct "
            "authorized approvals.\n\n"
            "Section 4.2\nThe employee requesting a purchase order cannot approve that order."
        )
        with patch(
            "backend.app.api.policies.PolicyInterpreterAgent.interpret_clauses",
            side_effect=RuntimeError("Simulated mid-extraction crash"),
        ):
            r_fail = client.post(
                "/api/v1/policies",
                headers=hdr,
                data={"title": "P2P Policy", "policy_id": policy_id},
                files={"file": ("p_v2.pdf", v2_pdf, "application/pdf")},
            )
            assert r_fail.status_code == 500

        versions_after_fail = client.get(
            f"/api/v1/policies/{policy_id}/versions", headers=hdr
        ).json()
        assert [v["version"] for v in versions_after_fail] == [1]

        # Clean retry succeeds as v2 with per-control version == 2 and accurate count
        r2 = client.post(
            "/api/v1/policies",
            headers=hdr,
            data={"title": "P2P Policy", "policy_id": policy_id},
            files={"file": ("p_v2.pdf", v2_pdf, "application/pdf")},
        )
        assert r2.status_code == 201
        d2 = r2.json()
        assert d2["version"] == 2
        assert d2["reused"] is False
        assert d2["extracted_controls"] == 2
        v2_ctrls = client.get(
            f"/api/v1/policies/{policy_id}/controls?policy_version_id={d2['policy_version_id']}",
            headers=hdr,
        ).json()
        assert len(v2_ctrls) == 2
        assert all(c["version"] == 2 for c in v2_ctrls)

        # Re-upload identical v2 returns reused=True and actual committed control count (2)
        r2_same = client.post(
            "/api/v1/policies",
            headers=hdr,
            data={"title": "P2P Policy", "policy_id": policy_id},
            files={"file": ("p_v2.pdf", v2_pdf, "application/pdf")},
        )
        assert r2_same.status_code == 201
        assert r2_same.json()["reused"] is True
        assert r2_same.json()["extracted_controls"] == 2

        # Concurrent changed revisions serialize cleanly on live PostgreSQL
        v3_cand_a = _make_policy_pdf(
            "Section 4.1\nPurchase orders exceeding INR 300000 must receive two distinct "
            "authorized approvals."
        )
        v3_cand_b = _make_policy_pdf(
            "Section 4.1\nPurchase orders exceeding INR 350000 must receive two distinct "
            "authorized approvals."
        )

        def _upload_rev(content_bytes: bytes, name: str) -> dict[str, object]:
            c = TestClient(app)
            resp = c.post(
                "/api/v1/policies",
                headers=hdr,
                data={"title": "P2P Policy", "policy_id": policy_id},
                files={"file": (name, content_bytes, "application/pdf")},
            )
            assert resp.status_code == 201
            return dict(resp.json())

        with ThreadPoolExecutor(max_workers=2) as pool:
            res_a, res_b = list(
                pool.map(
                    lambda args: _upload_rev(*args),
                    [(v3_cand_a, "p_a.pdf"), (v3_cand_b, "p_b.pdf")],
                )
            )
        assert sorted([int(str(res_a["version"])), int(str(res_b["version"]))]) == [3, 4]
        with PgSession() as db:
            pvs = (
                db.execute(select(PolicyVersion).where(PolicyVersion.policy_id == policy_id))
                .scalars()
                .all()
            )
            cvs = (
                db.execute(
                    select(ControlVersion).where(
                        ControlVersion.policy_version_id.in_([pv.id for pv in pvs])
                    )
                )
                .scalars()
                .all()
            )
            assert len(pvs) == 4
            assert len(cvs) == 6
    finally:
        app.dependency_overrides.clear()
        get_settings.cache_clear()


def test_wave1_immutable_snapshots_identical_schema_different_rows_and_digest_tamper(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ARTIFACT_STORAGE_DIR", str(tmp_path / "artifacts"))
    get_settings.cache_clear()

    SessionLocal = _make_sqlite_factory()
    with SessionLocal() as db:
        db.add(Workspace(id="WS-1", name="Acme"))
        db.add(User(id="U-1", email="snap@t", display_name="Snap Analyst"))
        db.add(WorkspaceMembership(workspace_id="WS-1", user_id="U-1", role="ANALYST"))
        db.commit()

    def _override_db():
        with SessionLocal() as s:
            yield s

    app.dependency_overrides[get_app_db] = _override_db
    try:
        with patch("backend.app.api.runs.AppSessionLocal", SessionLocal):
            client = TestClient(app)
            hdr = _auth_headers("WS-1", "U-1")

            staging = tmp_path / "shared_export.duckdb"
            _make_p2p_duckdb(staging, "PO-ROW-A", 600000)
            r_snap1 = client.post(
                "/api/v1/datasets",
                headers=hdr,
                json={"name": "Export A", "duckdb_path": str(staging)},
            )
            assert r_snap1.status_code == 201
            d_snap1 = r_snap1.json()

            # Overwrite the same host staging path with DIFFERENT rows under IDENTICAL schema
            staging.unlink()
            _make_p2p_duckdb(staging, "PO-ROW-B", 900000)
            r_snap2 = client.post(
                "/api/v1/datasets",
                headers=hdr,
                json={"name": "Export B", "duckdb_path": str(staging)},
            )
            assert r_snap2.status_code == 201
            d_snap2 = r_snap2.json()

            # Same schema_fingerprint, DIFFERENT content_hash, BOTH preserved independently
            assert d_snap1["schema_fingerprint"] == d_snap2["schema_fingerprint"]
            assert d_snap1["content_hash"] != d_snap2["content_hash"]
            assert d_snap1["snapshot_id"] != d_snap2["snapshot_id"]

            # Delete original host staging file; both immutable snapshots still inspect cleanly
            staging.unlink()
            assert (
                client.get(
                    f"/api/v1/datasets/{d_snap1['dataset_id']}/quality", headers=hdr
                ).status_code
                == 200
            )
            assert (
                client.get(
                    f"/api/v1/datasets/{d_snap2['dataset_id']}/quality", headers=hdr
                ).status_code
                == 200
            )

            # Run replay verification: check snap1 still holds PO-ROW-A (600000), NOT PO-ROW-B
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
            run1 = client.post(
                "/api/v1/runs",
                headers=hdr,
                json={
                    "policy_version_id": pol["policy_version_id"],
                    "dataset_snapshot_id": d_snap1["snapshot_id"],
                    "idempotency_key": "snap1-run",
                },
            ).json()["run_id"]
            f1 = client.get(f"/api/v1/runs/{run1}/findings", headers=hdr).json()
            assert [f["entity_ids"] for f in f1] == [["PO-ROW-A"]]

            # Tamper Snapshot 1 bytes on disk -> API returns 409 and graph fails digest check
            with SessionLocal() as db:
                s1 = db.get(DatasetSnapshot, d_snap1["snapshot_id"])
                assert s1 is not None
                stored_file = Path(str(s1.manifest["duckdb_path"]))
                stored_file.write_bytes(stored_file.read_bytes() + b"TAMPER")
            assert (
                client.get(
                    f"/api/v1/datasets/{d_snap1['dataset_id']}/quality", headers=hdr
                ).status_code
                == 409
            )

            with SessionLocal() as db:
                run_tamper = AuditRun(
                    id="RUN-TAMPER-SNAP",
                    workspace_id="WS-1",
                    policy_version_id=pol["policy_version_id"],
                    dataset_snapshot_id=d_snap1["snapshot_id"],
                    idempotency_key="tamper-snap-run",
                    status="CREATED",
                    budget_profile="DEMO",
                    budget_used={},
                )
                db.add(run_tamper)
                db.commit()
                with pytest.raises(ValueError, match="digest mismatch"):
                    run_audit_graph(db, run_id="RUN-TAMPER-SNAP")
    finally:
        app.dependency_overrides.clear()
        get_settings.cache_clear()
