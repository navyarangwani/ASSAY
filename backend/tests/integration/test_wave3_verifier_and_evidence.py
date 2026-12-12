"""Exhaustive Wave 3 tests covering Blocker 06, Blocker 07, and High 08."""

import base64
import importlib
import json
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path

import duckdb
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from assaybench.schemas.p2p_tables import create_p2p_tables_duckdb
from backend.app.agents.verifier import AdversarialVerifierAgent
from backend.app.compiler.control_ir import (
    ApplicabilitySpec,
    ControlIR,
    ControlRequirement,
    PopulationSpec,
    Predicate,
    SourceRef,
)
from backend.app.config.settings import get_settings
from backend.app.models.app_models import (
    AuditRun,
    Base,
    Classification,
    Control,
    ControlVersion,
    Dataset,
    DatasetSnapshot,
    EvidenceEvent,
    EvidenceRecord,
    Finding,
    Policy,
    PolicyVersion,
    VerificationResult,
    WorkflowEvent,
    Workspace,
)
from backend.app.orchestration.graph import run_audit_graph
from backend.app.providers.llm import ModelProviderAdapter
from backend.app.schemas.enums import ClassificationStatus, RunStatus, VerificationStatus
from backend.app.services.anchor import advance_merkle_frontier, anchor_path
from backend.app.services.evidence import collect_and_seal_evidence
from backend.app.services.integrity import (
    CheckpointSigner,
    canonical_bytes,
    compute_merkle_root,
    verify_run_integrity,
)
from backend.app.services.storage import sha256_file, store_policy_bytes
from backend.app.tools.schema_tool import inspect_schema_duckdb
from backend.app.tools.sql_tool import execute_readonly_duckdb


def _make_sqlite() -> sessionmaker[Session]:
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def test_wave3_verifier_decoupled_independent_and_not_verified_fallback() -> None:
    import ast

    # Verifier & verifier_rules must NEVER import sql_compiler or compile_control_ir
    for mod_name in ("backend.app.agents.verifier", "backend.app.agents.verifier_rules"):
        mod = importlib.import_module(mod_name)
        tree = ast.parse(Path(mod.__file__ or "").read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module:
                assert "sql_compiler" not in node.module
                assert all(alias.name != "compile_control_ir" for alias in node.names)
            elif isinstance(node, ast.Import):
                assert all("sql_compiler" not in alias.name for alias in node.names)

    conn = duckdb.connect(":memory:")
    create_p2p_tables_duckdb(conn, with_primary_keys=False)
    t0 = datetime(2026, 6, 1, 10, 0, tzinfo=UTC)
    conn.executemany(
        "INSERT INTO employees VALUES (?, 'Ops', 'ACTIVE', 'APPROVER')",
        [("E1",), ("E2",), ("REQ",)],
    )
    conn.executemany(
        "INSERT INTO employee_authorizations VALUES (?, ?, 'APPROVER', 2000000, ?, NULL)",
        [("A1", "E1", t0 - timedelta(days=5)), ("A2", "E2", t0 - timedelta(days=5))],
    )
    conn.executemany(
        "INSERT INTO purchase_orders VALUES (?, 'PR', 'V1', 'REQ', 700000, 'INR', ?, ?, 'ISSUED')",
        [("PO-TP", t0, t0), ("PO-FP", t0, t0), ("PO-FN", t0, t0)],
    )
    conn.executemany(
        "INSERT INTO po_approvals VALUES (?, ?, ?, ?, 'APPROVED')",
        [
            ("AP1", "PO-TP", "E1", t0 - timedelta(hours=1)),
            ("AP2", "PO-FP", "E1", t0 - timedelta(hours=2)),
            ("AP3", "PO-FP", "E2", t0 - timedelta(hours=1)),
            ("AP4", "PO-FN", "E1", t0 - timedelta(hours=1)),
        ],
    )
    schema = inspect_schema_duckdb(conn)
    ir = ControlIR(
        control_id="P2P-001",
        family="threshold",
        source=SourceRef(
            policy_id="POL", policy_version=1, page=1, section="4.1", clause="Two approvals."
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

    # Buggy executor claims PO-FP=FAIL, PO-FN=PASS, PO-TP=FAIL (no LLM transport)
    summary = AdversarialVerifierAgent().verify_control(
        ir=ir,
        schema=schema,
        executor_rows=[
            {"entity_id": "PO-TP", "test_status": "FAIL"},
            {"entity_id": "PO-FP", "test_status": "FAIL"},
            {"entity_id": "PO-FN", "test_status": "PASS"},
        ],
        execute_fn=lambda q: execute_readonly_duckdb(conn, q),
        dialect="duckdb",
    )
    assert summary.provenance_mode == "independent_rules"
    assert summary.confirmed == 1  # True positive retained (PO-TP)
    assert summary.rejected == 1  # Seeded false positive removed (PO-FP)
    assert summary.missed_violations_found == 1  # Missed violation flagged (PO-FN)

    # Unsupported pattern emits NOT_VERIFIED explicitly (never falls back to executor compiler)
    unsupported_ir = ir.model_copy(
        update={
            "family": "duplicates",
            "requirement": ControlRequirement(operation="count", relationship="po_approvals"),
        }
    )
    no_ver = AdversarialVerifierAgent(allow_rule_verification=True).verify_control(
        ir=unsupported_ir,
        schema=schema,
        executor_rows=[{"entity_id": "PO-TP", "test_status": "FAIL"}],
        execute_fn=lambda q: execute_readonly_duckdb(conn, q),
    )
    assert no_ver.provenance_mode == "unavailable"
    assert no_ver.verifications[0].verification_status == VerificationStatus.NOT_VERIFIED

    # Evidence-ID mismatch turns status agreement into DISPUTED
    ev_mismatch = AdversarialVerifierAgent().verify_control(
        ir=ir,
        schema=schema,
        executor_rows=[{"entity_id": "PO-TP", "test_status": "FAIL"}],
        execute_fn=lambda q: execute_readonly_duckdb(conn, q),
        executor_evidence={"PO-TP": {"PO-TP", "APR-WRONG"}},
        verifier_evidence={"PO-TP": {"PO-TP", "AP1"}},
    )
    by_eid = {v.entity_id: v for v in ev_mismatch.verifications}
    assert by_eid["PO-TP"].verification_status == VerificationStatus.DISPUTED


def test_wave3_graph_persists_verifier_only_entities_provenance_and_replan(tmp_path: Path) -> None:
    db_file = tmp_path / "w3_snap.duckdb"
    conn = duckdb.connect(str(db_file))
    create_p2p_tables_duckdb(conn, with_primary_keys=False)
    t0 = datetime(2026, 6, 1, 10, 0, tzinfo=UTC)
    conn.execute("INSERT INTO employees VALUES ('REQ', 'Ops', 'ACTIVE', 'REQUESTER')")
    conn.execute("INSERT INTO employees VALUES ('E1', 'Ops', 'ACTIVE', 'APPROVER')")
    conn.executemany(
        "INSERT INTO purchase_orders VALUES (?, 'PR', 'V1', 'REQ', 100000, 'INR', ?, ?, 'ISSUED')",
        [("PO-1", t0, t0), ("PO-MISSED", t0, t0)],
    )
    conn.executemany(
        "INSERT INTO po_approvals VALUES (?, ?, ?, ?, 'APPROVED')",
        [("AP-EXEC", "PO-1", "REQ", t0), ("AP-VER", "PO-MISSED", "REQ", t0)],
    )
    conn.close()

    SessionLocal = _make_sqlite()
    with SessionLocal() as db:
        pol_bytes = b"Section 4.2\nRequester cannot approve PO."
        pol_sha = (
            sha256_file(tmp_path / "dummy")
            if False
            else __import__("hashlib").sha256(pol_bytes).hexdigest()
        )
        uri, _ = store_policy_bytes(
            workspace_id="WS-1", digest=pol_sha, filename="p.txt", content=pol_bytes
        )
        db.add(Workspace(id="WS-1", name="Acme"))
        db.add(Policy(id="POL-1", workspace_id="WS-1", title="P2P"))
        db.add(
            PolicyVersion(
                id="PV-1",
                policy_id="POL-1",
                workspace_id="WS-1",
                version=1,
                sha256=pol_sha,
                storage_uri=uri,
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
                manifest={"duckdb_path": str(db_file), "artifact_uri": db_file.as_uri()},
            )
        )
        db.add(
            AuditRun(
                id="RUN-W3",
                workspace_id="WS-1",
                policy_version_id="PV-1",
                dataset_snapshot_id="SNAP-1",
                idempotency_key="w3-k1",
                status=RunStatus.CREATED.value,
                budget_profile="DEMO",
                budget_used={},
            )
        )
        db.commit()

        # Blind verifier emits PO-1=FAIL plus a verifier-only missed violation PO-EX-ONLY
        # Then replan returns PO-1=FAIL and PO-MISSED=PASS (or keeps verifier-only dispute)
        calls = {"ver": 0, "rep": 0}

        def _transport(model: str, sys_p: str, usr_p: str) -> tuple[str, int, int]:
            if "Adversarial Verifier" in sys_p:
                calls["ver"] += 1
                sql = (
                    "SELECT entity_id, test_status FROM ("
                    "SELECT po_id AS entity_id, 'FAIL' AS test_status FROM purchase_orders "
                    "UNION ALL SELECT 'PO-VER-ONLY' AS entity_id, 'FAIL' AS test_status"
                    ") t"
                )
                return json.dumps({"sql": sql, "methodology": "Independent + extra"}), 10, 10
            calls["rep"] += 1
            sql = (
                "SELECT po_id AS entity_id, 'FAIL' AS test_status "
                "FROM purchase_orders ORDER BY po_id"
            )
            return json.dumps({"sql": sql, "rationale": "Replan check"}), 10, 10

        run_audit_graph(db, run_id="RUN-W3", provider=ModelProviderAdapter(_transport))

        # Verifier-only entity PO-VER-ONLY was persisted cleanly
        cls_ver = db.execute(
            select(Classification).where(Classification.entity_key == "PO-VER-ONLY")
        ).scalar_one()
        assert cls_ver.status == ClassificationStatus.NOT_TESTED.value
        assert cls_ver.details["verifier_only"] == "true"

        f_ver = [
            f for f in db.execute(select(Finding)).scalars().all() if "PO-VER-ONLY" in f.entity_ids
        ]
        assert len(f_ver) == 1
        assert f_ver[0].lifecycle_status == "UNCERTAIN"
        vr_ver = db.execute(
            select(VerificationResult).where(VerificationResult.finding_id == f_ver[0].id)
        ).scalar_one()
        assert vr_ver.status == VerificationStatus.DISPUTED.value

        # Real contributing approval PKs (AP-EXEC / AP-VER) stored inside EvidenceRecord
        ev_recs = db.execute(select(EvidenceRecord)).scalars().all()
        by_eid = {rec.payload["entity"]["id"]: rec for rec in ev_recs}
        assert "AP-EXEC" in by_eid["PO-1"].payload["source_record_ids"]
        assert "AP-VER" in by_eid["PO-MISSED"].payload["source_record_ids"]
        assert by_eid["PO-1"].payload["canonical_version"] == "2.0"
        assert "replan_comparison" in by_eid["PO-1"].payload["observed"]

        events = [e.event_type for e in db.execute(select(WorkflowEvent)).scalars().all()]
        assert "VERIFIER_DISAGREEMENT_REPLANNED" in events

        rep = verify_run_integrity(db, audit_run_id="RUN-W3")
        assert rep.status == "VERIFIED"
        assert rep.anchored is True
        assert rep.artifact_digests_valid is True


def test_wave3_external_signer_anchors_trailing_deletion_and_artifact_tamper(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ext_priv = Ed25519PrivateKey.generate()
    pub_b64 = base64.b64encode(
        ext_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    ).decode("ascii")
    # App config holds ONLY the public verification key (no private key in verification env!)
    monkeypatch.setenv("ARTIFACT_VERIFICATION_PUBLIC_KEY_B64", pub_b64)
    monkeypatch.setenv("EXTERNAL_SIGNER_KEY_B64", "")
    get_settings.cache_clear()
    signer = CheckpointSigner(private_key=ext_priv)

    snap_file = tmp_path / "snap.duckdb"
    c = duckdb.connect(str(snap_file))
    create_p2p_tables_duckdb(c, with_primary_keys=False)
    c.close()
    snap_digest = sha256_file(snap_file)

    pol_bytes = b"Section 4.1\nPOs > INR 500000 require two approvals."
    pol_sha = __import__("hashlib").sha256(pol_bytes).hexdigest()
    pol_uri, pol_path = store_policy_bytes(
        workspace_id="WS-1", digest=pol_sha, filename="p.txt", content=pol_bytes
    )

    SessionLocal = _make_sqlite()
    with SessionLocal() as db:
        db.add(Workspace(id="WS-1", name="Acme"))
        db.add(Policy(id="POL-1", workspace_id="WS-1", title="P2P"))
        db.add(
            PolicyVersion(
                id="PV-1",
                policy_id="POL-1",
                workspace_id="WS-1",
                version=1,
                sha256=pol_sha,
                storage_uri=pol_uri,
                page_count=1,
            )
        )
        db.add(Dataset(id="DS-1", workspace_id="WS-1", name="Snap"))
        db.add(
            DatasetSnapshot(
                id="SNAP-1",
                dataset_id="DS-1",
                workspace_id="WS-1",
                version=1,
                schema_name="main",
                schema_fingerprint="fp",
                content_hash=snap_digest,
                manifest={"duckdb_path": str(snap_file), "artifact_uri": snap_file.as_uri()},
            )
        )
        db.add(
            AuditRun(
                id="RUN-EXT",
                workspace_id="WS-1",
                policy_version_id="PV-1",
                dataset_snapshot_id="SNAP-1",
                idempotency_key="ext-1",
                status="COMPLETED",
                budget_profile="DEMO",
                budget_used={},
            )
        )
        for i in (1, 2, 3):
            db.add(
                Finding(
                    id=f"F-{i}",
                    audit_run_id="RUN-EXT",
                    control_run_id="CR-1",
                    workspace_id="WS-1",
                    entity_type="purchase_order",
                    entity_ids=[f"PO-{i}"],
                    lifecycle_status="AWAITING_REVIEW",
                    summary="Test",
                )
            )
        db.flush()
        for i in (1, 2, 3):
            collect_and_seal_evidence(
                db,
                finding_id=f"F-{i}",
                audit_run_id="RUN-EXT",
                control_id="P2P-001",
                control_version=1,
                policy_hash=pol_sha,
                snapshot_id="SNAP-1",
                query_hash="qh",
                entity_type="purchase_order",
                entity_id=f"PO-{i}",
                observed={"amount": Decimal("700000.00")},
                expected={"min": 2},
                source_record_ids=[f"PO-{i}"],
                classification="FAIL",
                verification_status="CONFIRMED",
                signer=signer,
            )
        db.commit()

        # Verified with ONLY the public key in settings
        ok = verify_run_integrity(db, audit_run_id="RUN-EXT")
        assert ok.status == "VERIFIED"
        assert ok.anchored is True
        assert ok.artifact_digests_valid is True

        # Tamper artifact bytes on disk (policy file replaced) -> caught!
        pol_path.write_bytes(b"TAMPERED POLICY")
        bad_art = verify_run_integrity(db, audit_run_id="RUN-EXT")
        assert bad_art.artifact_digests_valid is False
        assert bad_art.status == "TAMPERED"
        pol_path.write_bytes(pol_bytes)

        # Truncate trailing event #3 -> anchor head & count detect missing sequence [3]
        ev3 = db.execute(
            select(EvidenceEvent).where(
                EvidenceEvent.audit_run_id == "RUN-EXT", EvidenceEvent.sequence == 3
            )
        ).scalar_one()
        db.delete(ev3)
        db.commit()
        trunc = verify_run_integrity(db, audit_run_id="RUN-EXT")
        assert trunc.chain_valid is False
        assert trunc.missing_sequences == [3]
        assert trunc.status == "TAMPERED"

        # Delete external anchor -> explicitly reports UNANCHORED (fails closed)
        anchor_path("RUN-EXT").unlink()
        unanchored = verify_run_integrity(db, audit_run_id="RUN-EXT")
        assert unanchored.anchored is False
        assert unanchored.checkpoint_signature_valid is False
        assert unanchored.status == "UNANCHORED"


def test_wave3_canonical_v2_naive_rejection_scale_and_incremental_merkle() -> None:
    with pytest.raises(ValueError, match="Naive datetime"):
        canonical_bytes({"t": datetime(2026, 6, 1, 10, 0)})

    # Monetary .00 scale preserved cleanly and matches mathematically identical values
    b1 = canonical_bytes({"amount": Decimal("500000.00")})
    assert b'"500000.00"' in b1
    assert canonical_bytes({"amount": Decimal("500000")}) == b1
    assert b'"12.345"' in canonical_bytes({"x": Decimal("12.345")})
    assert b'"0.00"' in canonical_bytes({"z": Decimal("-0.00")})

    # Incremental O(log N) Merkle frontier matches full tree for 1..65 leaves
    leaves = [__import__("hashlib").sha256(str(i).encode()).hexdigest() for i in range(65)]
    frontier: list[str | None] = []
    for i, leaf in enumerate(leaves, start=1):
        frontier, inc_root = advance_merkle_frontier(frontier, leaf)
        assert len(frontier) <= 7
        assert inc_root == compute_merkle_root(leaves[:i])
