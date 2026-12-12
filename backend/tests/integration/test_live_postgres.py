"""Live PostgreSQL integration tests for Docker Compose dual-DB isolation and execution."""

from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.exc import SQLAlchemyError

from assaybench.schemas.p2p_tables import TxnBase
from backend.app.compiler.sql_compiler import compile_control_ir
from backend.app.config.settings import get_settings
from backend.app.db.session import TxnReadOnlySessionLocal, verify_transaction_readonly
from backend.app.main import app
from backend.app.services.reconciliation import reconcile_classifications
from backend.app.tools.sql_tool import execute_readonly_postgres
from backend.tests.integration.test_assaybench_and_compiler_e2e import _all_four_irs

_TXN_ADMIN_URL = (
    "postgresql+psycopg://assay_txn_admin:assay_txn_admin_dev@localhost:55433/assay_txn"
)


def _postgres_available() -> bool:
    try:
        eng = create_engine(
            get_settings().application_database_url, connect_args={"connect_timeout": 2}
        )
        with eng.connect() as conn:
            conn.execute(text("SELECT 1"))
        return True
    except Exception:
        return False


@pytest.mark.skipif(not _postgres_available(), reason="Live Docker Compose Postgres not running")
def test_live_postgres_dual_db_readonly_health_and_execution() -> None:
    # 1. Upgrade to head and verify all 34 App DB tables + alembic_version exist
    from alembic import command
    from alembic.config import Config

    command.upgrade(Config("alembic.ini"), "head")
    app_engine = create_engine(get_settings().application_database_url)
    assert len(inspect(app_engine).get_table_names()) == 35

    # 2. Seed transaction-db as admin
    txn_admin = create_engine(_TXN_ADMIN_URL)
    TxnBase.metadata.drop_all(txn_admin)
    TxnBase.metadata.create_all(txn_admin)
    t0 = datetime(2026, 7, 1, 10, 0, tzinfo=UTC)
    with txn_admin.begin() as c:
        c.execute(
            text(
                "INSERT INTO employees VALUES "
                "('E1','Ops','ACTIVE','APPROVER'),"
                "('E2','Ops','ACTIVE','APPROVER'),"
                "('REQ','Ops','ACTIVE','REQUESTER')"
            )
        )
        c.execute(
            text(
                "INSERT INTO employee_authorizations VALUES "
                "('A1','E1','APPROVER',1000000,:vf,NULL),"
                "('A2','E2','APPROVER',1000000,:vf,NULL)"
            ),
            {"vf": t0 - timedelta(days=10)},
        )
        c.execute(
            text("INSERT INTO vendors VALUES ('V1','Acme','IT',:vc,'ACTIVE')"),
            {"vc": t0 - timedelta(days=30)},
        )
        c.execute(
            text(
                "INSERT INTO purchase_requisitions VALUES "
                "('PR1','REQ',:vr,700000,'Ops'), ('PR2','REQ',:vr,700000,'Ops')"
            ),
            {"vr": t0 - timedelta(days=2)},
        )
        c.execute(
            text(
                "INSERT INTO purchase_orders VALUES "
                "('PO-PASS','PR1','V1','REQ',700000,'INR',:t0,:t0,'ISSUED'),"
                "('PO-FAIL','PR2','V1','REQ',700000,'INR',:t0,:t0,'ISSUED')"
            ),
            {"t0": t0},
        )
        c.execute(
            text(
                "INSERT INTO purchase_order_lines VALUES "
                "('POL-1','PO-PASS','ITEM1',1,700000),('POL-2','PO-FAIL','ITEM1',1,700000)"
            )
        )
        c.execute(
            text(
                "INSERT INTO po_approvals VALUES "
                "('AP1','PO-PASS','E1',:t1,'APPROVED'),"
                "('AP2','PO-PASS','E2',:t1,'APPROVED'),"
                "('AP3','PO-FAIL','E1',:t1,'APPROVED')"
            ),
            {"t1": t0 - timedelta(hours=1)},
        )
        c.execute(
            text("INSERT INTO goods_receipts VALUES ('GR1','PO-PASS',:tr,1)"),
            {"tr": t0 + timedelta(days=2)},
        )
        c.execute(text("INSERT INTO goods_receipt_lines VALUES ('GRL1','GR1','POL-1',1)"))
        c.execute(
            text("INSERT INTO invoices VALUES ('INV1','V1','I-1',700000,:ti,'INR')"),
            {"ti": t0 + timedelta(days=3)},
        )
        c.execute(text("INSERT INTO invoice_lines VALUES ('INVL1','INV1','POL-1',700000)"))
        c.execute(
            text("INSERT INTO payments VALUES ('PAY1','V1',:tp,700000,'SETTLED')"),
            {"tp": t0 + timedelta(days=5)},
        )
        c.execute(text("INSERT INTO payment_allocations VALUES ('ALLOC1','PAY1','INV1',700000)"))

    # 3. Verify assay_ro cannot execute any writes
    for bad_sql in (
        "INSERT INTO vendors VALUES ('V99','Evil','IT',NOW(),'ACTIVE')",
        "UPDATE purchase_orders SET amount = 0",
        "DELETE FROM purchase_orders",
        "CREATE TABLE hack (x INT)",
    ):
        with TxnReadOnlySessionLocal() as s:
            assert verify_transaction_readonly(s) is True
            with pytest.raises(SQLAlchemyError):
                s.execute(text(bad_sql))
            s.rollback()

    # 4. Real FastAPI health check
    resp = TestClient(app).get("/api/v1/health")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok", "application_db": True, "transaction_db_readonly": True}

    # 5. Execute all 4 compiled ControlIRs on live Postgres
    with TxnReadOnlySessionLocal() as s:
        p2p001 = execute_readonly_postgres(
            s, compile_control_ir(_all_four_irs()[0], dialect="postgres")
        )
        assert p2p001.counts_summary == {"PASS": 1, "FAIL": 1}
        assert reconcile_classifications(p2p001.rows).valid
        for ir in _all_four_irs()[1:]:
            res = execute_readonly_postgres(s, compile_control_ir(ir, dialect="postgres"))
            assert reconcile_classifications(res.rows).valid
