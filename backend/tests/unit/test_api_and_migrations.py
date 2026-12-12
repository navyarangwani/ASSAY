"""Tests for FastAPI health endpoint, read-only DB check, and Alembic offline migration SQL."""

from contextlib import contextmanager
from unittest.mock import MagicMock, patch

from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient

from backend.app.db.session import get_app_db, verify_transaction_readonly
from backend.app.main import app


def test_health_ok_and_degraded_on_readonly_flag() -> None:
    fake_app_db = MagicMock()
    fake_app_db.execute.return_value.scalar_one.return_value = 1
    app.dependency_overrides[get_app_db] = lambda: fake_app_db

    @contextmanager
    def _txn_ctx(ro_value: str):
        s = MagicMock()
        s.execute.return_value.scalar_one.return_value = ro_value
        yield s

    try:
        client = TestClient(app)
        with patch("backend.app.main.TxnReadOnlySessionLocal", return_value=_txn_ctx("on")):
            resp = client.get("/api/v1/health")
        assert resp.status_code == 200
        assert resp.json() == {
            "status": "ok",
            "application_db": True,
            "transaction_db_readonly": True,
        }

        with patch("backend.app.main.TxnReadOnlySessionLocal", return_value=_txn_ctx("off")):
            resp2 = client.get("/api/v1/health")
        assert resp2.status_code == 200
        assert resp2.json() == {
            "status": "degraded",
            "application_db": True,
            "transaction_db_readonly": False,
        }
    finally:
        app.dependency_overrides.clear()


def test_verify_transaction_readonly_helper() -> None:
    s_on = MagicMock()
    s_on.execute.return_value.scalar_one.return_value = "on"
    assert verify_transaction_readonly(s_on) is True

    s_off = MagicMock()
    s_off.execute.return_value.scalar_one.return_value = "off"
    assert verify_transaction_readonly(s_off) is False


def test_alembic_offline_upgrade_sql_generates_29_tables(capsys) -> None:
    cfg = Config("alembic.ini")
    command.upgrade(cfg, "0001_initial_app_schema", sql=True)
    ddl_0001 = capsys.readouterr().out
    assert ddl_0001.count("CREATE TABLE ") == 30  # 29 domain tables + alembic_version
    assert "CREATE TABLE audit_runs" in ddl_0001
    assert "CREATE TABLE evidence_events" in ddl_0001
    assert "CREATE TABLE governance_releases" in ddl_0001

    command.upgrade(cfg, "head", sql=True)
    ddl_head = capsys.readouterr().out
    assert ddl_head.count("CREATE TABLE ") == 35  # 29 + 5 Wave 4 operational + alembic_version
    assert "CREATE TABLE run_jobs" in ddl_head
    assert "CREATE TABLE checkpoint_gates" in ddl_head
    assert "CREATE TABLE langgraph_checkpoints" in ddl_head
