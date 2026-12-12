"""Dual-database engines and session factories with strict read-only transaction isolation."""

from collections.abc import Generator

from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from backend.app.config.settings import get_settings


def build_app_engine() -> Engine:
    """Create the controlled-write Application DB engine."""
    settings = get_settings()
    return create_engine(settings.application_database_url, pool_pre_ping=True, future=True)


def build_transaction_readonly_engine() -> Engine:
    """Create the restricted read-only Transaction Snapshot DB engine."""
    settings = get_settings()
    return create_engine(
        settings.transaction_readonly_database_url,
        pool_pre_ping=True,
        future=True,
        execution_options={"postgresql_readonly": True},
    )


app_engine = build_app_engine()
txn_readonly_engine = build_transaction_readonly_engine()

AppSessionLocal = sessionmaker(
    bind=app_engine, autoflush=False, autocommit=False, expire_on_commit=False
)
TxnReadOnlySessionLocal = sessionmaker(
    bind=txn_readonly_engine, autoflush=False, autocommit=False, expire_on_commit=False
)


def get_app_db() -> Generator[Session, None, None]:
    """Yield an Application DB session."""
    db = AppSessionLocal()
    try:
        yield db
    finally:
        db.close()


def verify_transaction_readonly(session: Session) -> bool:
    """Verify the transaction connection enforces read-only mode."""
    value = session.execute(text("SHOW transaction_read_only")).scalar_one()
    return str(value).lower() == "on"
