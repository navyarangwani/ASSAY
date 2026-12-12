"""FastAPI application entry point with health and read-only DB boundary verification."""

from typing import Annotated

from fastapi import Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import text
from sqlalchemy.orm import Session

from backend.app.api import datasets, evidence, findings, policies, reviews, runs
from backend.app.config.settings import get_settings
from backend.app.db.session import TxnReadOnlySessionLocal, get_app_db, verify_transaction_readonly

settings = get_settings()
app = FastAPI(title="ASSAY API", version="0.1.0", openapi_url=f"{settings.api_prefix}/openapi.json")

app.include_router(policies.router, prefix=settings.api_prefix)
app.include_router(datasets.router, prefix=settings.api_prefix)
app.include_router(runs.router, prefix=settings.api_prefix)
app.include_router(findings.router, prefix=settings.api_prefix)
app.include_router(reviews.router, prefix=settings.api_prefix)
app.include_router(evidence.router, prefix=settings.api_prefix)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)


@app.get(f"{settings.api_prefix}/health")
def health_check(app_db: Annotated[Session, Depends(get_app_db)]) -> dict[str, object]:
    """Verify application DB connectivity and transaction DB read-only enforcement."""
    app_ok = app_db.execute(text("SELECT 1")).scalar_one() == 1
    with TxnReadOnlySessionLocal() as txn_db:
        txn_ro = verify_transaction_readonly(txn_db)
    return {
        "status": "ok" if (app_ok and txn_ro) else "degraded",
        "application_db": app_ok,
        "transaction_db_readonly": txn_ro,
    }
