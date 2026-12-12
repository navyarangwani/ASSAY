"""Durable PostgreSQL outbox worker with SKIP LOCKED leasing and crash recovery."""

from __future__ import annotations

import logging
import signal
import threading
import time
from datetime import UTC, datetime, timedelta
from uuid import uuid4

from sqlalchemy import and_, or_, select
from sqlalchemy.orm import Session, sessionmaker

from backend.app.config.settings import get_settings
from backend.app.db.session import AppSessionLocal
from backend.app.models.app_models import AuditRun, RunJob
from backend.app.orchestration.graph import run_audit_graph
from backend.app.providers.llm import ModelProviderAdapter, get_model_provider
from backend.app.schemas.enums import RunStatus

logger = logging.getLogger(__name__)


def _utc_now() -> datetime:
    return datetime.now(UTC)


def enqueue_run_job(
    db: Session,
    *,
    audit_run_id: str,
    workspace_id: str,
) -> RunJob:
    """Insert a durable PENDING RunJob unless an active job already exists for the run."""
    existing = (
        db.execute(
            select(RunJob)
            .where(
                RunJob.audit_run_id == audit_run_id,
                RunJob.status.in_(["PENDING", "RUNNING"]),
            )
            .limit(1)
        )
        .scalars()
        .first()
    )
    if existing is not None:
        return existing

    job = RunJob(
        audit_run_id=audit_run_id,
        workspace_id=workspace_id,
        status="PENDING",
    )
    db.add(job)
    db.flush()
    return job


def claim_next_run_job(
    db: Session,
    *,
    worker_id: str,
    lease_seconds: int = 120,
    run_id: str | None = None,
) -> RunJob | None:
    """Atomically lease the next PENDING or expired RUNNING job using SKIP LOCKED."""
    now = _utc_now()
    stmt = select(RunJob).where(
        or_(
            RunJob.status == "PENDING",
            and_(RunJob.status == "RUNNING", RunJob.lease_expires_at < now),
        )
    )
    if run_id is not None:
        stmt = stmt.where(RunJob.audit_run_id == run_id)
    stmt = stmt.order_by(RunJob.created_at.asc()).limit(1)
    if db.bind is not None and db.bind.dialect.name == "postgresql":
        stmt = stmt.with_for_update(skip_locked=True)

    job = db.execute(stmt).scalars().first()
    if job is None:
        return None

    job.status = "RUNNING"
    job.lease_owner = worker_id
    job.lease_expires_at = now + timedelta(seconds=lease_seconds)
    job.attempt += 1
    job.updated_at = now
    db.commit()
    db.refresh(job)
    return job


def heartbeat_job_lease(
    db: Session,
    *,
    job_id: str,
    worker_id: str,
    lease_seconds: int = 120,
) -> bool:
    """Extend an active worker lease while execution is in progress."""
    job = db.get(RunJob, job_id)
    if job is None or job.status != "RUNNING" or job.lease_owner != worker_id:
        return False
    now = _utc_now()
    job.lease_expires_at = now + timedelta(seconds=lease_seconds)
    job.updated_at = now
    db.commit()
    return True


def process_one_job(
    session_factory: sessionmaker[Session] = AppSessionLocal,
    *,
    worker_id: str | None = None,
    lease_seconds: int | None = None,
    provider: ModelProviderAdapter | None = None,
    run_id: str | None = None,
) -> bool:
    """Claim one leased job and execute or resume its audit run graph."""
    settings = get_settings()
    w_id = worker_id or f"worker-{uuid4().hex[:12]}"
    lease_s = lease_seconds if lease_seconds is not None else settings.worker_lease_seconds

    with session_factory() as db:
        job = claim_next_run_job(db, worker_id=w_id, lease_seconds=lease_s, run_id=run_id)
        if job is None:
            return False
        job_id = job.id
        target_run_id = job.audit_run_id

    stop_hb = threading.Event()

    def _heartbeat_loop() -> None:
        interval = max(1.0, lease_s / 3.0)
        while not stop_hb.wait(interval):
            try:
                with session_factory() as hb_db:
                    if not heartbeat_job_lease(
                        hb_db, job_id=job_id, worker_id=w_id, lease_seconds=lease_s
                    ):
                        break
            except Exception:
                break

    hb_thread = threading.Thread(target=_heartbeat_loop, daemon=True)
    hb_thread.start()
    active_provider = provider if provider is not None else get_model_provider()
    try:
        with session_factory() as exec_db:
            final_state = run_audit_graph(exec_db, run_id=target_run_id, provider=active_provider)
        with session_factory() as done_db:
            done_job = done_db.get(RunJob, job_id)
            run_obj = done_db.get(AuditRun, target_run_id)
            if done_job is not None and done_job.lease_owner == w_id:
                run_status = run_obj.status if run_obj else str(final_state.get("status", ""))
                done_job.status = (
                    "CANCELLED" if run_status == RunStatus.PAUSED.value else "COMPLETED"
                )
                done_job.lease_expires_at = None
                done_job.updated_at = _utc_now()
                done_db.commit()
        return True
    except Exception as exc:
        logger.exception("Worker %s failed processing job %s", w_id, job_id)
        with session_factory() as err_db:
            err_job = err_db.get(RunJob, job_id)
            if err_job is not None:
                err_job.status = "FAILED"
                err_job.last_error = str(exc)[:1000]
                err_job.lease_expires_at = None
                err_job.updated_at = _utc_now()
            run_obj = err_db.get(AuditRun, target_run_id)
            if run_obj is not None and run_obj.status not in {
                RunStatus.COMPLETED.value,
                RunStatus.REVIEWING.value,
            }:
                run_obj.status = RunStatus.FAILED.value
            err_db.commit()
        return False
    finally:
        stop_hb.set()
        hb_thread.join(timeout=1.0)


def run_worker_loop(
    *,
    session_factory: sessionmaker[Session] = AppSessionLocal,
    poll_interval_seconds: float | None = None,
    max_idle_polls: int | None = None,
) -> None:
    """Run durable worker loop polling `run_jobs` until stopped."""
    settings = get_settings()
    poll_s = (
        poll_interval_seconds
        if poll_interval_seconds is not None
        else settings.worker_poll_interval_seconds
    )
    worker_id = f"worker-{uuid4().hex[:12]}"
    stop = False

    def _handle_stop(signum: int, _frame: object) -> None:
        nonlocal stop
        logger.info("Worker %s shutting down on signal %s", worker_id, signum)
        stop = True

    if threading.current_thread() is threading.main_thread():
        signal.signal(signal.SIGINT, _handle_stop)
        signal.signal(signal.SIGTERM, _handle_stop)

    idle_count = 0
    while not stop:
        did_work = process_one_job(session_factory, worker_id=worker_id)
        if did_work:
            idle_count = 0
            continue
        idle_count += 1
        if max_idle_polls is not None and idle_count >= max_idle_polls:
            break
        time.sleep(poll_s)


def main() -> None:
    logging.basicConfig(level=logging.INFO)
    run_worker_loop()


if __name__ == "__main__":
    main()
