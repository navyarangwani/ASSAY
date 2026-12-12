"""Deterministic evidence collector sealing immutable records and append-only chain events."""

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.models.app_models import AuditRun, EvidenceEvent, EvidenceRecord
from backend.app.services.integrity import (
    GENESIS_HASH,
    CheckpointSigner,
    canonical_dict,
    compute_chain_hash,
    compute_merkle_root,
    evidence_hash,
)


def collect_and_seal_evidence(
    db: Session,
    *,
    finding_id: str,
    audit_run_id: str,
    control_id: str,
    control_version: int,
    policy_hash: str,
    snapshot_id: str,
    query_hash: str,
    entity_type: str,
    entity_id: str,
    observed: dict[str, Any],
    expected: dict[str, Any],
    source_record_ids: list[str],
    classification: str,
    verification_status: str,
    signer: CheckpointSigner | None = None,
) -> tuple[EvidenceRecord, EvidenceEvent]:
    """Deterministically serialize evidence, compute SHA-256, and append a signed chain link."""
    payload = canonical_dict(
        {
            "finding_id": finding_id,
            "run_id": audit_run_id,
            "control_id": control_id,
            "control_version": control_version,
            "policy_hash": policy_hash,
            "snapshot_id": snapshot_id,
            "query_hash": query_hash,
            "entity": {"type": entity_type, "id": entity_id},
            "observed": observed,
            "expected": expected,
            "source_record_ids": sorted(set(source_record_ids)),
            "classification": classification,
            "verification_status": verification_status,
            "collected_at": datetime.now(UTC),
        }
    )
    # Lock parent AuditRun first to serialize genesis (sequence=1) across concurrent workers
    run_lock = db.execute(
        select(AuditRun).where(AuditRun.id == audit_run_id).with_for_update()
    ).scalar_one_or_none()
    if run_lock is None:
        raise ValueError(f"AuditRun {audit_run_id} not found for evidence sealing.")

    rec_hash = evidence_hash(payload)
    rec = EvidenceRecord(
        finding_id=finding_id,
        audit_run_id=audit_run_id,
        payload=payload,
        record_hash=rec_hash,
    )
    db.add(rec)
    db.flush()

    # Lock latest chain head for transactional concurrency safety
    head = (
        db.execute(
            select(EvidenceEvent)
            .where(EvidenceEvent.audit_run_id == audit_run_id)
            .order_by(EvidenceEvent.sequence.desc())
            .limit(1)
            .with_for_update()
        )
        .scalars()
        .first()
    )
    prev_seq = head.sequence if head is not None else 0
    prev_chain = head.chain_hash if head is not None else GENESIS_HASH
    next_seq = prev_seq + 1
    new_chain = compute_chain_hash(next_seq, prev_chain, rec_hash)

    prior_hashes = list(
        db.execute(
            select(EvidenceEvent.record_hash)
            .where(EvidenceEvent.audit_run_id == audit_run_id)
            .order_by(EvidenceEvent.sequence.asc())
        )
        .scalars()
        .all()
    )
    merkle_root = compute_merkle_root([*prior_hashes, rec_hash])
    active_signer = signer or CheckpointSigner()
    signature = active_signer.sign_checkpoint(
        audit_run_id=audit_run_id,
        sequence=next_seq,
        chain_hash_val=new_chain,
        merkle_root=merkle_root,
    )

    ev = EvidenceEvent(
        audit_run_id=audit_run_id,
        evidence_record_id=rec.id,
        sequence=next_seq,
        previous_chain_hash=prev_chain,
        record_hash=rec_hash,
        chain_hash=new_chain,
        checkpoint_signature=signature,
    )
    db.add(ev)
    db.flush()
    return rec, ev
