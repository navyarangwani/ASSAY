"""Deterministic evidence collector sealing v2 records, O(log N) Merkle, and anchors."""

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.models.app_models import AuditRun, DatasetSnapshot, EvidenceEvent, EvidenceRecord
from backend.app.services.anchor import advance_merkle_frontier, load_run_anchor, save_run_anchor
from backend.app.services.integrity import (
    CANONICAL_FORMAT_VERSION,
    GENESIS_HASH,
    CheckpointSigner,
    canonical_dict,
    compute_chain_hash,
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
    anchor_root: Path | None = None,
) -> tuple[EvidenceRecord, EvidenceEvent]:
    """Serialize canonical v2 evidence, update O(log N) Merkle chain, and publish anchor."""
    payload = canonical_dict(
        {
            "canonical_version": CANONICAL_FORMAT_VERSION,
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

    # Incremental O(log N) Merkle accumulator using persisted external frontier when synced
    frontier: list[str | None] = []
    if prev_seq > 0:
        prev_anchor = load_run_anchor(audit_run_id, root=anchor_root)
        if prev_anchor is not None and prev_anchor.final_sequence == prev_seq:
            frontier = list(prev_anchor.frontier_hashes)
        else:
            prior_hashes = list(
                db.execute(
                    select(EvidenceEvent.record_hash)
                    .where(EvidenceEvent.audit_run_id == audit_run_id)
                    .order_by(EvidenceEvent.sequence.asc())
                )
                .scalars()
                .all()
            )
            for h in prior_hashes:
                frontier, _ = advance_merkle_frontier(frontier, h)

    new_frontier, merkle_root = advance_merkle_frontier(frontier, rec_hash)

    active_signer = signer or CheckpointSigner()
    checkpoint_sig = active_signer.sign_checkpoint(
        audit_run_id=audit_run_id,
        sequence=next_seq,
        chain_hash_val=new_chain,
        merkle_root=merkle_root,
    )

    event = EvidenceEvent(
        audit_run_id=audit_run_id,
        evidence_record_id=rec.id,
        sequence=next_seq,
        previous_chain_hash=prev_chain,
        record_hash=rec_hash,
        chain_hash=new_chain,
        checkpoint_signature=checkpoint_sig,
    )
    db.add(event)
    db.flush()

    snap_obj = db.get(DatasetSnapshot, run_lock.dataset_snapshot_id)
    snapshot_hash = snap_obj.content_hash if snap_obj is not None else "unknown"
    anchor = active_signer.sign_anchor(
        audit_run_id=audit_run_id,
        final_sequence=next_seq,
        final_chain_hash=new_chain,
        merkle_root=merkle_root,
        total_records=next_seq,
        policy_hash=policy_hash,
        snapshot_hash=snapshot_hash,
        frontier_hashes=new_frontier,
    )
    save_run_anchor(anchor, root=anchor_root)
    return rec, event
