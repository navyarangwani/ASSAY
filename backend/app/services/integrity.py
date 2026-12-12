"""Canonical serialization, SHA-256 hash chaining, Merkle root, and Ed25519 checkpoints."""

import base64
import hashlib
import json
import math
from dataclasses import dataclass, field
from datetime import UTC, datetime
from decimal import Decimal
from enum import Enum
from typing import Any
from uuid import UUID

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey as SigningKey,
)
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PublicKey,
)
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.config.settings import get_settings
from backend.app.models.app_models import EvidenceEvent, EvidenceRecord

GENESIS_HASH = "0" * 64


def _canonicalize_value(val: Any) -> Any:
    """Normalize values deterministically across Python types; reject NaN/Inf/naive datetimes."""
    if val is None or isinstance(val, (bool, int, str)):
        return val
    if isinstance(val, float):
        if math.isnan(val) or math.isinf(val):
            raise ValueError("Non-finite float values are forbidden in canonical evidence.")
        return str(Decimal(str(val)).normalize())
    if isinstance(val, Decimal):
        if not val.is_finite():
            raise ValueError("Non-finite Decimal values are forbidden in canonical evidence.")
        norm = val.normalize()
        if norm == 0:
            return "0"
        s = format(norm, "f")
        return s.rstrip("0").rstrip(".") if "." in s else s
    if isinstance(val, datetime):
        aware = val if val.tzinfo is not None else val.replace(tzinfo=UTC)
        return aware.astimezone(UTC).isoformat().replace("+00:00", "Z")
    if isinstance(val, Enum):
        return val.value
    if isinstance(val, UUID):
        return str(val)
    if isinstance(val, dict):
        str_keys = [str(k) for k in val]
        if len(set(str_keys)) != len(val):
            raise ValueError("Duplicate canonical key collision.")
        return {str(k): _canonicalize_value(v) for k, v in val.items()}
    if isinstance(val, (list, tuple)):
        return [_canonicalize_value(item) for item in val]
    raise TypeError(f"Unsupported type for canonical evidence serialization: {type(val).__name__}")


def canonical_dict(record: dict[str, Any]) -> dict[str, Any]:
    """Return a JSON-safe normalized dict matching canonical_bytes()."""
    normalized = _canonicalize_value(record)
    assert isinstance(normalized, dict)
    return normalized


def canonical_bytes(record: dict[str, Any] | list[Any]) -> bytes:
    """Produce deterministic UTF-8 canonical JSON bytes."""
    normalized = _canonicalize_value(record)
    return json.dumps(
        normalized,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def evidence_hash(record: dict[str, Any]) -> str:
    """Compute SHA-256 digest h_i over canonicalized evidence bytes."""
    return hashlib.sha256(canonical_bytes(record)).hexdigest()


def compute_chain_hash(sequence: int, previous_chain_hash: str, record_hash: str) -> str:
    """Compute H_i = SHA256(canonical serialization of sequence, H_(i-1), h_i)."""
    payload = {
        "sequence": sequence,
        "previous_chain_hash": previous_chain_hash,
        "record_hash": record_hash,
    }
    return hashlib.sha256(canonical_bytes(payload)).hexdigest()


def compute_merkle_root(ordered_hashes: list[str]) -> str:
    """Compute deterministic binary SHA-256 Merkle root duplicating odd trailing leaves."""
    if not ordered_hashes:
        return GENESIS_HASH
    level = list(ordered_hashes)
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        next_level: list[str] = []
        for idx in range(0, len(level), 2):
            pair_digest = hashlib.sha256(canonical_bytes([level[idx], level[idx + 1]])).hexdigest()
            next_level.append(pair_digest)
        level = next_level
    return level[0]


class CheckpointSigner:
    """Ed25519 checkpoint signing and verification backed by configured key reference."""

    def __init__(self, private_key: SigningKey | None = None) -> None:
        if private_key is None:
            key_ref = get_settings().artifact_signing_key_reference
            seed = hashlib.sha256(key_ref.encode("utf-8")).digest()
            private_key = SigningKey.from_private_bytes(seed)
        self._private_key = private_key
        self._public_key = private_key.public_key()

    @property
    def public_key(self) -> Ed25519PublicKey:
        return self._public_key

    def sign_checkpoint(
        self,
        *,
        audit_run_id: str,
        sequence: int,
        chain_hash_val: str,
        merkle_root: str,
    ) -> str:
        msg = canonical_bytes(
            {
                "audit_run_id": audit_run_id,
                "sequence": sequence,
                "chain_hash": chain_hash_val,
                "merkle_root": merkle_root,
            }
        )
        sig = self._private_key.sign(msg)
        return base64.b64encode(sig).decode("ascii")

    @staticmethod
    def verify_checkpoint(
        *,
        public_key: Ed25519PublicKey,
        signature_b64: str,
        audit_run_id: str,
        sequence: int,
        chain_hash_val: str,
        merkle_root: str,
    ) -> bool:
        msg = canonical_bytes(
            {
                "audit_run_id": audit_run_id,
                "sequence": sequence,
                "chain_hash": chain_hash_val,
                "merkle_root": merkle_root,
            }
        )
        try:
            public_key.verify(base64.b64decode(signature_b64), msg)
            return True
        except (InvalidSignature, ValueError):
            return False


@dataclass
class IntegrityReport:
    run_id: str
    records_checked: int
    chain_valid: bool
    checkpoint_signature_valid: bool
    merkle_root: str
    missing_sequences: list[int] = field(default_factory=list)
    modified_records: list[str] = field(default_factory=list)


def verify_run_integrity(
    db: Session,
    *,
    audit_run_id: str,
    public_key: Ed25519PublicKey | None = None,
) -> IntegrityReport:
    """Recompute evidence hashes, chain links, and Ed25519 checkpoint signatures for a run."""
    pub = public_key or CheckpointSigner().public_key
    events = (
        db.execute(
            select(EvidenceEvent)
            .where(EvidenceEvent.audit_run_id == audit_run_id)
            .order_by(EvidenceEvent.sequence.asc())
        )
        .scalars()
        .all()
    )

    if not events:
        return IntegrityReport(
            run_id=audit_run_id,
            records_checked=0,
            chain_valid=True,
            checkpoint_signature_valid=True,
            merkle_root=GENESIS_HASH,
        )

    missing_seqs: list[int] = []
    modified: list[str] = []
    chain_valid = True
    sig_valid = True
    prev_hash = GENESIS_HASH
    expected_seq = 1
    seen_hashes: list[str] = []

    for ev in events:
        while expected_seq < ev.sequence:
            missing_seqs.append(expected_seq)
            chain_valid = False
            expected_seq += 1
        expected_seq = ev.sequence + 1

        rec = db.get(EvidenceRecord, ev.evidence_record_id)
        if rec is None:
            modified.append(ev.evidence_record_id)
            chain_valid = False
            continue

        recomputed_rec_hash = evidence_hash(rec.payload)
        if recomputed_rec_hash != rec.record_hash or ev.record_hash != rec.record_hash:
            modified.append(rec.id)
            chain_valid = False

        recomputed_chain = compute_chain_hash(ev.sequence, prev_hash, ev.record_hash)
        if ev.previous_chain_hash != prev_hash or ev.chain_hash != recomputed_chain:
            if rec.id not in modified:
                modified.append(rec.id)
            chain_valid = False

        seen_hashes.append(ev.record_hash)
        if ev.checkpoint_signature is not None:
            merkle_here = compute_merkle_root(seen_hashes)
            ok = CheckpointSigner.verify_checkpoint(
                public_key=pub,
                signature_b64=ev.checkpoint_signature,
                audit_run_id=audit_run_id,
                sequence=ev.sequence,
                chain_hash_val=ev.chain_hash,
                merkle_root=merkle_here,
            )
            if not ok:
                sig_valid = False

        prev_hash = ev.chain_hash

    return IntegrityReport(
        run_id=audit_run_id,
        records_checked=len(events),
        chain_valid=chain_valid,
        checkpoint_signature_valid=sig_valid,
        merkle_root=compute_merkle_root(seen_hashes),
        missing_sequences=missing_seqs,
        modified_records=modified,
    )
