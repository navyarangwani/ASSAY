"""Canonical v2 serialization, SHA-256 chaining, Merkle root, Ed25519 signing, and anchors."""

import base64
import hashlib
import json
import math
from dataclasses import dataclass, field
from datetime import UTC, datetime
from decimal import Decimal
from enum import Enum
from pathlib import Path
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
from backend.app.models.app_models import (
    AuditRun,
    DatasetSnapshot,
    EvidenceEvent,
    EvidenceRecord,
    PolicyVersion,
)
from backend.app.services.anchor import CheckpointAnchor, load_run_anchor
from backend.app.services.storage import read_verified_policy_bytes, sha256_file

GENESIS_HASH = "0" * 64
CANONICAL_FORMAT_VERSION = "2.0"


def _canonicalize_decimal(val: Decimal) -> str:
    if not val.is_finite():
        raise ValueError("Non-finite Decimal values are forbidden in canonical evidence.")
    if val == 0:
        return "0.00"
    norm = val.normalize()
    s = format(norm, "f")
    if "." not in s:
        return f"{s}.00"
    frac = s.split(".", 1)[1]
    if len(frac) == 1:
        return f"{s}0"
    return s


def _canonicalize_value(val: Any) -> Any:
    """Normalize values deterministically (v2); reject NaN/Inf, naive datetimes, key collisions."""
    if val is None or isinstance(val, (bool, int, str)):
        return val
    if isinstance(val, float):
        if math.isnan(val) or math.isinf(val):
            raise ValueError("Non-finite float values are forbidden in canonical evidence.")
        return _canonicalize_decimal(Decimal(str(val)))
    if isinstance(val, Decimal):
        return _canonicalize_decimal(val)
    if isinstance(val, datetime):
        if val.tzinfo is None:
            raise ValueError("Naive datetime values are forbidden in canonical evidence.")
        return val.astimezone(UTC).isoformat().replace("+00:00", "Z")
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


def canonical_dict(payload: dict[str, Any]) -> dict[str, Any]:
    res = _canonicalize_value(payload)
    assert isinstance(res, dict)
    return res


def canonical_bytes(obj: Any) -> bytes:
    """Serialize any structure using canonical sorted JSON (UTF-8, no insignificance whitespace)."""
    normalized = _canonicalize_value(obj)
    return json.dumps(normalized, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def evidence_hash(payload: dict[str, Any]) -> str:
    return hashlib.sha256(canonical_bytes(payload)).hexdigest()


def compute_chain_hash(sequence: int, previous_chain_hash: str, rec_hash: str) -> str:
    return hashlib.sha256(
        canonical_bytes(
            {
                "sequence": sequence,
                "previous_chain_hash": previous_chain_hash,
                "record_hash": rec_hash,
            }
        )
    ).hexdigest()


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


def get_verification_public_key() -> Ed25519PublicKey:
    """Return only the Ed25519 public verification key for application-layer checks."""
    settings = get_settings()
    if settings.artifact_verification_public_key_b64:
        raw_pub = base64.b64decode(settings.artifact_verification_public_key_b64)
        return Ed25519PublicKey.from_public_bytes(raw_pub)
    if settings.external_signer_key_b64:
        raw_priv = base64.b64decode(settings.external_signer_key_b64)
        return SigningKey.from_private_bytes(raw_priv).public_key()
    seed = hashlib.sha256(settings.artifact_signing_key_reference.encode("utf-8")).digest()
    return SigningKey.from_private_bytes(seed).public_key()


class CheckpointSigner:
    """Independent Ed25519 checkpoint and out-of-band anchor signer."""

    def __init__(self, private_key: SigningKey | None = None) -> None:
        if private_key is None:
            settings = get_settings()
            if settings.external_signer_key_b64:
                seed = base64.b64decode(settings.external_signer_key_b64)
            else:
                seed = hashlib.sha256(
                    settings.artifact_signing_key_reference.encode("utf-8")
                ).digest()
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

    def sign_anchor(
        self,
        *,
        audit_run_id: str,
        final_sequence: int,
        final_chain_hash: str,
        merkle_root: str,
        total_records: int,
        policy_hash: str,
        snapshot_hash: str,
        frontier_hashes: list[str | None],
    ) -> CheckpointAnchor:
        msg = canonical_bytes(
            {
                "audit_run_id": audit_run_id,
                "final_sequence": final_sequence,
                "final_chain_hash": final_chain_hash,
                "merkle_root": merkle_root,
                "total_records": total_records,
                "policy_hash": policy_hash,
                "snapshot_hash": snapshot_hash,
            }
        )
        sig = base64.b64encode(self._private_key.sign(msg)).decode("ascii")
        return CheckpointAnchor(
            audit_run_id=audit_run_id,
            final_sequence=final_sequence,
            final_chain_hash=final_chain_hash,
            merkle_root=merkle_root,
            total_records=total_records,
            policy_hash=policy_hash,
            snapshot_hash=snapshot_hash,
            frontier_hashes=frontier_hashes,
            signature_b64=sig,
        )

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

    @staticmethod
    def verify_anchor(public_key: Ed25519PublicKey, anchor: CheckpointAnchor) -> bool:
        msg = canonical_bytes(
            {
                "audit_run_id": anchor.audit_run_id,
                "final_sequence": anchor.final_sequence,
                "final_chain_hash": anchor.final_chain_hash,
                "merkle_root": anchor.merkle_root,
                "total_records": anchor.total_records,
                "policy_hash": anchor.policy_hash,
                "snapshot_hash": anchor.snapshot_hash,
            }
        )
        try:
            public_key.verify(base64.b64decode(anchor.signature_b64), msg)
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
    status: str = "EMPTY_UNANCHORED"
    anchored: bool = False
    artifact_digests_valid: bool = True
    missing_sequences: list[int] = field(default_factory=list)
    modified_records: list[str] = field(default_factory=list)


def _verify_run_artifacts(
    db: Session, *, audit_run_id: str, anchor: CheckpointAnchor | None
) -> bool:
    run_obj = db.get(AuditRun, audit_run_id)
    if run_obj is None:
        return anchor is None
    pv = db.get(PolicyVersion, run_obj.policy_version_id)
    if pv is not None:
        if (
            anchor is not None
            and anchor.policy_hash not in {"", "unknown"}
            and anchor.policy_hash != pv.sha256
        ):
            return False
        if pv.storage_uri.startswith("file://"):
            try:
                read_verified_policy_bytes(pv.storage_uri, pv.sha256)
            except ValueError:
                return False

    snap = db.get(DatasetSnapshot, run_obj.dataset_snapshot_id)
    if snap is not None:
        if (
            anchor is not None
            and anchor.snapshot_hash not in {"", "unknown"}
            and anchor.snapshot_hash != snap.content_hash
        ):
            return False
        raw_path = snap.manifest.get("duckdb_path")
        has_real_artifact = "artifact_uri" in snap.manifest or (
            bool(raw_path) and Path(str(raw_path)).exists()
        )
        if has_real_artifact:
            if not raw_path or not Path(str(raw_path)).is_file():
                return False
            if sha256_file(Path(str(raw_path))) != snap.content_hash:
                return False
    return True


def verify_run_integrity(
    db: Session,
    *,
    audit_run_id: str,
    public_key: Ed25519PublicKey | None = None,
    anchor: CheckpointAnchor | None = None,
    require_anchor: bool = True,
    verify_artifacts: bool = True,
    anchor_root: Path | None = None,
) -> IntegrityReport:
    """Verify hash chains, Ed25519 checkpoints, out-of-band run anchors, and artifact digests."""
    pub = public_key or get_verification_public_key()
    anchor_obj = anchor if anchor is not None else load_run_anchor(audit_run_id, root=anchor_root)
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
        if anchor_obj is not None and anchor_obj.total_records > 0:
            return IntegrityReport(
                run_id=audit_run_id,
                records_checked=0,
                chain_valid=False,
                checkpoint_signature_valid=False,
                merkle_root=GENESIS_HASH,
                status="TAMPERED",
                anchored=True,
                artifact_digests_valid=False,
                missing_sequences=list(range(1, anchor_obj.final_sequence + 1)),
            )
        return IntegrityReport(
            run_id=audit_run_id,
            records_checked=0,
            chain_valid=False,
            checkpoint_signature_valid=False,
            merkle_root=GENESIS_HASH,
            status="EMPTY_UNANCHORED",
            anchored=False,
            artifact_digests_valid=False,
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

    final_merkle = compute_merkle_root(seen_hashes)
    anchored = anchor_obj is not None
    if anchor_obj is None:
        if require_anchor:
            sig_valid = False
    else:
        if not CheckpointSigner.verify_anchor(pub, anchor_obj):
            sig_valid = False
        if anchor_obj.final_sequence != events[-1].sequence or anchor_obj.total_records != len(
            events
        ):
            chain_valid = False
            for missing_seq in range(events[-1].sequence + 1, anchor_obj.final_sequence + 1):
                if missing_seq not in missing_seqs:
                    missing_seqs.append(missing_seq)
        if (
            anchor_obj.final_chain_hash != events[-1].chain_hash
            or anchor_obj.merkle_root != final_merkle
        ):
            sig_valid = False

    artifacts_ok = (
        _verify_run_artifacts(db, audit_run_id=audit_run_id, anchor=anchor_obj)
        if verify_artifacts
        else True
    )

    if chain_valid and sig_valid and artifacts_ok and (anchored or not require_anchor):
        status = "VERIFIED"
    elif not anchored and require_anchor and chain_valid and sig_valid is False and artifacts_ok:
        status = "UNANCHORED"
    else:
        status = "TAMPERED"

    return IntegrityReport(
        run_id=audit_run_id,
        records_checked=len(events),
        chain_valid=chain_valid,
        checkpoint_signature_valid=sig_valid,
        merkle_root=final_merkle,
        status=status,
        anchored=anchored,
        artifact_digests_valid=artifacts_ok,
        missing_sequences=missing_seqs,
        modified_records=modified,
    )
