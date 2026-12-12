"""Incremental binary Merkle frontier and out-of-band signed run checkpoint anchors."""

import hashlib
import json
import os
from dataclasses import dataclass
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Any

from backend.app.config.settings import get_settings


def _anchor_dir(root: Path | None = None) -> Path:
    base = root if root is not None else Path(get_settings().artifact_storage_dir)
    return base.resolve() / "anchors"


def anchor_path(audit_run_id: str, root: Path | None = None) -> Path:
    safe_run = Path(audit_run_id).name
    if not safe_run or safe_run in {".", ".."}:
        raise ValueError("Invalid audit_run_id for anchor path.")
    return _anchor_dir(root) / f"{safe_run}.anchor.json"


def _hash_pair(left_hex: str, right_hex: str) -> str:
    raw = json.dumps([left_hex, right_hex], separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def advance_merkle_frontier(
    frontier: list[str | None],
    leaf_hash: str,
) -> tuple[list[str | None], str]:
    """Advance an O(log N) Merkle binary accumulator by one leaf and return (frontier, root)."""
    new_frontier = list(frontier)
    carry: str | None = leaf_hash
    idx = 0
    while carry is not None:
        if idx >= len(new_frontier):
            new_frontier.append(carry)
            carry = None
        elif new_frontier[idx] is None:
            new_frontier[idx] = carry
            carry = None
        else:
            left = new_frontier[idx]
            assert left is not None
            new_frontier[idx] = None
            carry = _hash_pair(left, carry)
            idx += 1

    # Collapse active peaks using duplicate-odd tree semantics
    return new_frontier, merkle_root_from_frontier(new_frontier)


def merkle_root_from_frontier(frontier: list[str | None]) -> str:
    """Compute exact balanced-duplicate binary Merkle root from O(log N) frontier peaks."""
    if not any(frontier):
        return "0" * 64
    acc: str | None = None
    acc_height = 0
    for height, peak in enumerate(frontier):
        if peak is None:
            continue
        if acc is None:
            acc = peak
            acc_height = height
        else:
            while acc_height < height:
                acc = _hash_pair(acc, acc)
                acc_height += 1
            acc = _hash_pair(peak, acc)
            acc_height += 1
    return acc if acc is not None else "0" * 64


@dataclass(frozen=True)
class CheckpointAnchor:
    audit_run_id: str
    final_sequence: int
    final_chain_hash: str
    merkle_root: str
    total_records: int
    policy_hash: str
    snapshot_hash: str
    frontier_hashes: list[str | None]
    signature_b64: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "audit_run_id": self.audit_run_id,
            "final_sequence": self.final_sequence,
            "final_chain_hash": self.final_chain_hash,
            "merkle_root": self.merkle_root,
            "total_records": self.total_records,
            "policy_hash": self.policy_hash,
            "snapshot_hash": self.snapshot_hash,
            "frontier_hashes": self.frontier_hashes,
            "signature_b64": self.signature_b64,
        }


def save_run_anchor(anchor: CheckpointAnchor, root: Path | None = None) -> Path:
    """Atomically publish signed checkpoint anchor outside the mutable database."""
    target = anchor_path(anchor.audit_run_id, root=root)
    target.parent.mkdir(parents=True, exist_ok=True)
    data = json.dumps(anchor.to_dict(), sort_keys=True, separators=(",", ":")).encode("utf-8")
    with NamedTemporaryFile(dir=target.parent, prefix=".tmp_anchor_", delete=False) as tmp:
        tmp_path = Path(tmp.name)
        tmp.write(data)
        tmp.flush()
        os.fsync(tmp.fileno())
    os.replace(tmp_path, target)
    return target


def load_run_anchor(audit_run_id: str, root: Path | None = None) -> CheckpointAnchor | None:
    """Load external signed checkpoint anchor for an audit run if published."""
    target = anchor_path(audit_run_id, root=root)
    if not target.is_file():
        return None
    raw = json.loads(target.read_text(encoding="utf-8"))
    return CheckpointAnchor(
        audit_run_id=str(raw["audit_run_id"]),
        final_sequence=int(raw["final_sequence"]),
        final_chain_hash=str(raw["final_chain_hash"]),
        merkle_root=str(raw["merkle_root"]),
        total_records=int(raw["total_records"]),
        policy_hash=str(raw["policy_hash"]),
        snapshot_hash=str(raw["snapshot_hash"]),
        frontier_hashes=list(raw.get("frontier_hashes", [])),
        signature_b64=str(raw["signature_b64"]),
    )
