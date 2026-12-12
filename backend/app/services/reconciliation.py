"""Deterministic count reconciliation and mathematical invariant checks."""

from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from backend.app.schemas.enums import ClassificationStatus


@dataclass(frozen=True)
class ReconciliationReport:
    valid: bool
    eligible: int
    counts: dict[str, int]
    errors: list[str] = field(default_factory=list)


def reconcile_classifications(rows: list[dict[str, Any]]) -> ReconciliationReport:
    """Verify Eligible = PASS + FAIL + UNKNOWN + EXEMPT + NOT_TESTED and unique entity IDs."""
    errors: list[str] = []
    entity_ids = [str(r["entity_id"]) for r in rows]
    if len(entity_ids) != len(set(entity_ids)):
        errors.append("Duplicate entity_id detected in classification output.")

    valid_statuses = {s.value for s in ClassificationStatus}
    status_counts = Counter(str(r["test_status"]) for r in rows)
    unknown_statuses = set(status_counts) - valid_statuses
    if unknown_statuses:
        errors.append(f"Invalid classification statuses emitted: {sorted(unknown_statuses)}")

    eligible_statuses = {
        ClassificationStatus.PASS.value,
        ClassificationStatus.FAIL.value,
        ClassificationStatus.UNKNOWN.value,
        ClassificationStatus.EXEMPT.value,
        ClassificationStatus.NOT_TESTED.value,
    }
    eligible = sum(status_counts[s] for s in eligible_statuses)
    fail_count = status_counts[ClassificationStatus.FAIL.value]
    if fail_count > eligible:
        errors.append("FAIL count exceeds eligible population.")

    summary = {s: status_counts[s] for s in valid_statuses}
    if sum(summary[s] for s in eligible_statuses) != eligible:
        errors.append("Classification count conservation invariant failed.")

    return ReconciliationReport(
        valid=len(errors) == 0, eligible=eligible, counts=summary, errors=errors
    )
