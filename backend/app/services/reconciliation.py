"""Deterministic count reconciliation and snapshot population invariant checks."""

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


def reconcile_classifications(
    rows: list[dict[str, Any]],
    *,
    total_rows: int | None = None,
    truncated: bool = False,
    expected_eligible_count: int | None = None,
    expected_population_keys: set[str] | None = None,
) -> ReconciliationReport:
    """Verify full-population completeness, unique keys, and status conservation invariants."""
    errors: list[str] = []
    if truncated or (total_rows is not None and total_rows != len(rows)):
        errors.append(
            f"Truncated classification output detected: persisted={len(rows)}, total={total_rows}."
        )

    entity_ids = [str(r["entity_id"]) for r in rows]
    entity_set = set(entity_ids)
    if len(entity_ids) != len(entity_set):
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

    if expected_eligible_count is not None and eligible != expected_eligible_count:
        errors.append(
            f"Snapshot population mismatch: {eligible} classified vs {expected_eligible_count}."
        )
    if expected_population_keys is not None and entity_set != expected_population_keys:
        missing = len(expected_population_keys - entity_set)
        extra = len(entity_set - expected_population_keys)
        errors.append(
            f"Population key mismatch against snapshot: missing={missing}, extra={extra}."
        )

    summary = {s: status_counts[s] for s in valid_statuses}
    if sum(summary[s] for s in eligible_statuses) != eligible:
        errors.append("Classification count conservation invariant failed.")

    return ReconciliationReport(
        valid=len(errors) == 0, eligible=eligible, counts=summary, errors=errors
    )
