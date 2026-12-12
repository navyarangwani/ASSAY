"""Unit tests for count reconciliation invariants (Part 13.5)."""

from backend.app.services.reconciliation import reconcile_classifications


def test_reconciliation_balanced_counts() -> None:
    rows = [
        {"entity_id": "PO-1", "test_status": "PASS"},
        {"entity_id": "PO-2", "test_status": "FAIL"},
        {"entity_id": "PO-3", "test_status": "UNKNOWN"},
        {"entity_id": "PO-4", "test_status": "EXEMPT"},
        {"entity_id": "PO-5", "test_status": "NOT_TESTED"},
        {"entity_id": "PO-6", "test_status": "NOT_APPLICABLE"},
    ]
    rep = reconcile_classifications(rows)
    assert rep.valid
    assert rep.eligible == 5
    assert rep.counts["NOT_APPLICABLE"] == 1


def test_reconciliation_rejects_duplicates_and_invalid_statuses() -> None:
    dup_rows = [
        {"entity_id": "PO-1", "test_status": "PASS"},
        {"entity_id": "PO-1", "test_status": "FAIL"},
    ]
    rep = reconcile_classifications(dup_rows)
    assert not rep.valid
    assert any("Duplicate" in e for e in rep.errors)

    bad_status = [{"entity_id": "PO-1", "test_status": "INVENTED"}]
    rep2 = reconcile_classifications(bad_status)
    assert not rep2.valid
    assert any("Invalid classification" in e for e in rep2.errors)
