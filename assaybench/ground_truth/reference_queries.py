"""Independent reference SQL queries confirming ASSAYBench ground-truth labels."""

from typing import Any

import duckdb

REFERENCE_SQL: dict[str, dict[str, str]] = {
    "P2P-001": {
        "entity_type": "purchase_order",
        "scenario": "missing_second_approval",
        "sql": """
            WITH qualifying AS (
                SELECT a.po_id, COUNT(DISTINCT a.employee_id) AS cnt
                FROM po_approvals a
                JOIN purchase_orders p ON p.po_id = a.po_id
                JOIN employee_authorizations auth
                  ON auth.employee_id = a.employee_id
                 AND auth.valid_from <= a.approved_at
                 AND (auth.valid_to IS NULL OR auth.valid_to > a.approved_at)
                 AND auth.approval_limit >= p.amount
                WHERE a.decision = 'APPROVED'
                  AND a.approved_at <= p.issued_at
                  AND a.employee_id <> p.requester_id
                GROUP BY a.po_id
            ),
            exemptions AS (
                SELECT DISTINCT ex.entity_id AS po_id
                FROM approved_exceptions ex
                JOIN purchase_orders ep ON ep.po_id = ex.entity_id
                JOIN employee_authorizations eauth
                  ON eauth.employee_id = ex.approver_id
                 AND eauth.valid_from <= ex.valid_from
                 AND (eauth.valid_to IS NULL OR eauth.valid_to >= ex.valid_from)
                WHERE ex.entity_type = 'purchase_order'
                  AND ex.scope = 'P2P-001'
                  AND ex.valid_from <= ep.issued_at
                  AND (ex.valid_to IS NULL OR ex.valid_to >= ep.issued_at)
            )
            SELECT p.po_id AS entity_id,
                   CASE
                     WHEN e.po_id IS NOT NULL THEN 'EXEMPT'
                     WHEN COALESCE(q.cnt, 0) >= 2 THEN 'PASS'
                     ELSE 'FAIL'
                   END AS expected_status
            FROM purchase_orders p
            LEFT JOIN qualifying q ON q.po_id = p.po_id
            LEFT JOIN exemptions e ON e.po_id = p.po_id
            WHERE p.amount > 500000
            ORDER BY p.po_id
        """,
    },
    "P2P-002": {
        "entity_type": "purchase_order",
        "scenario": "self_approval",
        "sql": """
            SELECT p.po_id AS entity_id,
                   CASE
                     WHEN EXISTS (
                       SELECT 1 FROM po_approvals a
                       WHERE a.po_id = p.po_id
                         AND a.employee_id = p.requester_id
                         AND a.decision = 'APPROVED'
                     ) THEN 'FAIL'
                     ELSE 'PASS'
                   END AS expected_status
            FROM purchase_orders p
            ORDER BY p.po_id
        """,
    },
    "P2P-003": {
        "entity_type": "purchase_order",
        "scenario": "approval_after_issue",
        "sql": """
            SELECT p.po_id AS entity_id,
                   CASE
                     WHEN EXISTS (
                       SELECT 1 FROM po_approvals a
                       WHERE a.po_id = p.po_id
                         AND a.decision = 'APPROVED'
                         AND a.approved_at > p.issued_at
                     ) THEN 'FAIL'
                     ELSE 'PASS'
                   END AS expected_status
            FROM purchase_orders p
            ORDER BY p.po_id
        """,
    },
    "P2P-004": {
        "entity_type": "payment_allocation",
        "scenario": "payment_before_receipt",
        "sql": """
            WITH violated AS (
                SELECT DISTINCT pa2.allocation_id
                FROM payment_allocations pa2
                JOIN payments pay ON pay.payment_id = pa2.payment_id
                JOIN invoice_lines il ON il.invoice_id = pa2.invoice_id
                JOIN purchase_order_lines pol ON pol.po_line_id = il.po_line_id
                LEFT JOIN goods_receipt_lines grl ON grl.po_line_id = pol.po_line_id
                LEFT JOIN goods_receipts gr ON gr.receipt_id = grl.receipt_id
                WHERE gr.receipt_id IS NULL OR pay.paid_at < gr.received_at
            )
            SELECT pa.allocation_id AS entity_id,
                   CASE
                     WHEN v.allocation_id IS NOT NULL THEN 'FAIL'
                     ELSE 'PASS'
                   END AS expected_status
            FROM payment_allocations pa
            LEFT JOIN violated v ON v.allocation_id = pa.allocation_id
            ORDER BY pa.allocation_id
        """,
    },
}


def compute_ground_truth_labels(conn: duckdb.DuckDBPyConnection) -> list[dict[str, Any]]:
    """Run independent reference queries against DuckDB snapshot to produce ground-truth labels."""
    labels: list[dict[str, Any]] = []
    case_seq = 1
    for rule_id, spec in REFERENCE_SQL.items():
        rows = conn.execute(spec["sql"]).fetchall()
        for entity_id, expected_status in rows:
            labels.append(
                {
                    "case_id": f"CASE-{case_seq:06d}",
                    "rule_id": rule_id,
                    "entity_type": spec["entity_type"],
                    "entity_ids": [entity_id],
                    "expected_status": expected_status,
                    "scenario": spec["scenario"] if expected_status == "FAIL" else "standard",
                }
            )
            case_seq += 1
    return labels
