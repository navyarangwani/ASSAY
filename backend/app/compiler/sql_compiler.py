"""Deterministic compiler converting validated ControlIR into guarded SQL queries."""

from dataclasses import dataclass
from typing import Any

from backend.app.compiler.ast_guard import inspect_sql_ast
from backend.app.compiler.control_ir import ControlIR, Predicate

_OP_SQL = {"eq": "=", "ne": "!=", "gt": ">", "gte": ">=", "lt": "<", "lte": "<="}


@dataclass(frozen=True)
class CompiledQuery:
    control_id: str
    sql: str
    params: dict[str, Any]
    entity_type: str


def _render_predicate(alias: str, pred: Predicate, params: dict[str, Any], idx: int) -> str:
    col = pred.field.split(".")[-1]
    if pred.reference_field:
        ref_col = pred.reference_field.split(".")[-1]
        return f"{alias}.{col} {_OP_SQL[pred.operator]} p.{ref_col}"
    param_name = f"p_{idx}"
    params[param_name] = pred.value
    return f"{alias}.{col} {_OP_SQL[pred.operator]} :{param_name}"


def compile_control_ir(ir: ControlIR, dialect: str = "postgres") -> CompiledQuery:
    """Compile supported ControlIR families deterministically and verify via AST guard."""
    params: dict[str, Any] = {}
    entity_table = (
        f"{ir.population.entity}s"
        if not ir.population.entity.endswith("s")
        else ir.population.entity
    )
    pk = ir.population.primary_key

    # Applicability filter
    app_clauses = [
        _render_predicate("p", pred, params, i)
        for i, pred in enumerate(ir.applicability.predicates)
    ]
    app_where = f"WHERE {' AND '.join(app_clauses)}" if app_clauses else ""

    if ir.requirement.operation == "count_distinct":
        params["required_count"] = int(ir.requirement.value)
        params["history_complete"] = True
        sql = f"""
        WITH latest_amendments AS (
            SELECT a.po_id, a.revised_value
            FROM (
                SELECT am.po_id,
                       am.revised_value,
                       ROW_NUMBER() OVER (
                           PARTITION BY am.po_id ORDER BY am.effective_at DESC
                       ) AS rn
                FROM po_amendments AS am
                JOIN {entity_table} AS p0 ON p0.{pk} = am.po_id
                WHERE am.effective_at <= p0.issued_at
            ) AS a
            WHERE a.rn = 1
        ),
        effective_orders AS (
            SELECT p.{pk} AS entity_id,
                   COALESCE(la.revised_value, p.amount) AS amount,
                   p.issued_at,
                   p.requester_id
            FROM {entity_table} AS p
            LEFT JOIN latest_amendments AS la ON la.po_id = p.{pk}
        ),
        eligible AS (
            SELECT p.entity_id, p.amount, p.issued_at, p.requester_id
            FROM effective_orders AS p
            {app_where}
        ),
        qualifying AS (
            SELECT a.po_id AS entity_id, COUNT(DISTINCT a.employee_id) AS observed_count
            FROM po_approvals AS a
            JOIN eligible AS e ON e.entity_id = a.po_id
            JOIN employee_authorizations AS auth
              ON auth.employee_id = a.employee_id
             AND auth.valid_from <= a.approved_at
             AND (auth.valid_to IS NULL OR auth.valid_to > a.approved_at)
             AND auth.approval_limit >= e.amount
            WHERE a.decision = 'APPROVED'
              AND a.approved_at <= e.issued_at
              AND a.employee_id <> e.requester_id
            GROUP BY a.po_id
        ),
        exemptions AS (
            SELECT DISTINCT entity_id
            FROM approved_exceptions
            WHERE entity_type = '{ir.population.entity}' AND scope = :control_scope
        )
        SELECT e.entity_id,
               COALESCE(q.observed_count, 0) AS observed_count,
               CASE
                 WHEN ex.entity_id IS NOT NULL THEN 'EXEMPT'
                 WHEN COALESCE(q.observed_count, 0) >= :required_count THEN 'PASS'
                 WHEN :history_complete THEN 'FAIL'
                 ELSE 'UNKNOWN'
               END AS test_status
        FROM eligible AS e
        LEFT JOIN qualifying AS q ON q.entity_id = e.entity_id
        LEFT JOIN exemptions AS ex ON ex.entity_id = e.entity_id
        ORDER BY e.entity_id
        """
        params["control_scope"] = ir.control_id

    elif ir.requirement.operation == "not_exists" and ir.family == "segregation_of_duties":
        sql = f"""
        SELECT p.{pk} AS entity_id,
               CASE
                 WHEN EXISTS (
                   SELECT 1 FROM po_approvals AS a
                   WHERE a.po_id = p.{pk}
                     AND a.employee_id = p.requester_id
                     AND a.decision = 'APPROVED'
                 ) THEN 'FAIL'
                 ELSE 'PASS'
               END AS test_status
        FROM {entity_table} AS p
        {app_where}
        ORDER BY p.{pk}
        """

    elif ir.requirement.operation in {"before", "after"} and ir.family == "temporal_ordering":
        if ir.population.entity == "purchase_order":
            sql = f"""
            SELECT p.{pk} AS entity_id,
                   CASE
                     WHEN EXISTS (
                       SELECT 1 FROM po_approvals AS a
                       WHERE a.po_id = p.{pk}
                         AND a.decision = 'APPROVED'
                         AND a.approved_at > p.issued_at
                     ) THEN 'FAIL'
                     ELSE 'PASS'
                   END AS test_status
            FROM {entity_table} AS p
            {app_where}
            ORDER BY p.{pk}
            """
        else:
            sql = """
            WITH violated AS (
                SELECT DISTINCT pa2.allocation_id
                FROM payment_allocations AS pa2
                JOIN payments AS pay ON pay.payment_id = pa2.payment_id
                JOIN invoice_lines AS il ON il.invoice_id = pa2.invoice_id
                JOIN purchase_order_lines AS pol ON pol.po_line_id = il.po_line_id
                LEFT JOIN goods_receipt_lines AS grl ON grl.po_line_id = pol.po_line_id
                LEFT JOIN goods_receipts AS gr ON gr.receipt_id = grl.receipt_id
                WHERE gr.receipt_id IS NULL OR pay.paid_at < gr.received_at
            )
            SELECT pa.allocation_id AS entity_id,
                   CASE
                     WHEN v.allocation_id IS NOT NULL THEN 'FAIL'
                     ELSE 'PASS'
                   END AS test_status
            FROM payment_allocations AS pa
            LEFT JOIN violated AS v ON v.allocation_id = pa.allocation_id
            ORDER BY pa.allocation_id
            """
    else:
        raise ValueError(
            f"Unsupported ControlIR pattern for compiler: {ir.family}/{ir.requirement.operation}"
        )

    guard = inspect_sql_ast(sql.strip(), dialect=dialect)
    if not guard.allowed:
        raise ValueError(f"Compiled SQL failed AST guard: {guard.error}")

    return CompiledQuery(
        control_id=ir.control_id, sql=sql.strip(), params=params, entity_type=ir.population.entity
    )
