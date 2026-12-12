"""Deterministic compiler converting validated ControlIR into AST-guarded SQL queries."""

from typing import Any

from backend.app.compiler.ast_guard import DEFAULT_ALLOWED_TABLES, inspect_sql_ast
from backend.app.compiler.control_ir import ControlIR, Predicate
from backend.app.compiler.query_types import CompiledQuery

__all__ = ["CompiledQuery", "compile_control_ir", "_render_predicate"]

_OP_SQL = {"eq": "=", "ne": "!=", "gt": ">", "gte": ">=", "lt": "<", "lte": "<="}
_REQ_COUNT_OPS = {"gte": ">=", "gt": ">", "eq": "="}


def _resolve_table(mappings: dict[str, str] | None, logical: str, default: str) -> str:
    if not mappings:
        return default
    mapped = mappings.get(logical)
    if mapped and "." not in mapped:
        return mapped
    return default


def _resolve_col(mappings: dict[str, str] | None, logical_field: str, default_col: str) -> str:
    if not mappings:
        return default_col
    mapped = mappings.get(logical_field)
    if mapped:
        return mapped.split(".")[-1]
    return default_col


def _render_predicate(
    alias: str,
    pred: Predicate,
    params: dict[str, Any],
    idx: int,
    mappings: dict[str, str] | None,
    currency_col: str,
) -> str:
    if pred.operator not in _OP_SQL:
        raise ValueError(f"Unsupported predicate operator for compiler: {pred.operator!r}")
    col = _resolve_col(mappings, pred.field, pred.field.split(".")[-1])
    if pred.reference_field:
        ref_col = _resolve_col(mappings, pred.reference_field, pred.reference_field.split(".")[-1])
        expr = f"{alias}.{col} {_OP_SQL[pred.operator]} {alias}.{ref_col}"
    else:
        param_name = f"p_{idx}"
        params[param_name] = pred.value
        expr = f"{alias}.{col} {_OP_SQL[pred.operator]} :{param_name}"

    if pred.currency:
        curr_param = f"curr_{idx}"
        params[curr_param] = pred.currency
        return f"({expr} AND {alias}.{currency_col} = :{curr_param})"
    return expr


def compile_control_ir(
    ir: ControlIR,
    dialect: str = "postgres",
    *,
    mappings: dict[str, str] | None = None,
    allowed_tables: frozenset[str] | None = None,
) -> CompiledQuery:
    """Compile supported ControlIR families deterministically and verify via AST guard."""
    params: dict[str, Any] = {}
    default_entity_tbl = (
        f"{ir.population.entity}s"
        if not ir.population.entity.endswith("s")
        else ir.population.entity
    )
    entity_table = _resolve_table(mappings, ir.population.entity, default_entity_tbl)
    pk = _resolve_col(
        mappings,
        f"{ir.population.entity}.{ir.population.primary_key}",
        ir.population.primary_key,
    )

    if ir.applicability.mode not in {"all", "any"}:
        raise ValueError(f"Unsupported applicability mode: {ir.applicability.mode!r}")

    curr_col = _resolve_col(mappings, f"{ir.population.entity}.currency", "currency")
    app_clauses = [
        _render_predicate("p", pred, params, i, mappings, curr_col)
        for i, pred in enumerate(ir.applicability.predicates)
    ]
    joiner = " AND " if ir.applicability.mode == "all" else " OR "
    app_where = f"WHERE ({joiner.join(app_clauses)})" if app_clauses else ""

    if ir.requirement.operation == "count_distinct":
        req_op = ir.requirement.operator or "gte"
        if req_op not in _REQ_COUNT_OPS or ir.requirement.value is None:
            raise ValueError(f"Unsupported requirement operator for count_distinct: {req_op!r}")
        params["required_count"] = int(ir.requirement.value)
        params["history_complete"] = True
        params["control_scope"] = ir.control_id
        params["exc_entity_type"] = ir.population.entity

        amt_col = _resolve_col(mappings, "purchase_order.amount", "amount")
        issued_col = _resolve_col(mappings, "purchase_order.issued_at", "issued_at")
        req_col = _resolve_col(mappings, "purchase_order.requester_id", "requester_id")
        apr_tbl = _resolve_table(mappings, "po_approvals", "po_approvals")
        apr_po_col = _resolve_col(mappings, "po_approvals.po_id", "po_id")
        apr_emp_col = _resolve_col(mappings, "po_approvals.employee_id", "employee_id")
        apr_at_col = _resolve_col(mappings, "po_approvals.approved_at", "approved_at")
        apr_dec_col = _resolve_col(mappings, "po_approvals.decision", "decision")
        amend_tbl = _resolve_table(mappings, "po_amendments", "po_amendments")
        auth_tbl = _resolve_table(mappings, "employee_authorizations", "employee_authorizations")
        exc_tbl = _resolve_table(mappings, "approved_exceptions", "approved_exceptions")

        req_sql_op = _REQ_COUNT_OPS[req_op]
        sql = f"""
        WITH latest_amendments AS (
            SELECT a.po_id, a.revised_value
            FROM (
                SELECT am.po_id,
                       am.revised_value,
                       ROW_NUMBER() OVER (
                           PARTITION BY am.po_id ORDER BY am.effective_at DESC
                       ) AS rn
                FROM {amend_tbl} AS am
                JOIN {entity_table} AS p0 ON p0.{pk} = am.po_id
                WHERE am.effective_at <= p0.{issued_col}
            ) AS a
            WHERE a.rn = 1
        ),
        effective_orders AS (
            SELECT p.{pk} AS entity_id,
                   COALESCE(la.revised_value, p.{amt_col}) AS {amt_col},
                   p.{curr_col} AS {curr_col},
                   p.{issued_col} AS {issued_col},
                   p.{req_col} AS {req_col}
            FROM {entity_table} AS p
            LEFT JOIN latest_amendments AS la ON la.po_id = p.{pk}
        ),
        eligible AS (
            SELECT p.entity_id, p.{amt_col}, p.{curr_col}, p.{issued_col}, p.{req_col}
            FROM effective_orders AS p
            {app_where}
        ),
        qualifying AS (
            SELECT a.{apr_po_col} AS entity_id, COUNT(DISTINCT a.{apr_emp_col}) AS observed_count
            FROM {apr_tbl} AS a
            JOIN eligible AS e ON e.entity_id = a.{apr_po_col}
            JOIN {auth_tbl} AS auth
              ON auth.employee_id = a.{apr_emp_col}
             AND auth.valid_from <= a.{apr_at_col}
             AND (auth.valid_to IS NULL OR auth.valid_to > a.{apr_at_col})
             AND auth.approval_limit >= e.{amt_col}
            WHERE a.{apr_dec_col} = 'APPROVED'
              AND a.{apr_at_col} <= e.{issued_col}
              AND a.{apr_emp_col} <> e.{req_col}
            GROUP BY a.{apr_po_col}
        ),
        exemptions AS (
            SELECT DISTINCT ex.entity_id
            FROM {exc_tbl} AS ex
            JOIN {entity_table} AS ep ON ep.{pk} = ex.entity_id
            JOIN {auth_tbl} AS eauth
              ON eauth.employee_id = ex.approver_id
             AND eauth.valid_from <= ex.valid_from
             AND (eauth.valid_to IS NULL OR eauth.valid_to >= ex.valid_from)
            WHERE ex.entity_type = :exc_entity_type
              AND ex.scope = :control_scope
              AND ex.valid_from <= ep.{issued_col}
              AND (ex.valid_to IS NULL OR ex.valid_to >= ep.{issued_col})
        )
        SELECT e.entity_id,
               COALESCE(q.observed_count, 0) AS observed_count,
               CASE
                 WHEN ex.entity_id IS NOT NULL THEN 'EXEMPT'
                 WHEN COALESCE(q.observed_count, 0) {req_sql_op} :required_count THEN 'PASS'
                 WHEN :history_complete THEN 'FAIL'
                 ELSE 'UNKNOWN'
               END AS test_status
        FROM eligible AS e
        LEFT JOIN qualifying AS q ON q.entity_id = e.entity_id
        LEFT JOIN exemptions AS ex ON ex.entity_id = e.entity_id
        ORDER BY e.entity_id
        """

    elif ir.requirement.operation == "not_exists" and ir.family == "segregation_of_duties":
        params["history_complete"] = True
        apr_tbl = _resolve_table(mappings, "po_approvals", "po_approvals")
        apr_po_col = _resolve_col(mappings, "po_approvals.po_id", "po_id")
        apr_emp_col = _resolve_col(mappings, "po_approvals.employee_id", "employee_id")
        apr_dec_col = _resolve_col(mappings, "po_approvals.decision", "decision")
        req_col = _resolve_col(mappings, "purchase_order.requester_id", "requester_id")
        sql = f"""
        SELECT p.{pk} AS entity_id,
               CASE
                 WHEN EXISTS (
                   SELECT 1 FROM {apr_tbl} AS a
                   WHERE a.{apr_po_col} = p.{pk}
                     AND a.{apr_emp_col} = p.{req_col}
                     AND a.{apr_dec_col} = 'APPROVED'
                 ) THEN 'FAIL'
                 WHEN NOT :history_complete THEN 'UNKNOWN'
                 ELSE 'PASS'
               END AS test_status
        FROM {entity_table} AS p
        {app_where}
        ORDER BY p.{pk}
        """

    elif ir.requirement.operation in {"before", "after"} and ir.family == "temporal_ordering":
        params["history_complete"] = True
        if ir.population.entity == "purchase_order":
            apr_tbl = _resolve_table(mappings, "po_approvals", "po_approvals")
            apr_po_col = _resolve_col(mappings, "po_approvals.po_id", "po_id")
            apr_at_col = _resolve_col(mappings, "po_approvals.approved_at", "approved_at")
            apr_dec_col = _resolve_col(mappings, "po_approvals.decision", "decision")
            issued_col = _resolve_col(mappings, "purchase_order.issued_at", "issued_at")
            cmp_op = ">" if ir.requirement.operation == "before" else "<"
            sql = f"""
            SELECT p.{pk} AS entity_id,
                   CASE
                     WHEN EXISTS (
                       SELECT 1 FROM {apr_tbl} AS a
                       WHERE a.{apr_po_col} = p.{pk}
                         AND a.{apr_dec_col} = 'APPROVED'
                         AND a.{apr_at_col} {cmp_op} p.{issued_col}
                     ) THEN 'FAIL'
                     WHEN NOT :history_complete THEN 'UNKNOWN'
                     ELSE 'PASS'
                   END AS test_status
            FROM {entity_table} AS p
            {app_where}
            ORDER BY p.{pk}
            """
        elif ir.population.entity == "payment_allocation":
            pa_tbl = entity_table
            pay_tbl = _resolve_table(mappings, "payments", "payments")
            inv_lines_tbl = _resolve_table(mappings, "invoice_lines", "invoice_lines")
            po_lines_tbl = _resolve_table(mappings, "purchase_order_lines", "purchase_order_lines")
            gr_lines_tbl = _resolve_table(mappings, "goods_receipt_lines", "goods_receipt_lines")
            gr_tbl = _resolve_table(mappings, "goods_receipts", "goods_receipts")
            if ir.requirement.operation == "after":
                violation_pred = "gr.receipt_id IS NULL OR pay.paid_at < gr.received_at"
            else:
                violation_pred = "gr.receipt_id IS NOT NULL AND pay.paid_at > gr.received_at"
            sql = f"""
            WITH violated AS (
                SELECT DISTINCT pa2.{pk}
                FROM {pa_tbl} AS pa2
                JOIN {pay_tbl} AS pay ON pay.payment_id = pa2.payment_id
                JOIN {inv_lines_tbl} AS il ON il.invoice_id = pa2.invoice_id
                JOIN {po_lines_tbl} AS pol ON pol.po_line_id = il.po_line_id
                LEFT JOIN {gr_lines_tbl} AS grl ON grl.po_line_id = pol.po_line_id
                LEFT JOIN {gr_tbl} AS gr ON gr.receipt_id = grl.receipt_id
                WHERE {violation_pred}
            )
            SELECT pa.{pk} AS entity_id,
                   CASE
                     WHEN v.{pk} IS NOT NULL THEN 'FAIL'
                     WHEN NOT :history_complete THEN 'UNKNOWN'
                     ELSE 'PASS'
                   END AS test_status
            FROM {pa_tbl} AS pa
            LEFT JOIN violated AS v ON v.{pk} = pa.{pk}
            ORDER BY pa.{pk}
            """
        else:
            raise ValueError(f"Unsupported temporal entity for compiler: {ir.population.entity!r}")
    else:
        raise ValueError(
            f"Unsupported ControlIR pattern for compiler: {ir.family}/{ir.requirement.operation}"
        )

    eff_allowed = (
        allowed_tables
        if allowed_tables is not None
        else frozenset(DEFAULT_ALLOWED_TABLES | ({entity_table} if mappings else set()))
    )
    guard = inspect_sql_ast(sql.strip(), dialect=dialect, allowed_tables=eff_allowed)
    if not guard.allowed:
        raise ValueError(f"Compiled SQL failed AST guard: {guard.error}")

    return CompiledQuery(
        control_id=ir.control_id, sql=sql.strip(), params=params, entity_type=ir.population.entity
    )
