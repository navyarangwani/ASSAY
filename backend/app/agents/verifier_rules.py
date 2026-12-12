"""Independent verification SQL builder and source provenance extractor."""

from typing import Any

import duckdb

from backend.app.compiler.ast_guard import DEFAULT_ALLOWED_TABLES, inspect_sql_ast
from backend.app.compiler.control_ir import ControlIR, Predicate
from backend.app.compiler.query_types import CompiledQuery
from backend.app.tools.evidence_tool import get_records_duckdb

_VERIFIER_OP = {"eq": "=", "ne": "!=", "gt": ">", "gte": ">=", "lt": "<", "lte": "<="}
_REQ_CMP = {"gte": ">=", "gt": ">", "eq": "="}


def _tbl(mappings: dict[str, str] | None, logical: str, default: str) -> str:
    if not mappings:
        return default
    val = mappings.get(logical)
    return val if val and "." not in val else default


def _col(mappings: dict[str, str] | None, logical_field: str, default: str) -> str:
    if not mappings:
        return default
    val = mappings.get(logical_field)
    return val.split(".")[-1] if val else default


def _build_filter(
    alias: str,
    pred: Predicate,
    params: dict[str, Any],
    idx: int,
    mappings: dict[str, str] | None,
    curr_col: str,
) -> str:
    if pred.operator not in _VERIFIER_OP:
        raise ValueError(f"Unsupported verifier predicate operator: {pred.operator!r}")
    col = _col(mappings, pred.field, pred.field.split(".")[-1])
    if pred.reference_field:
        ref = _col(mappings, pred.reference_field, pred.reference_field.split(".")[-1])
        expr = f"{alias}.{col} {_VERIFIER_OP[pred.operator]} {alias}.{ref}"
    else:
        pname = f"vp_{idx}"
        params[pname] = pred.value
        expr = f"{alias}.{col} {_VERIFIER_OP[pred.operator]} :{pname}"
    if pred.currency:
        cname = f"vcurr_{idx}"
        params[cname] = pred.currency
        return f"({expr} AND {alias}.{curr_col} = :{cname})"
    return expr


def build_independent_verification_query(
    ir: ControlIR,
    *,
    dialect: str = "duckdb",
    history_complete: bool = True,
    mappings: dict[str, str] | None = None,
    allowed_tables: frozenset[str] | None = None,
) -> CompiledQuery | None:
    """Formulate independent verification SQL via orthogonal algebra (not sql_compiler)."""
    if ir.applicability.mode not in {"all", "any"}:
        return None

    default_tbl = (
        f"{ir.population.entity}s"
        if not ir.population.entity.endswith("s")
        else ir.population.entity
    )
    entity_tbl = _tbl(mappings, ir.population.entity, default_tbl)
    pk = _col(
        mappings, f"{ir.population.entity}.{ir.population.primary_key}", ir.population.primary_key
    )
    curr_col = _col(mappings, f"{ir.population.entity}.currency", "currency")

    params: dict[str, Any] = {}
    clauses = [
        _build_filter("base", p, params, i, mappings, curr_col)
        for i, p in enumerate(ir.applicability.predicates)
    ]
    joiner = " AND " if ir.applicability.mode == "all" else " OR "
    where_sql = f"WHERE ({joiner.join(clauses)})" if clauses else ""

    if ir.family == "threshold" and ir.requirement.operation == "count_distinct":
        req_op = ir.requirement.operator or "gte"
        if req_op not in _REQ_CMP or ir.requirement.value is None:
            return None
        params["v_req_count"] = int(ir.requirement.value)
        params["v_hist_ok"] = history_complete
        params["v_scope"] = ir.control_id
        params["v_etype"] = ir.population.entity

        amt_col = _col(mappings, "purchase_order.amount", "amount")
        issued_col = _col(mappings, "purchase_order.issued_at", "issued_at")
        req_col = _col(mappings, "purchase_order.requester_id", "requester_id")
        apr_tbl = _tbl(mappings, "po_approvals", "po_approvals")
        amend_tbl = _tbl(mappings, "po_amendments", "po_amendments")
        auth_tbl = _tbl(mappings, "employee_authorizations", "employee_authorizations")
        exc_tbl = _tbl(mappings, "approved_exceptions", "approved_exceptions")

        # Orthogonal correlated amendment & exception verification query
        sql = f"""
        SELECT v.entity_id,
               COUNT(DISTINCT v.valid_approver) AS verifier_observed_count,
               CASE
                 WHEN MAX(v.has_valid_exception) = 1 THEN 'EXEMPT'
                 WHEN COUNT(DISTINCT v.valid_approver) {_REQ_CMP[req_op]} :v_req_count THEN 'PASS'
                 WHEN :v_hist_ok THEN 'FAIL'
                 ELSE 'UNKNOWN'
               END AS test_status
        FROM (
            SELECT base.{pk} AS entity_id,
                   CASE
                     WHEN ex.exception_id IS NOT NULL THEN 1 ELSE 0
                   END AS has_valid_exception,
                   CASE
                     WHEN apr.decision = 'APPROVED'
                      AND apr.approved_at <= base.{issued_col}
                      AND apr.employee_id <> base.{req_col}
                      AND auth.authorization_id IS NOT NULL
                     THEN apr.employee_id
                     ELSE NULL
                   END AS valid_approver
            FROM (
                SELECT p.{pk},
                       p.{curr_col},
                       p.{issued_col},
                       p.{req_col},
                       COALESCE(
                           (
                               SELECT am.revised_value
                               FROM {amend_tbl} AS am
                               WHERE am.po_id = p.{pk}
                                 AND am.effective_at <= p.{issued_col}
                               ORDER BY am.effective_at DESC
                               LIMIT 1
                           ),
                           p.{amt_col}
                       ) AS {amt_col}
                FROM {entity_tbl} AS p
            ) AS base
            LEFT JOIN {apr_tbl} AS apr ON apr.po_id = base.{pk}
            LEFT JOIN {auth_tbl} AS auth
              ON auth.employee_id = apr.employee_id
             AND auth.valid_from <= apr.approved_at
             AND (auth.valid_to IS NULL OR auth.valid_to > apr.approved_at)
             AND auth.approval_limit >= base.{amt_col}
            LEFT JOIN {exc_tbl} AS ex
              ON ex.entity_id = base.{pk}
             AND ex.entity_type = :v_etype
             AND ex.scope = :v_scope
             AND ex.valid_from <= base.{issued_col}
             AND (ex.valid_to IS NULL OR ex.valid_to >= base.{issued_col})
             AND EXISTS (
                 SELECT 1 FROM {auth_tbl} AS eauth
                 WHERE eauth.employee_id = ex.approver_id
                   AND eauth.valid_from <= ex.valid_from
                   AND (eauth.valid_to IS NULL OR eauth.valid_to >= ex.valid_from)
             )
            {where_sql}
        ) AS v
        GROUP BY v.entity_id
        ORDER BY v.entity_id
        """

    elif ir.family == "segregation_of_duties" and ir.requirement.operation == "not_exists":
        params["v_hist_ok"] = history_complete
        apr_tbl = _tbl(mappings, "po_approvals", "po_approvals")
        req_col = _col(mappings, "purchase_order.requester_id", "requester_id")
        sql = f"""
        SELECT base.{pk} AS entity_id,
               CASE
                 WHEN COUNT(self_apr.po_id) > 0 THEN 'FAIL'
                 WHEN NOT :v_hist_ok THEN 'UNKNOWN'
                 ELSE 'PASS'
               END AS test_status
        FROM {entity_tbl} AS base
        LEFT JOIN {apr_tbl} AS self_apr
          ON self_apr.po_id = base.{pk}
         AND self_apr.employee_id = base.{req_col}
         AND self_apr.decision = 'APPROVED'
        {where_sql}
        GROUP BY base.{pk}
        ORDER BY base.{pk}
        """

    elif ir.family == "temporal_ordering" and ir.requirement.operation in {"before", "after"}:
        params["v_hist_ok"] = history_complete
        if ir.population.entity == "purchase_order":
            apr_tbl = _tbl(mappings, "po_approvals", "po_approvals")
            issued_col = _col(mappings, "purchase_order.issued_at", "issued_at")
            cmp_op = ">" if ir.requirement.operation == "before" else "<"
            sql = f"""
            SELECT base.{pk} AS entity_id,
                   CASE
                     WHEN MAX(CASE WHEN bad_apr.po_id IS NOT NULL THEN 1 ELSE 0 END) = 1
                       THEN 'FAIL'
                     WHEN NOT :v_hist_ok THEN 'UNKNOWN'
                     ELSE 'PASS'
                   END AS test_status
            FROM {entity_tbl} AS base
            LEFT JOIN {apr_tbl} AS bad_apr
              ON bad_apr.po_id = base.{pk}
             AND bad_apr.decision = 'APPROVED'
             AND bad_apr.approved_at {cmp_op} base.{issued_col}
            {where_sql}
            GROUP BY base.{pk}
            ORDER BY base.{pk}
            """
        elif ir.population.entity == "payment_allocation":
            pay_tbl = _tbl(mappings, "payments", "payments")
            inv_lines_tbl = _tbl(mappings, "invoice_lines", "invoice_lines")
            po_lines_tbl = _tbl(mappings, "purchase_order_lines", "purchase_order_lines")
            gr_lines_tbl = _tbl(mappings, "goods_receipt_lines", "goods_receipt_lines")
            gr_tbl = _tbl(mappings, "goods_receipts", "goods_receipts")
            cond = (
                "gr.receipt_id IS NULL OR pay.paid_at < gr.received_at"
                if ir.requirement.operation == "after"
                else "gr.receipt_id IS NOT NULL AND pay.paid_at > gr.received_at"
            )
            sql = f"""
            SELECT pa.{pk} AS entity_id,
                   CASE
                     WHEN MAX(CASE WHEN {cond} THEN 1 ELSE 0 END) = 1 THEN 'FAIL'
                     WHEN NOT :v_hist_ok THEN 'UNKNOWN'
                     ELSE 'PASS'
                   END AS test_status
            FROM {entity_tbl} AS pa
            JOIN {pay_tbl} AS pay ON pay.payment_id = pa.payment_id
            JOIN {inv_lines_tbl} AS il ON il.invoice_id = pa.invoice_id
            JOIN {po_lines_tbl} AS pol ON pol.po_line_id = il.po_line_id
            LEFT JOIN {gr_lines_tbl} AS grl ON grl.po_line_id = pol.po_line_id
            LEFT JOIN {gr_tbl} AS gr ON gr.receipt_id = grl.receipt_id
            GROUP BY pa.{pk}
            ORDER BY pa.{pk}
            """
        else:
            return None
    else:
        return None

    eff_tables = (
        allowed_tables
        if allowed_tables is not None
        else frozenset(DEFAULT_ALLOWED_TABLES | ({entity_tbl} if mappings else set()))
    )
    guard = inspect_sql_ast(sql.strip(), dialect=dialect, allowed_tables=eff_tables)
    if not guard.allowed:
        return None
    return CompiledQuery(ir.control_id, sql.strip(), params, ir.population.entity)


def collect_entity_provenance(
    conn: duckdb.DuckDBPyConnection,
    ir: ControlIR,
    entity_ids: list[str],
    *,
    mappings: dict[str, str] | None = None,
    allowed_tables: frozenset[str] | None = None,
) -> dict[str, list[str]]:
    """Gather exact contributing source primary keys (approvals, amendments, exceptions)."""
    out: dict[str, list[str]] = {eid: [eid] for eid in entity_ids}
    if not entity_ids:
        return out

    eff_tables = allowed_tables if allowed_tables is not None else DEFAULT_ALLOWED_TABLES
    lim = max(500, len(entity_ids) * 5)

    if ir.population.entity == "purchase_order":
        apr_tbl = _tbl(mappings, "po_approvals", "po_approvals")
        if apr_tbl in eff_tables:
            for row in get_records_duckdb(
                conn,
                table=apr_tbl,
                key_column="po_id",
                entity_ids=entity_ids,
                limit=lim,
                allowed_tables=eff_tables,
            ):
                pid = str(row["po_id"])
                if row.get("approval_id"):
                    out.setdefault(pid, [pid]).append(str(row["approval_id"]))

        amd_tbl = _tbl(mappings, "po_amendments", "po_amendments")
        if amd_tbl in eff_tables:
            try:
                for row in get_records_duckdb(
                    conn,
                    table=amd_tbl,
                    key_column="po_id",
                    entity_ids=entity_ids,
                    limit=lim,
                    allowed_tables=eff_tables,
                ):
                    pid = str(row["po_id"])
                    if row.get("amendment_id"):
                        out.setdefault(pid, [pid]).append(str(row["amendment_id"]))
            except Exception:
                pass

        exc_tbl = _tbl(mappings, "approved_exceptions", "approved_exceptions")
        if exc_tbl in eff_tables:
            try:
                for row in get_records_duckdb(
                    conn,
                    table=exc_tbl,
                    key_column="entity_id",
                    entity_ids=entity_ids,
                    limit=lim,
                    allowed_tables=eff_tables,
                ):
                    pid = str(row["entity_id"])
                    if row.get("exception_id"):
                        out.setdefault(pid, [pid]).append(str(row["exception_id"]))
            except Exception:
                pass

    return {eid: sorted(set(ids)) for eid, ids in out.items()}
