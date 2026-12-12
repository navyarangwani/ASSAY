"""SQLGlot AST guard enforcing single read-only SELECT queries over allowlisted tables/functions."""

from dataclasses import dataclass

import sqlglot
from sqlglot import exp

DEFAULT_ALLOWED_TABLES: frozenset[str] = frozenset(
    {
        "employees",
        "employee_authorizations",
        "employee_bank_accounts",
        "vendors",
        "vendor_bank_accounts",
        "vendor_due_diligence",
        "purchase_requisitions",
        "purchase_orders",
        "purchase_order_lines",
        "po_approvals",
        "po_amendments",
        "goods_receipts",
        "goods_receipt_lines",
        "invoices",
        "invoice_lines",
        "payments",
        "payment_allocations",
        "approved_exceptions",
        "payment_terms",
        "acceptance_events",
    }
)

DEFAULT_ALLOWED_FUNCTIONS: frozenset[str] = frozenset(
    {"count", "sum", "min", "max", "avg", "coalesce", "lower", "upper", "abs", "round"}
)

_FORBIDDEN_EXPRESSIONS = (
    exp.Insert,
    exp.Update,
    exp.Delete,
    exp.Drop,
    exp.Alter,
    exp.Create,
    exp.Command,
    exp.Copy,
    exp.Merge,
    exp.Commit,
    exp.Rollback,
    exp.Transaction,
    exp.Into,
    exp.Lock,
)


@dataclass(frozen=True)
class ASTGuardResult:
    allowed: bool
    security_violation: bool
    error: str | None = None


def inspect_sql_ast(
    sql: str,
    dialect: str = "postgres",
    allowed_tables: frozenset[str] = DEFAULT_ALLOWED_TABLES,
    allowed_functions: frozenset[str] = DEFAULT_ALLOWED_FUNCTIONS,
) -> ASTGuardResult:
    """Parse SQL with SQLGlot and enforce single-SELECT, table, and function allowlists."""
    try:
        statements = sqlglot.parse(sql, read=dialect)
    except sqlglot.errors.ParseError as exc:
        return ASTGuardResult(
            allowed=False, security_violation=False, error=f"SQL_PARSE_ERROR: {exc}"
        )

    if len(statements) != 1 or statements[0] is None:
        return ASTGuardResult(
            allowed=False,
            security_violation=True,
            error="Multi-statement or empty SQL rejected.",
        )

    root = statements[0]
    if not isinstance(root, exp.Select):
        return ASTGuardResult(
            allowed=False,
            security_violation=True,
            error=f"Only SELECT statements are allowed, got {type(root).__name__}.",
        )

    cte_names: set[str] = set()
    with_clause = root.args.get("with_")
    if with_clause is not None:
        for cte in with_clause.expressions:
            if cte.alias_or_name:
                cte_names.add(cte.alias_or_name.lower())

    for node in root.walk():
        if isinstance(node, _FORBIDDEN_EXPRESSIONS):
            return ASTGuardResult(
                allowed=False,
                security_violation=True,
                error=f"Forbidden SQL AST construct: {type(node).__name__}.",
            )
        if isinstance(node, exp.Table):
            table_name = node.name.lower()
            if node.db:
                return ASTGuardResult(
                    allowed=False,
                    security_violation=True,
                    error=f"Cross-schema/database reference denied: {node.db}.{table_name}.",
                )
            if table_name not in cte_names and table_name not in allowed_tables:
                return ASTGuardResult(
                    allowed=False,
                    security_violation=True,
                    error=f"Table not in allowlist: {table_name}.",
                )
        if isinstance(node, exp.Anonymous):
            fn_name = node.name.lower()
            if fn_name not in allowed_functions:
                return ASTGuardResult(
                    allowed=False,
                    security_violation=True,
                    error=f"Unallowlisted SQL function: {fn_name}.",
                )

    return ASTGuardResult(allowed=True, security_violation=False)
