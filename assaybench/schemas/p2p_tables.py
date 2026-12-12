"""SQLAlchemy Core/ORM definitions for the 20 core P2P transaction snapshot tables."""

from datetime import datetime
from decimal import Decimal
from typing import Any

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, Numeric, String, Text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class TxnBase(DeclarativeBase):
    """Declarative base for the read-only Transaction Snapshot schema."""


def create_p2p_tables_duckdb(conn: Any, with_primary_keys: bool = True) -> None:
    """Create all core P2P tables in a DuckDB connection from SQLAlchemy metadata."""
    for table in TxnBase.metadata.sorted_tables:
        cols = []
        for col in table.columns:
            col_type = str(col.type)
            if "NUMERIC" in col_type:
                duck_type = "DECIMAL(18,2)"
            elif "DATETIME" in col_type:
                duck_type = "TIMESTAMPTZ"
            elif "INTEGER" in col_type:
                duck_type = "INTEGER"
            elif "BOOLEAN" in col_type:
                duck_type = "BOOLEAN"
            else:
                duck_type = "VARCHAR"
            pk = " PRIMARY KEY" if (with_primary_keys and col.primary_key) else ""
            cols.append(f"{col.name} {duck_type}{pk}")
        conn.execute(f"CREATE TABLE {table.name} ({', '.join(cols)})")


class Employee(TxnBase):
    __tablename__ = "employees"
    employee_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    department: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False)
    role: Mapped[str] = mapped_column(String(64), nullable=False)


class EmployeeAuthorization(TxnBase):
    __tablename__ = "employee_authorizations"
    authorization_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    employee_id: Mapped[str] = mapped_column(ForeignKey("employees.employee_id"), nullable=False)
    role: Mapped[str] = mapped_column(String(64), nullable=False)
    approval_limit: Mapped[Decimal] = mapped_column(Numeric(18, 2), nullable=False)
    valid_from: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    valid_to: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class EmployeeBankAccount(TxnBase):
    __tablename__ = "employee_bank_accounts"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    employee_id: Mapped[str] = mapped_column(ForeignKey("employees.employee_id"), nullable=False)
    account_id: Mapped[str] = mapped_column(String(64), nullable=False)


class Vendor(TxnBase):
    __tablename__ = "vendors"
    vendor_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    legal_name: Mapped[str] = mapped_column(String(200), nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False)


class VendorBankAccount(TxnBase):
    __tablename__ = "vendor_bank_accounts"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    vendor_id: Mapped[str] = mapped_column(ForeignKey("vendors.vendor_id"), nullable=False)
    account_id: Mapped[str] = mapped_column(String(64), nullable=False)
    valid_from: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    valid_to: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class VendorDueDiligence(TxnBase):
    __tablename__ = "vendor_due_diligence"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    vendor_id: Mapped[str] = mapped_column(ForeignKey("vendors.vendor_id"), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class PurchaseRequisition(TxnBase):
    __tablename__ = "purchase_requisitions"
    requisition_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    requester_id: Mapped[str] = mapped_column(ForeignKey("employees.employee_id"), nullable=False)
    requested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    amount: Mapped[Decimal] = mapped_column(Numeric(18, 2), nullable=False)
    department: Mapped[str] = mapped_column(String(64), nullable=False)


class PurchaseOrder(TxnBase):
    __tablename__ = "purchase_orders"
    po_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    requisition_id: Mapped[str] = mapped_column(
        ForeignKey("purchase_requisitions.requisition_id"), nullable=False
    )
    vendor_id: Mapped[str] = mapped_column(ForeignKey("vendors.vendor_id"), nullable=False)
    requester_id: Mapped[str] = mapped_column(ForeignKey("employees.employee_id"), nullable=False)
    amount: Mapped[Decimal] = mapped_column(Numeric(18, 2), nullable=False)
    currency: Mapped[str] = mapped_column(String(8), nullable=False, default="INR")
    issued_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    ingested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)


class PurchaseOrderLine(TxnBase):
    __tablename__ = "purchase_order_lines"
    po_line_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    po_id: Mapped[str] = mapped_column(ForeignKey("purchase_orders.po_id"), nullable=False)
    item_code: Mapped[str] = mapped_column(String(64), nullable=False)
    quantity: Mapped[Decimal] = mapped_column(Numeric(18, 4), nullable=False)
    unit_price: Mapped[Decimal] = mapped_column(Numeric(18, 2), nullable=False)


class POApproval(TxnBase):
    __tablename__ = "po_approvals"
    approval_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    po_id: Mapped[str] = mapped_column(ForeignKey("purchase_orders.po_id"), nullable=False)
    employee_id: Mapped[str] = mapped_column(ForeignKey("employees.employee_id"), nullable=False)
    approved_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    decision: Mapped[str] = mapped_column(String(24), nullable=False)


class POAmendment(TxnBase):
    __tablename__ = "po_amendments"
    amendment_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    po_id: Mapped[str] = mapped_column(ForeignKey("purchase_orders.po_id"), nullable=False)
    prior_value: Mapped[Decimal] = mapped_column(Numeric(18, 2), nullable=False)
    revised_value: Mapped[Decimal] = mapped_column(Numeric(18, 2), nullable=False)
    effective_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class GoodsReceipt(TxnBase):
    __tablename__ = "goods_receipts"
    receipt_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    po_id: Mapped[str] = mapped_column(ForeignKey("purchase_orders.po_id"), nullable=False)
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    quantity: Mapped[Decimal] = mapped_column(Numeric(18, 4), nullable=False)


class GoodsReceiptLine(TxnBase):
    __tablename__ = "goods_receipt_lines"
    receipt_line_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    receipt_id: Mapped[str] = mapped_column(ForeignKey("goods_receipts.receipt_id"), nullable=False)
    po_line_id: Mapped[str] = mapped_column(
        ForeignKey("purchase_order_lines.po_line_id"), nullable=False
    )
    quantity: Mapped[Decimal] = mapped_column(Numeric(18, 4), nullable=False)


class Invoice(TxnBase):
    __tablename__ = "invoices"
    invoice_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    vendor_id: Mapped[str] = mapped_column(ForeignKey("vendors.vendor_id"), nullable=False)
    invoice_number: Mapped[str] = mapped_column(String(64), nullable=False)
    amount: Mapped[Decimal] = mapped_column(Numeric(18, 2), nullable=False)
    invoiced_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    currency: Mapped[str] = mapped_column(String(8), nullable=False, default="INR")


class InvoiceLine(TxnBase):
    __tablename__ = "invoice_lines"
    invoice_line_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    invoice_id: Mapped[str] = mapped_column(ForeignKey("invoices.invoice_id"), nullable=False)
    po_line_id: Mapped[str] = mapped_column(
        ForeignKey("purchase_order_lines.po_line_id"), nullable=False
    )
    amount: Mapped[Decimal] = mapped_column(Numeric(18, 2), nullable=False)


class Payment(TxnBase):
    __tablename__ = "payments"
    payment_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    vendor_id: Mapped[str] = mapped_column(ForeignKey("vendors.vendor_id"), nullable=False)
    paid_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    amount: Mapped[Decimal] = mapped_column(Numeric(18, 2), nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False)


class PaymentAllocation(TxnBase):
    __tablename__ = "payment_allocations"
    allocation_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    payment_id: Mapped[str] = mapped_column(ForeignKey("payments.payment_id"), nullable=False)
    invoice_id: Mapped[str] = mapped_column(ForeignKey("invoices.invoice_id"), nullable=False)
    allocated_amount: Mapped[Decimal] = mapped_column(Numeric(18, 2), nullable=False)


class ApprovedException(TxnBase):
    __tablename__ = "approved_exceptions"
    exception_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    entity_type: Mapped[str] = mapped_column(String(64), nullable=False)
    entity_id: Mapped[str] = mapped_column(String(64), nullable=False)
    scope: Mapped[str] = mapped_column(String(64), nullable=False)
    approver_id: Mapped[str] = mapped_column(ForeignKey("employees.employee_id"), nullable=False)
    valid_from: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    valid_to: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    reason: Mapped[str] = mapped_column(Text, nullable=False)


class PaymentTerm(TxnBase):
    __tablename__ = "payment_terms"
    term_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    vendor_id: Mapped[str] = mapped_column(ForeignKey("vendors.vendor_id"), nullable=False)
    net_days: Mapped[int] = mapped_column(Integer, nullable=False)
    written_agreement: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    effective_from: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    effective_to: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class AcceptanceEvent(TxnBase):
    __tablename__ = "acceptance_events"
    acceptance_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    receipt_id: Mapped[str] = mapped_column(ForeignKey("goods_receipts.receipt_id"), nullable=False)
    accepted_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    has_objection: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
