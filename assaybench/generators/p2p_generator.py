"""Seeded coherent P2P transaction generator producing DuckDB snapshots and isolated labels."""

import csv
import hashlib
import json
import random
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

import duckdb

from assaybench.ground_truth.reference_queries import compute_ground_truth_labels
from assaybench.schemas.p2p_tables import TxnBase, create_p2p_tables_duckdb


@dataclass(frozen=True)
class GeneratorConfig:
    dataset_id: str = "assaybench-p2p-v1"
    seed: int = 42
    period_months: int = 12
    vendors: int = 400
    employees: int = 120
    purchase_orders: int = 10000
    scenario: str = "standard"  # clean | standard | small | large
    currency: str = "INR"


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def compute_canonical_db_sha256(conn: duckdb.DuckDBPyConnection) -> str:
    """Compute a deterministic SHA-256 across sorted rows of all snapshot tables."""
    h = hashlib.sha256()
    for table in sorted(TxnBase.metadata.sorted_tables, key=lambda t: t.name):
        h.update(table.name.encode("utf-8"))
        cols = [c.name for c in table.columns]
        order_cols = [c.name for c in table.primary_key.columns] or cols
        rows = conn.execute(
            f"SELECT {', '.join(cols)} FROM {table.name} ORDER BY {', '.join(order_cols)}"
        ).fetchall()
        for row in rows:
            serialized = json.dumps(
                [val.isoformat() if isinstance(val, datetime) else str(val) for val in row],
                separators=(",", ":"),
            )
            h.update(serialized.encode("utf-8"))
    return h.hexdigest()


def _create_tables_in_duckdb(db_path: Path) -> duckdb.DuckDBPyConnection:
    if db_path.exists():
        db_path.unlink()
    conn = duckdb.connect(str(db_path))
    create_p2p_tables_duckdb(conn, with_primary_keys=True)
    return conn


def _bulk_insert(
    conn: duckdb.DuckDBPyConnection,
    tmp_dir: Path,
    table_name: str,
    rows: list[tuple[Any, ...]],
) -> None:
    if not rows:
        return
    csv_path = tmp_dir / f"{table_name}.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        for row in rows:
            writer.writerow([val.isoformat() if isinstance(val, datetime) else val for val in row])
    conn.execute(
        f"COPY {table_name} FROM '{csv_path.as_posix()}' (FORMAT CSV, HEADER FALSE, NULL '')"
    )


def generate_dataset(
    config: GeneratorConfig,
    output_dir: Path,
    *,
    labels_dir: Path | None = None,
    write_labels: bool = True,
) -> dict[str, Any]:
    """Generate a reproducible P2P snapshot, manifest, and isolated ground-truth labels."""
    output_dir.mkdir(parents=True, exist_ok=True)
    rng = random.Random(config.seed)
    if config.scenario == "small":
        po_count = 200
    elif config.scenario == "large":
        po_count = 25000
    else:
        po_count = config.purchase_orders
    base_ts = datetime(2026, 1, 1, 9, 0, tzinfo=UTC)

    db_path = output_dir / f"{config.dataset_id}_{config.scenario}.duckdb"
    conn = _create_tables_in_duckdb(db_path)

    departments = ["Engineering", "Operations", "Marketing", "Finance", "Procurement"]
    employees = [
        (f"EMP-{i:04d}", rng.choice(departments), "ACTIVE", "APPROVER" if i <= 40 else "REQUESTER")
        for i in range(1, config.employees + 1)
    ]

    auths = [
        (
            f"AUTH-{i:04d}",
            f"EMP-{i:04d}",
            "APPROVER",
            Decimal("2500000.00") if i <= 25 else Decimal("400000.00"),
            base_ts - timedelta(days=30),
            None,
        )
        for i in range(1, 41)
    ]

    vendors = [
        (
            f"VND-{i:04d}",
            f"Supplier {i:04d} Pvt Ltd",
            rng.choice(["IT", "RAW", "SERVICES"]),
            base_ts - timedelta(days=90),
            "ACTIVE",
        )
        for i in range(1, config.vendors + 1)
    ]

    due_diligence = [
        (f"VDD-{i:04d}", f"VND-{i:04d}", "VERIFIED", base_ts - timedelta(days=60))
        for i in range(1, config.vendors + 1)
    ]

    reqs, pos, po_lines, approvals, receipts, receipt_lines = [], [], [], [], [], []
    invoices, invoice_lines, payments, allocations, exceptions = [], [], [], [], []
    apr_seq = 1

    # Select deterministic indices for planted violations and look-alikes
    all_idx = list(range(1, po_count + 1))
    rng.shuffle(all_idx)
    if config.scenario == "clean":
        v01_set, v02_set, v05_set, v07_set = set(), set(), set(), set()
        exempt_set = set(all_idx[:2])
    else:
        n_each = max(3, po_count // 250)
        v01_set = set(all_idx[0:n_each])
        v02_set = set(all_idx[n_each : 2 * n_each])
        v05_set = set(all_idx[2 * n_each : 3 * n_each])
        v07_set = set(all_idx[3 * n_each : 4 * n_each])
        exempt_set = set(all_idx[4 * n_each : 4 * n_each + 2])

    for i in range(1, po_count + 1):
        po_id = f"PO-{i:06d}"
        req_id = f"PR-{i:06d}"
        requester = f"EMP-{rng.randint(41, config.employees):04d}"
        vendor = f"VND-{rng.randint(1, config.vendors):04d}"
        month_offset = (i - 1) % max(1, config.period_months)
        year = base_ts.year + (base_ts.month - 1 + month_offset) // 12
        month = (base_ts.month - 1 + month_offset) % 12 + 1
        issued_at = datetime(year, month, rng.randint(1, 28), rng.randint(9, 17), 0, tzinfo=UTC)

        high_val = (i in v01_set) or (i in exempt_set) or (rng.random() < 0.20)
        if i % 100 == 0 and not high_val:
            amount = Decimal("500000.00")  # Exact boundary look-alike
        elif high_val:
            amount = Decimal(str(rng.randint(510000, 1800000))) + Decimal("0.00")
        else:
            amount = Decimal(str(rng.randint(25000, 480000))) + Decimal("0.00")

        reqs.append((req_id, requester, issued_at - timedelta(days=2), amount, "Operations"))
        pos.append(
            (
                po_id,
                req_id,
                vendor,
                requester,
                amount,
                config.currency,
                issued_at,
                issued_at + timedelta(hours=1),
                "ISSUED",
            )
        )
        po_lines.append((f"POL-{i:06d}", po_id, "ITEM-001", Decimal("1.0000"), amount))

        approvers = rng.sample(range(1, 26), 2)
        if i in v02_set:
            approvals.append(
                (f"APR-{apr_seq:06d}", po_id, requester, issued_at - timedelta(hours=5), "APPROVED")
            )
            apr_seq += 1
        else:
            t1 = issued_at + timedelta(hours=4) if i in v07_set else issued_at - timedelta(hours=6)
            approvals.append(
                (f"APR-{apr_seq:06d}", po_id, f"EMP-{approvers[0]:04d}", t1, "APPROVED")
            )
            apr_seq += 1
            if high_val and i not in v01_set:
                approvals.append(
                    (
                        f"APR-{apr_seq:06d}",
                        po_id,
                        f"EMP-{approvers[1]:04d}",
                        issued_at - timedelta(hours=2),
                        "APPROVED",
                    )
                )
                apr_seq += 1

        if i in exempt_set:
            exceptions.append(
                (
                    f"EXP-{i:06d}",
                    "purchase_order",
                    po_id,
                    "P2P-001",
                    "EMP-0001",
                    issued_at - timedelta(days=1),
                    None,
                    "CFO emergency waiver",
                )
            )

        rec_at = issued_at + timedelta(days=5)
        pay_at = issued_at + timedelta(days=2) if i in v05_set else issued_at + timedelta(days=15)
        receipts.append((f"GR-{i:06d}", po_id, rec_at, Decimal("1.0000")))
        receipt_lines.append((f"GRL-{i:06d}", f"GR-{i:06d}", f"POL-{i:06d}", Decimal("1.0000")))
        invoices.append(
            (
                f"INV-{i:06d}",
                vendor,
                f"VINV-{i:06d}",
                amount,
                rec_at + timedelta(days=1),
                config.currency,
            )
        )
        invoice_lines.append((f"INVL-{i:06d}", f"INV-{i:06d}", f"POL-{i:06d}", amount))
        payments.append((f"PAY-{i:06d}", vendor, pay_at, amount, "SETTLED"))
        allocations.append((f"ALLOC-{i:06d}", f"PAY-{i:06d}", f"INV-{i:06d}", amount))

    with TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        conn.begin()
        batches: list[tuple[str, list[tuple[Any, ...]]]] = [
            ("employees", employees),
            ("employee_authorizations", auths),
            ("vendors", vendors),
            ("vendor_due_diligence", due_diligence),
            ("purchase_requisitions", reqs),
            ("purchase_orders", pos),
            ("purchase_order_lines", po_lines),
            ("po_approvals", approvals),
            ("approved_exceptions", exceptions),
            ("goods_receipts", receipts),
            ("goods_receipt_lines", receipt_lines),
            ("invoices", invoices),
            ("invoice_lines", invoice_lines),
            ("payments", payments),
            ("payment_allocations", allocations),
        ]
        for tbl, batch in batches:
            _bulk_insert(conn, tmp_dir, tbl, batch)
        conn.commit()

    canonical_hash = compute_canonical_db_sha256(conn)
    labels = compute_ground_truth_labels(conn) if write_labels else []
    conn.close()

    labels_sha256: str | None = None
    if write_labels:
        target_label_dir = labels_dir if labels_dir is not None else output_dir
        target_label_dir.mkdir(parents=True, exist_ok=True)
        labels_path = target_label_dir / f"{config.dataset_id}_{config.scenario}_labels.json"
        labels_path.write_text(json.dumps(labels, indent=2), encoding="utf-8")
        labels_sha256 = _sha256_file(labels_path)

    manifest: dict[str, Any] = {
        "dataset_id": config.dataset_id,
        "scenario": config.scenario,
        "seed": config.seed,
        "period_months": config.period_months,
        "purchase_orders": po_count,
        "db_file": db_path.name,
        "db_sha256": _sha256_file(db_path),
        "canonical_data_sha256": canonical_hash,
    }
    if write_labels:
        manifest["ground_truth_sha256"] = labels_sha256
        manifest["total_labels"] = len(labels)
        manifest["planted_fail_count"] = sum(1 for x in labels if x["expected_status"] == "FAIL")
    manifest_path = output_dir / f"{config.dataset_id}_{config.scenario}_manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest
