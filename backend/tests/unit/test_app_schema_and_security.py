"""Unit tests for Application DB schema (29 tables), RBAC, budgets, and ControlIR."""

import pytest
from pydantic import ValidationError
from sqlalchemy import create_engine, inspect
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from backend.app.compiler.control_ir import (
    ControlIR,
    ControlRequirement,
    PopulationSpec,
    Predicate,
    SourceRef,
)
from backend.app.config.budgets import BUDGET_PROFILES
from backend.app.config.permissions import has_permission
from backend.app.models.app_models import (
    AuditRun,
    Base,
    Policy,
    PolicyVersion,
    Workspace,
)
from backend.app.schemas.enums import Role


def test_all_29_app_tables_create_cleanly_with_constraints() -> None:
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    tables = set(inspect(engine).get_table_names())
    expected = {
        "workspaces",
        "users",
        "workspace_memberships",
        "policies",
        "policy_versions",
        "policy_clauses",
        "datasets",
        "dataset_snapshots",
        "schema_mappings",
        "controls",
        "control_versions",
        "interpretations",
        "audit_runs",
        "control_runs",
        "test_plans",
        "execution_attempts",
        "classifications",
        "findings",
        "verification_results",
        "evidence_records",
        "evidence_events",
        "reviews",
        "reviewer_lessons",
        "workflow_events",
        "model_calls",
        "tool_calls",
        "workpapers",
        "governance_releases",
        "evaluation_runs",
        "run_jobs",
        "checkpoint_gates",
        "langgraph_checkpoints",
        "langgraph_checkpoint_blobs",
        "langgraph_checkpoint_writes",
    }
    assert expected == tables

    # Unique constraint on (policy_id, version)
    with Session(engine) as session:
        ws = Workspace(id="WS-1", name="Acme")
        pol = Policy(id="POL-1", workspace_id="WS-1", title="P2P")
        session.add_all([ws, pol])
        session.flush()
        session.add(
            PolicyVersion(
                id="PV-1",
                policy_id="POL-1",
                workspace_id="WS-1",
                version=1,
                sha256="a" * 64,
                storage_uri="s3://x",
                page_count=1,
            )
        )
        session.commit()

        session.add(
            PolicyVersion(
                id="PV-2",
                policy_id="POL-1",
                workspace_id="WS-1",
                version=1,
                sha256="b" * 64,
                storage_uri="s3://y",
                page_count=1,
            )
        )
        with pytest.raises(IntegrityError):
            session.commit()
        session.rollback()

        # Unique constraint on (workspace_id, idempotency_key)
        run1 = AuditRun(
            id="RUN-1",
            workspace_id="WS-1",
            policy_version_id="PV-1",
            dataset_snapshot_id="DS-1",
            idempotency_key="idem-1",
            status="CREATED",
            budget_profile="DEMO",
        )
        run2 = AuditRun(
            id="RUN-2",
            workspace_id="WS-1",
            policy_version_id="PV-1",
            dataset_snapshot_id="DS-1",
            idempotency_key="idem-1",
            status="CREATED",
            budget_profile="DEMO",
        )
        session.add(run1)
        session.commit()
        session.add(run2)
        with pytest.raises(IntegrityError):
            session.commit()


def test_rbac_admin_cannot_sign_off_audit() -> None:
    assert has_permission(Role.ADMINISTRATOR, "workspace:manage")
    assert not has_permission(Role.ADMINISTRATOR, "finding:review")
    assert not has_permission(Role.ADMINISTRATOR, "workpaper:approve")
    assert has_permission(Role.REVIEWER, "finding:review")
    assert has_permission(Role.MANAGER, "workpaper:approve")
    assert not has_permission(Role.ANALYST, "override:approve")


def test_budget_profiles_bounded() -> None:
    assert BUDGET_PROFILES["DEMO"].max_run_cost_inr < BUDGET_PROFILES["STANDARD"].max_run_cost_inr
    assert BUDGET_PROFILES["STANDARD"].max_repair_attempts_per_control == 3


def test_control_ir_rejects_raw_sql_and_invalid_identifiers() -> None:
    with pytest.raises(ValidationError):
        Predicate(field="amount; DROP TABLE purchase_orders", operator="gt", value=500000)

    with pytest.raises(ValidationError):
        Predicate(field="SELECT amount FROM po", operator="gt", value=500000)

    with pytest.raises(ValidationError):
        PopulationSpec(entity="purchase_orders; --", primary_key="po_id")

    with pytest.raises(ValidationError):
        ControlIR(
            control_id="P2P-X",
            family="threshold",
            source=SourceRef(policy_id="P1", policy_version=1, page=1, section="1", clause="Test"),
            objective="Test",
            population=PopulationSpec(entity="purchase_order", primary_key="po_id"),
            requirement=ControlRequirement(
                operation="count_distinct", relationship="SELECT * FROM po_approvals"
            ),
        )
