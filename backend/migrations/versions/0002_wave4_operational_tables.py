"""Wave 4 operational tables: outbox jobs, checkpoint gates, and durable LangGraph state.

Revision ID: 0002_wave4_operational_tables
Revises: 0001_initial_app_schema
Create Date: 2026-12-12
"""

import sqlalchemy as sa
from alembic import op

revision = "0002_wave4_operational_tables"
down_revision = "0001_initial_app_schema"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("audit_runs", sa.Column("input_fingerprint", sa.String(64), nullable=True))
    op.add_column("execution_attempts", sa.Column("repair_rationale", sa.Text(), nullable=True))
    op.create_unique_constraint(
        "uq_review_finding_version", "reviews", ["finding_id", "finding_version"]
    )

    op.create_table(
        "run_jobs",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("audit_run_id", sa.String(64), sa.ForeignKey("audit_runs.id"), nullable=False),
        sa.Column("workspace_id", sa.String(64), sa.ForeignKey("workspaces.id"), nullable=False),
        sa.Column("status", sa.String(32), nullable=False),
        sa.Column("lease_owner", sa.String(128), nullable=True),
        sa.Column("lease_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("attempt", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_run_jobs_audit_run_id", "run_jobs", ["audit_run_id"])
    op.create_index("ix_run_jobs_workspace_id", "run_jobs", ["workspace_id"])
    op.create_index("ix_run_jobs_status_lease", "run_jobs", ["status", "lease_expires_at"])

    op.create_table(
        "checkpoint_gates",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("audit_run_id", sa.String(64), sa.ForeignKey("audit_runs.id"), nullable=False),
        sa.Column("workspace_id", sa.String(64), sa.ForeignKey("workspaces.id"), nullable=False),
        sa.Column("gate_code", sa.String(8), nullable=False),
        sa.Column("target_type", sa.String(48), nullable=False),
        sa.Column("target_id", sa.String(64), nullable=False),
        sa.Column("status", sa.String(32), nullable=False),
        sa.Column("required", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("resolved_by", sa.String(64), nullable=True),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("audit_run_id", "gate_code", "target_id", name="uq_checkpoint_gate"),
    )
    op.create_index("ix_checkpoint_gates_audit_run_id", "checkpoint_gates", ["audit_run_id"])
    op.create_index("ix_checkpoint_gates_workspace_id", "checkpoint_gates", ["workspace_id"])

    op.create_table(
        "langgraph_checkpoints",
        sa.Column("thread_id", sa.String(128), primary_key=True),
        sa.Column("checkpoint_ns", sa.String(128), primary_key=True),
        sa.Column("checkpoint_id", sa.String(128), primary_key=True),
        sa.Column("parent_checkpoint_id", sa.String(128), nullable=True),
        sa.Column("checkpoint_type", sa.String(64), nullable=False),
        sa.Column("checkpoint_blob", sa.LargeBinary(), nullable=False),
        sa.Column("metadata_type", sa.String(64), nullable=False),
        sa.Column("metadata_blob", sa.LargeBinary(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
    )

    op.create_table(
        "langgraph_checkpoint_blobs",
        sa.Column("thread_id", sa.String(128), primary_key=True),
        sa.Column("checkpoint_ns", sa.String(128), primary_key=True),
        sa.Column("channel", sa.String(128), primary_key=True),
        sa.Column("version", sa.String(128), primary_key=True),
        sa.Column("value_type", sa.String(64), nullable=False),
        sa.Column("value_blob", sa.LargeBinary(), nullable=False),
    )

    op.create_table(
        "langgraph_checkpoint_writes",
        sa.Column("thread_id", sa.String(128), primary_key=True),
        sa.Column("checkpoint_ns", sa.String(128), primary_key=True),
        sa.Column("checkpoint_id", sa.String(128), primary_key=True),
        sa.Column("task_id", sa.String(128), primary_key=True),
        sa.Column("idx", sa.Integer(), primary_key=True),
        sa.Column("channel", sa.String(128), nullable=False),
        sa.Column("value_type", sa.String(64), nullable=False),
        sa.Column("value_blob", sa.LargeBinary(), nullable=False),
        sa.Column("task_path", sa.String(256), nullable=False, server_default=""),
    )


def downgrade() -> None:
    op.drop_table("langgraph_checkpoint_writes")
    op.drop_table("langgraph_checkpoint_blobs")
    op.drop_table("langgraph_checkpoints")
    op.drop_table("checkpoint_gates")
    op.drop_table("run_jobs")
    op.drop_constraint("uq_review_finding_version", "reviews", type_="unique")
    op.drop_column("execution_attempts", "repair_rationale")
    op.drop_column("audit_runs", "input_fingerprint")
