"""Frozen initial ASSAY Application DB schema (29 domain tables).

Revision ID: 0001_initial_app_schema
Revises:
Create Date: 2026-12-12
"""

import sqlalchemy as sa
from alembic import op

revision = "0001_initial_app_schema"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "workspaces",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("name", sa.String(200), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_table(
        "users",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("email", sa.String(320), nullable=False, unique=True),
        sa.Column("display_name", sa.String(200), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_table(
        "workspace_memberships",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("workspace_id", sa.String(64), sa.ForeignKey("workspaces.id"), nullable=False),
        sa.Column("user_id", sa.String(64), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("role", sa.String(32), nullable=False),
        sa.UniqueConstraint("workspace_id", "user_id", name="uq_workspace_user"),
    )
    op.create_index(
        "ix_workspace_memberships_workspace_id", "workspace_memberships", ["workspace_id"]
    )

    op.create_table(
        "policies",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("workspace_id", sa.String(64), sa.ForeignKey("workspaces.id"), nullable=False),
        sa.Column("title", sa.String(255), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_policies_workspace_id", "policies", ["workspace_id"])

    op.create_table(
        "policy_versions",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("policy_id", sa.String(64), sa.ForeignKey("policies.id"), nullable=False),
        sa.Column("workspace_id", sa.String(64), sa.ForeignKey("workspaces.id"), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("sha256", sa.String(64), nullable=False),
        sa.Column("storage_uri", sa.String(500), nullable=False),
        sa.Column("page_count", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("policy_id", "version", name="uq_policy_version"),
    )
    op.create_index("ix_policy_versions_workspace_id", "policy_versions", ["workspace_id"])

    op.create_table(
        "policy_clauses",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column(
            "policy_version_id",
            sa.String(64),
            sa.ForeignKey("policy_versions.id"),
            nullable=False,
        ),
        sa.Column("page_number", sa.Integer(), nullable=False),
        sa.Column("section", sa.String(64), nullable=False),
        sa.Column("raw_text", sa.Text(), nullable=False),
        sa.Column("char_start", sa.Integer(), nullable=False),
        sa.Column("char_end", sa.Integer(), nullable=False),
        sa.Column("category", sa.String(48), nullable=False),
    )
    op.create_index("ix_policy_clauses_policy_version_id", "policy_clauses", ["policy_version_id"])

    op.create_table(
        "datasets",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("workspace_id", sa.String(64), sa.ForeignKey("workspaces.id"), nullable=False),
        sa.Column("name", sa.String(200), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_datasets_workspace_id", "datasets", ["workspace_id"])

    op.create_table(
        "dataset_snapshots",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("dataset_id", sa.String(64), sa.ForeignKey("datasets.id"), nullable=False),
        sa.Column("workspace_id", sa.String(64), sa.ForeignKey("workspaces.id"), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("schema_name", sa.String(128), nullable=False),
        sa.Column("schema_fingerprint", sa.String(64), nullable=False),
        sa.Column("content_hash", sa.String(64), nullable=False),
        sa.Column("manifest", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("dataset_id", "version", name="uq_dataset_snapshot_version"),
    )
    op.create_index("ix_dataset_snapshots_workspace_id", "dataset_snapshots", ["workspace_id"])

    op.create_table(
        "schema_mappings",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column(
            "dataset_snapshot_id",
            sa.String(64),
            sa.ForeignKey("dataset_snapshots.id"),
            nullable=False,
        ),
        sa.Column("workspace_id", sa.String(64), sa.ForeignKey("workspaces.id"), nullable=False),
        sa.Column("schema_fingerprint", sa.String(64), nullable=False),
        sa.Column("mappings", sa.JSON(), nullable=False),
        sa.Column("approved_by", sa.String(64), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_schema_mappings_workspace_id", "schema_mappings", ["workspace_id"])

    op.create_table(
        "controls",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("workspace_id", sa.String(64), sa.ForeignKey("workspaces.id"), nullable=False),
        sa.Column("policy_id", sa.String(64), sa.ForeignKey("policies.id"), nullable=False),
        sa.Column("family", sa.String(64), nullable=False),
    )
    op.create_index("ix_controls_workspace_id", "controls", ["workspace_id"])

    op.create_table(
        "control_versions",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("control_id", sa.String(64), sa.ForeignKey("controls.id"), nullable=False),
        sa.Column(
            "policy_version_id",
            sa.String(64),
            sa.ForeignKey("policy_versions.id"),
            nullable=False,
        ),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("ir_payload", sa.JSON(), nullable=False),
        sa.Column("status", sa.String(32), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("control_id", "version", name="uq_control_version"),
    )

    op.create_table(
        "interpretations",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column(
            "control_version_id",
            sa.String(64),
            sa.ForeignKey("control_versions.id"),
            nullable=False,
        ),
        sa.Column("ambiguity_type", sa.String(32), nullable=False),
        sa.Column("question", sa.Text(), nullable=False),
        sa.Column("resolution", sa.JSON(), nullable=True),
        sa.Column("status", sa.String(32), nullable=False),
        sa.Column("resolved_by", sa.String(64), nullable=True),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
    )

    op.create_table(
        "audit_runs",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("workspace_id", sa.String(64), sa.ForeignKey("workspaces.id"), nullable=False),
        sa.Column(
            "policy_version_id",
            sa.String(64),
            sa.ForeignKey("policy_versions.id"),
            nullable=False,
        ),
        sa.Column(
            "dataset_snapshot_id",
            sa.String(64),
            sa.ForeignKey("dataset_snapshots.id"),
            nullable=False,
        ),
        sa.Column("idempotency_key", sa.String(128), nullable=False),
        sa.Column("status", sa.String(32), nullable=False),
        sa.Column("budget_profile", sa.String(32), nullable=False),
        sa.Column("budget_used", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("workspace_id", "idempotency_key", name="uq_run_idempotency"),
    )
    op.create_index("ix_audit_runs_workspace_id", "audit_runs", ["workspace_id"])
    op.create_index("ix_audit_runs_status", "audit_runs", ["status"])

    op.create_table(
        "control_runs",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("audit_run_id", sa.String(64), sa.ForeignKey("audit_runs.id"), nullable=False),
        sa.Column(
            "control_version_id",
            sa.String(64),
            sa.ForeignKey("control_versions.id"),
            nullable=False,
        ),
        sa.Column("status", sa.String(32), nullable=False),
        sa.Column("eligible_count", sa.Integer(), nullable=True),
        sa.Column("counts_summary", sa.JSON(), nullable=True),
    )
    op.create_index("ix_control_runs_audit_run_id", "control_runs", ["audit_run_id"])
    op.create_index("ix_control_runs_status", "control_runs", ["status"])

    op.create_table(
        "test_plans",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column(
            "control_run_id", sa.String(64), sa.ForeignKey("control_runs.id"), nullable=False
        ),
        sa.Column(
            "schema_mapping_id",
            sa.String(64),
            sa.ForeignKey("schema_mappings.id"),
            nullable=False,
        ),
        sa.Column("plan_payload", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_test_plans_control_run_id", "test_plans", ["control_run_id"])

    op.create_table(
        "execution_attempts",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column(
            "control_run_id", sa.String(64), sa.ForeignKey("control_runs.id"), nullable=False
        ),
        sa.Column("test_plan_id", sa.String(64), sa.ForeignKey("test_plans.id"), nullable=False),
        sa.Column("attempt_number", sa.Integer(), nullable=False),
        sa.Column("idempotency_key", sa.String(200), nullable=False),
        sa.Column("sql_hash", sa.String(64), nullable=False),
        sa.Column("error_code", sa.String(48), nullable=True),
        sa.Column("succeeded", sa.Boolean(), nullable=True),
        sa.Column("duration_ms", sa.Integer(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("idempotency_key", name="uq_attempt_idempotency"),
    )
    op.create_index(
        "ix_execution_attempts_control_run_id", "execution_attempts", ["control_run_id"]
    )

    op.create_table(
        "classifications",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column(
            "control_run_id", sa.String(64), sa.ForeignKey("control_runs.id"), nullable=False
        ),
        sa.Column("entity_type", sa.String(64), nullable=False),
        sa.Column("entity_key", sa.String(200), nullable=False),
        sa.Column("status", sa.String(32), nullable=False),
        sa.Column("details", sa.JSON(), nullable=True),
    )
    op.create_index(
        "ix_classifications_run_status", "classifications", ["control_run_id", "status"]
    )

    op.create_table(
        "findings",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("audit_run_id", sa.String(64), sa.ForeignKey("audit_runs.id"), nullable=False),
        sa.Column(
            "control_run_id", sa.String(64), sa.ForeignKey("control_runs.id"), nullable=False
        ),
        sa.Column("workspace_id", sa.String(64), sa.ForeignKey("workspaces.id"), nullable=False),
        sa.Column("entity_type", sa.String(64), nullable=False),
        sa.Column("entity_ids", sa.JSON(), nullable=False),
        sa.Column("lifecycle_status", sa.String(32), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("summary", sa.Text(), nullable=False),
    )
    op.create_index("ix_findings_audit_run_id", "findings", ["audit_run_id"])
    op.create_index("ix_findings_workspace_id", "findings", ["workspace_id"])

    op.create_table(
        "verification_results",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("finding_id", sa.String(64), sa.ForeignKey("findings.id"), nullable=False),
        sa.Column("status", sa.String(32), nullable=False),
        sa.Column("sampled", sa.Boolean(), nullable=True),
        sa.Column("disagreement_notes", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_verification_results_finding_id", "verification_results", ["finding_id"])

    op.create_table(
        "evidence_records",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("finding_id", sa.String(64), sa.ForeignKey("findings.id"), nullable=False),
        sa.Column("audit_run_id", sa.String(64), sa.ForeignKey("audit_runs.id"), nullable=False),
        sa.Column("payload", sa.JSON(), nullable=False),
        sa.Column("record_hash", sa.String(64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_evidence_records_finding_id", "evidence_records", ["finding_id"])

    op.create_table(
        "evidence_events",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("audit_run_id", sa.String(64), sa.ForeignKey("audit_runs.id"), nullable=False),
        sa.Column(
            "evidence_record_id",
            sa.String(64),
            sa.ForeignKey("evidence_records.id"),
            nullable=False,
        ),
        sa.Column("sequence", sa.Integer(), nullable=False),
        sa.Column("previous_chain_hash", sa.String(64), nullable=False),
        sa.Column("record_hash", sa.String(64), nullable=False),
        sa.Column("chain_hash", sa.String(64), nullable=False),
        sa.Column("checkpoint_signature", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("audit_run_id", "sequence", name="uq_evidence_chain_seq"),
    )
    op.create_index("ix_evidence_events_audit_run_id", "evidence_events", ["audit_run_id"])

    op.create_table(
        "reviews",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("finding_id", sa.String(64), sa.ForeignKey("findings.id"), nullable=False),
        sa.Column("finding_version", sa.Integer(), nullable=False),
        sa.Column("reviewer_id", sa.String(64), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("decision", sa.String(32), nullable=False),
        sa.Column("reason_code", sa.String(64), nullable=False),
        sa.Column("reason_text", sa.Text(), nullable=False),
        sa.Column("supporting_evidence_refs", sa.JSON(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_reviews_finding_id", "reviews", ["finding_id"])

    op.create_table(
        "reviewer_lessons",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("workspace_id", sa.String(64), sa.ForeignKey("workspaces.id"), nullable=False),
        sa.Column("control_id", sa.String(64), sa.ForeignKey("controls.id"), nullable=False),
        sa.Column("policy_version", sa.Integer(), nullable=False),
        sa.Column("pattern", sa.JSON(), nullable=False),
        sa.Column("required_conditions", sa.JSON(), nullable=False),
        sa.Column("source_review_id", sa.String(64), sa.ForeignKey("reviews.id"), nullable=False),
        sa.Column("approved_by", sa.String(64), nullable=True),
        sa.Column("valid_from", sa.DateTime(timezone=True), nullable=False),
        sa.Column("valid_until", sa.DateTime(timezone=True), nullable=False),
        sa.Column("status", sa.String(32), nullable=False),
    )
    op.create_index("ix_reviewer_lessons_workspace_id", "reviewer_lessons", ["workspace_id"])

    op.create_table(
        "workflow_events",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("audit_run_id", sa.String(64), sa.ForeignKey("audit_runs.id"), nullable=False),
        sa.Column("sequence", sa.Integer(), nullable=False),
        sa.Column("event_type", sa.String(64), nullable=False),
        sa.Column("payload", sa.JSON(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("audit_run_id", "sequence", name="uq_workflow_event_seq"),
    )
    op.create_index("ix_workflow_events_audit_run_id", "workflow_events", ["audit_run_id"])

    op.create_table(
        "model_calls",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("audit_run_id", sa.String(64), sa.ForeignKey("audit_runs.id"), nullable=False),
        sa.Column("agent_id", sa.String(64), nullable=False),
        sa.Column("model_id", sa.String(128), nullable=False),
        sa.Column("prompt_version", sa.String(64), nullable=False),
        sa.Column("input_tokens", sa.Integer(), nullable=True),
        sa.Column("output_tokens", sa.Integer(), nullable=True),
        sa.Column("cost_inr", sa.Numeric(12, 4), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_model_calls_audit_run_id", "model_calls", ["audit_run_id"])

    op.create_table(
        "tool_calls",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("audit_run_id", sa.String(64), sa.ForeignKey("audit_runs.id"), nullable=False),
        sa.Column("agent_id", sa.String(64), nullable=False),
        sa.Column("tool_name", sa.String(64), nullable=False),
        sa.Column("authorized", sa.Boolean(), nullable=False),
        sa.Column("duration_ms", sa.Integer(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_tool_calls_audit_run_id", "tool_calls", ["audit_run_id"])

    op.create_table(
        "workpapers",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("audit_run_id", sa.String(64), sa.ForeignKey("audit_runs.id"), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("artifact_hash", sa.String(64), nullable=False),
        sa.Column("storage_uri", sa.String(500), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("audit_run_id", "version", name="uq_workpaper_version"),
    )

    op.create_table(
        "governance_releases",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("git_commit", sa.String(64), nullable=False),
        sa.Column("manifest", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
    )

    op.create_table(
        "evaluation_runs",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column(
            "release_id",
            sa.String(64),
            sa.ForeignKey("governance_releases.id"),
            nullable=False,
        ),
        sa.Column("dataset_id", sa.String(128), nullable=False),
        sa.Column("metrics", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
    )


def downgrade() -> None:
    for tbl in (
        "evaluation_runs",
        "governance_releases",
        "workpapers",
        "tool_calls",
        "model_calls",
        "workflow_events",
        "reviewer_lessons",
        "reviews",
        "evidence_events",
        "evidence_records",
        "verification_results",
        "findings",
        "classifications",
        "execution_attempts",
        "test_plans",
        "control_runs",
        "audit_runs",
        "interpretations",
        "control_versions",
        "controls",
        "schema_mappings",
        "dataset_snapshots",
        "datasets",
        "policy_clauses",
        "policy_versions",
        "policies",
        "workspace_memberships",
        "users",
        "workspaces",
    ):
        op.drop_table(tbl)
