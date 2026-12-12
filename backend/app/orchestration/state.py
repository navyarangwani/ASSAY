"""LangGraph AuditState definition holding lightweight artifact references only (Part 19)."""

from typing import TypedDict


class AuditState(TypedDict):
    run_id: str
    workspace_id: str
    policy_version_id: str
    dataset_snapshot_id: str
    control_ids: list[str]
    completed_control_ids: list[str]
    blocked_control_ids: list[str]
    active_control_id: str | None
    pending_review_ids: list[str]
    execution_attempt_ids: list[str]
    budget_used: dict[str, object]
    artifact_refs: list[str]
    status: str
