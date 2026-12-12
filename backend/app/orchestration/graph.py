"""Stateful LangGraph audit orchestration with per-control branching and crash recovery."""

from pathlib import Path
from typing import Any, cast

import duckdb
from langgraph.checkpoint.memory import MemorySaver
from langgraph.graph import END, START, StateGraph
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.agents.ambiguity_detector import AmbiguityDetectorAgent
from backend.app.agents.policy_interpreter import PolicyInterpreterAgent
from backend.app.agents.query_repair import execute_control_with_repair
from backend.app.agents.schema_mapper import SchemaMapperAgent
from backend.app.agents.test_designer import TestDesignerAgent, validate_test_plan
from backend.app.compiler.control_ir import ControlIR
from backend.app.models.app_models import (
    AuditRun,
    Classification,
    Control,
    ControlRun,
    ControlVersion,
    DatasetSnapshot,
    ExecutionAttempt,
    Finding,
    PolicyClause,
    PolicyVersion,
    SchemaMapping,
)
from backend.app.models.app_models import TestPlan as TestPlanModel
from backend.app.orchestration.checkpoints import (
    emit_workflow_event,
    find_committed_attempt,
    make_idempotency_key,
)
from backend.app.orchestration.state import AuditState
from backend.app.providers.llm import ModelProviderAdapter
from backend.app.schemas.enums import (
    ClassificationStatus,
    ClauseCategory,
    ControlStatus,
    ExecutionErrorCode,
    FindingLifecycleStatus,
    RunStatus,
)
from backend.app.services.budget_tracker import BudgetTracker
from backend.app.services.data_quality import assess_p2p_data_quality_duckdb
from backend.app.services.ingestion import ChunkedClause
from backend.app.tools.schema_tool import inspect_schema_duckdb
from backend.app.tools.sql_tool import execute_readonly_duckdb


def run_audit_graph(
    db: Session,
    *,
    run_id: str,
    provider: ModelProviderAdapter | None = None,
) -> AuditState:
    """Execute or resume a durable LangGraph audit run over persisted DB records."""
    audit_run = db.get(AuditRun, run_id)
    if audit_run is None:
        raise ValueError(f"AuditRun {run_id} not found.")

    snapshot = db.get(DatasetSnapshot, audit_run.dataset_snapshot_id)
    if snapshot is None:
        raise ValueError(f"DatasetSnapshot {audit_run.dataset_snapshot_id} not found.")

    db_file = snapshot.manifest.get("duckdb_path")
    if not db_file or not Path(str(db_file)).exists():
        raise ValueError(f"Snapshot DuckDB path unavailable: {db_file}")

    budget = BudgetTracker.from_profile_name(audit_run.budget_profile)
    interpreter = PolicyInterpreterAgent(provider)
    ambiguity = AmbiguityDetectorAgent()
    mapper = SchemaMapperAgent(provider)
    designer = TestDesignerAgent()

    def plan_node(state: AuditState) -> dict[str, Any]:
        run_obj = db.get(AuditRun, state["run_id"])
        if run_obj is None or run_obj.status in {RunStatus.PAUSED.value, RunStatus.FAILED.value}:
            return {"status": run_obj.status if run_obj else RunStatus.FAILED.value}

        run_obj.status = RunStatus.PLANNING.value
        emit_workflow_event(db, audit_run_id=run_obj.id, event_type="PLANNING_STARTED")

        # Load existing ControlVersions for this policy_version, or extract from clauses
        existing_cvs = list(
            db.execute(
                select(ControlVersion).where(
                    ControlVersion.policy_version_id == state["policy_version_id"]
                )
            )
            .scalars()
            .all()
        )

        if not existing_cvs:
            pv = db.get(PolicyVersion, state["policy_version_id"])
            if pv is None:
                raise ValueError("PolicyVersion missing.")
            clause_rows = (
                db.execute(select(PolicyClause).where(PolicyClause.policy_version_id == pv.id))
                .scalars()
                .all()
            )
            chunks = [
                ChunkedClause(
                    page_number=c.page_number,
                    section=c.section,
                    raw_text=c.raw_text,
                    char_start=c.char_start,
                    char_end=c.char_end,
                    category=ClauseCategory(c.category),
                )
                for c in clause_rows
            ]
            ext = interpreter.interpret_clauses(
                policy_id=pv.policy_id, policy_version=pv.version, clauses=chunks
            )
            for ir in ext.accepted:
                scoped_ctrl_id = f"{pv.policy_id}:{ir.control_id}"
                if db.get(Control, scoped_ctrl_id) is None:
                    db.add(
                        Control(
                            id=scoped_ctrl_id,
                            workspace_id=run_obj.workspace_id,
                            policy_id=pv.policy_id,
                            family=ir.family,
                        )
                    )
                    db.flush()
                cv = ControlVersion(
                    control_id=scoped_ctrl_id,
                    policy_version_id=pv.id,
                    version=ir.control_version,
                    ir_payload=ir.model_dump(mode="json"),
                    status=ir.status.value,
                )
                db.add(cv)
                db.flush()
                existing_cvs.append(cv)

        # Keep highest version per control_id for this policy_version
        latest_by_ctrl: dict[str, ControlVersion] = {}
        for cv in existing_cvs:
            prev = latest_by_ctrl.get(cv.control_id)
            if prev is None or cv.version > prev.version:
                latest_by_ctrl[cv.control_id] = cv

        control_ids: list[str] = []
        blocked: list[str] = list(state["blocked_control_ids"])
        pending_reviews: list[str] = list(state["pending_review_ids"])

        for ctrl_id, cv in sorted(latest_by_ctrl.items()):
            ir = ControlIR.model_validate(cv.ir_payload)
            cr = db.execute(
                select(ControlRun).where(
                    ControlRun.audit_run_id == run_obj.id, ControlRun.control_version_id == cv.id
                )
            ).scalar_one_or_none()
            if cr is None:
                cr = ControlRun(
                    audit_run_id=run_obj.id,
                    control_version_id=cv.id,
                    status=ControlStatus.VALIDATED.value,
                )
                db.add(cr)
                db.flush()

            amb_finding = ambiguity.inspect(ir)
            if amb_finding is not None or ir.status == ControlStatus.UNSUPPORTED_CONTROL:
                if amb_finding is not None:
                    interp = ambiguity.create_clarification(db, cv.id, amb_finding)
                    pending_reviews.append(interp.id)
                    cr.status = ControlStatus.AMBIGUOUS.value
                else:
                    cr.status = ControlStatus.UNSUPPORTED_CONTROL.value
                if ctrl_id not in blocked:
                    blocked.append(ctrl_id)
            else:
                control_ids.append(ctrl_id)

        run_obj.status = RunStatus.RUNNING.value
        db.commit()
        return {
            "control_ids": control_ids,
            "blocked_control_ids": blocked,
            "pending_review_ids": pending_reviews,
            "status": RunStatus.RUNNING.value,
        }

    def execute_next_node(state: AuditState) -> dict[str, Any]:
        run_obj = db.get(AuditRun, state["run_id"])
        if run_obj is None:
            return {"status": RunStatus.FAILED.value}
        if run_obj.status in {RunStatus.PAUSED.value, RunStatus.FAILED.value}:
            return {"status": run_obj.status}

        remaining = [
            c
            for c in state["control_ids"]
            if c not in state["completed_control_ids"] and c not in state["blocked_control_ids"]
        ]
        if not remaining:
            return {"active_control_id": None}

        ctrl_id = remaining[0]
        cv = (
            db.execute(
                select(ControlVersion)
                .where(
                    ControlVersion.control_id == ctrl_id,
                    ControlVersion.policy_version_id == state["policy_version_id"],
                )
                .order_by(ControlVersion.version.desc())
            )
            .scalars()
            .first()
        )
        if cv is None:
            return {"blocked_control_ids": [*state["blocked_control_ids"], ctrl_id]}

        cr = db.execute(
            select(ControlRun).where(
                ControlRun.audit_run_id == run_obj.id, ControlRun.control_version_id == cv.id
            )
        ).scalar_one()

        idem_key = make_idempotency_key(run_obj.id, ctrl_id, cv.version, 1, "execute")
        prior_attempt = find_committed_attempt(db, idem_key)
        if prior_attempt is not None and prior_attempt.succeeded:
            emit_workflow_event(
                db,
                audit_run_id=run_obj.id,
                event_type="CONTROL_REUSED_CHECKPOINT",
                payload={"control_id": ctrl_id, "attempt_id": prior_attempt.id},
            )
            db.commit()
            return {
                "completed_control_ids": [*state["completed_control_ids"], ctrl_id],
                "execution_attempt_ids": [*state["execution_attempt_ids"], prior_attempt.id],
                "active_control_id": ctrl_id,
            }

        ir = ControlIR.model_validate(cv.ir_payload)
        conn = duckdb.connect(str(db_file), read_only=True)
        try:
            schema = inspect_schema_duckdb(conn)
            dq = assess_p2p_data_quality_duckdb(conn, schema)
            if dq.blocking_errors:
                cr.status = ControlStatus.BLOCKED.value
                db.commit()
                return {"blocked_control_ids": [*state["blocked_control_ids"], ctrl_id]}

            map_out = mapper.map_control(ir, schema)
            if not map_out.resolved:
                cr.status = ControlStatus.BLOCKED.value
                db.commit()
                return {"blocked_control_ids": [*state["blocked_control_ids"], ctrl_id]}

            sm = SchemaMapping(
                dataset_snapshot_id=state["dataset_snapshot_id"],
                workspace_id=state["workspace_id"],
                schema_fingerprint=map_out.schema_fingerprint,
                mappings=map_out.mappings,
            )
            db.add(sm)
            db.flush()

            plan = designer.design_plan(ir, map_out.mappings, history_complete=dq.history_complete)
            if not validate_test_plan(plan, schema).valid:
                cr.status = ControlStatus.FAILED.value
                db.commit()
                return {"blocked_control_ids": [*state["blocked_control_ids"], ctrl_id]}

            tp_row = TestPlanModel(
                control_run_id=cr.id,
                schema_mapping_id=sm.id,
                plan_payload=plan.model_dump(mode="json"),
            )
            db.add(tp_row)
            db.flush()

            exec_out = execute_control_with_repair(
                ir=ir,
                plan=plan,
                schema=schema,
                execute_fn=lambda q: execute_readonly_duckdb(conn, q, max_rows=20000),
                budget=budget,
                dialect="duckdb",
                provider=provider,
                history_complete=dq.history_complete,
            )
        finally:
            conn.close()

        attempt_ids = list(state["execution_attempt_ids"])
        for att in exec_out.attempts:
            att_key = make_idempotency_key(
                run_obj.id, ctrl_id, cv.version, att.attempt_number, "execute"
            )
            if find_committed_attempt(db, att_key) is None:
                row = ExecutionAttempt(
                    control_run_id=cr.id,
                    test_plan_id=tp_row.id,
                    attempt_number=att.attempt_number,
                    idempotency_key=att_key,
                    sql_hash=att.sql_hash,
                    error_code=att.error_code.value if att.error_code else None,
                    succeeded=att.succeeded,
                    duration_ms=att.duration_ms,
                )
                db.add(row)
                db.flush()
                attempt_ids.append(row.id)

        if not exec_out.succeeded or exec_out.result is None or exec_out.reconciliation is None:
            cr.status = (
                ControlStatus.BLOCKED.value
                if exec_out.terminal_error == ExecutionErrorCode.BUDGET_EXCEEDED
                else ControlStatus.FAILED.value
            )
            new_status = (
                RunStatus.BUDGET_EXHAUSTED.value
                if exec_out.terminal_error == ExecutionErrorCode.BUDGET_EXCEEDED
                else state["status"]
            )
            emit_workflow_event(
                db,
                audit_run_id=run_obj.id,
                event_type="CONTROL_FAILED",
                payload={"control_id": ctrl_id, "reason": exec_out.terminal_reason},
            )
            db.commit()
            return {
                "blocked_control_ids": [*state["blocked_control_ids"], ctrl_id],
                "execution_attempt_ids": attempt_ids,
                "budget_used": budget.to_dict(),
                "status": new_status,
            }

        for r in exec_out.result.rows:
            db.add(
                Classification(
                    control_run_id=cr.id,
                    entity_type=ir.population.entity,
                    entity_key=str(r["entity_id"]),
                    status=str(r["test_status"]),
                    details={
                        k: str(v) for k, v in r.items() if k not in {"entity_id", "test_status"}
                    },
                )
            )
            if str(r["test_status"]) == ClassificationStatus.FAIL.value:
                db.add(
                    Finding(
                        audit_run_id=run_obj.id,
                        control_run_id=cr.id,
                        workspace_id=run_obj.workspace_id,
                        entity_type=ir.population.entity,
                        entity_ids=[str(r["entity_id"])],
                        lifecycle_status=FindingLifecycleStatus.DETECTED.value,
                        summary=f"Control {ctrl_id} exception on {r['entity_id']}",
                    )
                )

        cr.status = ControlStatus.COMPLETED.value
        cr.eligible_count = exec_out.reconciliation.eligible
        cr.counts_summary = exec_out.reconciliation.counts
        emit_workflow_event(
            db,
            audit_run_id=run_obj.id,
            event_type="CONTROL_EXECUTION_COMPLETED",
            payload={"control_id": ctrl_id, "counts": exec_out.reconciliation.counts},
        )
        db.commit()
        return {
            "completed_control_ids": [*state["completed_control_ids"], ctrl_id],
            "execution_attempt_ids": attempt_ids,
            "budget_used": budget.to_dict(),
            "active_control_id": ctrl_id,
        }

    def should_continue(state: AuditState) -> str:
        if state["status"] in {
            RunStatus.PAUSED.value,
            RunStatus.BUDGET_EXHAUSTED.value,
            RunStatus.FAILED.value,
        }:
            return "finalize"
        remaining = [
            c
            for c in state["control_ids"]
            if c not in state["completed_control_ids"] and c not in state["blocked_control_ids"]
        ]
        return "execute" if remaining else "finalize"

    def finalize_node(state: AuditState) -> dict[str, Any]:
        run_obj = db.get(AuditRun, state["run_id"])
        if run_obj is None:
            return {"status": RunStatus.FAILED.value}

        if state["status"] in {
            RunStatus.PAUSED.value,
            RunStatus.BUDGET_EXHAUSTED.value,
            RunStatus.FAILED.value,
        }:
            final_status = state["status"]
        elif state["blocked_control_ids"] and state["completed_control_ids"]:
            final_status = RunStatus.PARTIALLY_COMPLETED.value
        elif state["blocked_control_ids"] and not state["completed_control_ids"]:
            final_status = (
                RunStatus.AWAITING_HUMAN.value
                if state["pending_review_ids"]
                else RunStatus.FAILED.value
            )
        else:
            final_status = RunStatus.COMPLETED.value

        run_obj.status = final_status
        run_obj.budget_used = state["budget_used"]
        emit_workflow_event(
            db,
            audit_run_id=run_obj.id,
            event_type="RUN_FINALIZED",
            payload={
                "status": final_status,
                "completed": state["completed_control_ids"],
                "blocked": state["blocked_control_ids"],
            },
        )
        db.commit()
        return {"status": final_status}

    builder = StateGraph(AuditState)
    builder.add_node("plan", plan_node)
    builder.add_node("execute", execute_next_node)
    builder.add_node("finalize", finalize_node)
    builder.add_edge(START, "plan")
    builder.add_conditional_edges(
        "plan", should_continue, {"execute": "execute", "finalize": "finalize"}
    )
    builder.add_conditional_edges(
        "execute", should_continue, {"execute": "execute", "finalize": "finalize"}
    )
    builder.add_edge("finalize", END)

    graph = builder.compile(checkpointer=MemorySaver())
    initial_state: AuditState = {
        "run_id": audit_run.id,
        "workspace_id": audit_run.workspace_id,
        "policy_version_id": audit_run.policy_version_id,
        "dataset_snapshot_id": audit_run.dataset_snapshot_id,
        "control_ids": [],
        "completed_control_ids": [],
        "blocked_control_ids": [],
        "active_control_id": None,
        "pending_review_ids": [],
        "execution_attempt_ids": [],
        "budget_used": budget.to_dict(),
        "artifact_refs": [],
        "status": audit_run.status,
    }
    return cast(
        AuditState,
        graph.invoke(initial_state, config={"configurable": {"thread_id": audit_run.id}}),
    )
