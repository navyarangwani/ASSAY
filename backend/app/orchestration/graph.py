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
from backend.app.agents.query_repair import (
    AttemptRecord,
    _llm_generate_or_repair_sql,
    execute_control_with_repair,
)
from backend.app.agents.schema_mapper import SchemaMapperAgent
from backend.app.agents.test_designer import TestDesignerAgent, validate_test_plan
from backend.app.agents.verifier import AdversarialVerifierAgent, ControlVerificationSummary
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
    VerificationResult,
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
    VerificationStatus,
)
from backend.app.services.budget_tracker import BudgetTracker
from backend.app.services.data_quality import assess_p2p_data_quality_duckdb
from backend.app.services.evidence import collect_and_seal_evidence
from backend.app.services.ingestion import ChunkedClause
from backend.app.services.memory import retrieve_applicable_lessons
from backend.app.tools.evidence_tool import get_records_duckdb
from backend.app.tools.schema_tool import inspect_schema_duckdb
from backend.app.tools.sql_tool import execute_readonly_duckdb


def _build_fail_contexts(
    conn: duckdb.DuckDBPyConnection, entity_type: str, fail_ids: list[str]
) -> dict[str, dict[str, Any]]:
    """Fetch sanitized entity attributes and approved exceptions for FAIL records."""
    if not fail_ids:
        return {}
    table, pk = (
        ("purchase_orders", "po_id")
        if entity_type == "purchase_order"
        else ("payment_allocations", "allocation_id")
    )
    max_lim = max(500, len(fail_ids))
    rows = get_records_duckdb(conn, table=table, key_column=pk, entity_ids=fail_ids, limit=max_lim)
    exc_rows = get_records_duckdb(
        conn,
        table="approved_exceptions",
        key_column="entity_id",
        entity_ids=fail_ids,
        limit=max_lim,
    )
    exc_by_id: dict[str, list[dict[str, Any]]] = {}
    for er in exc_rows:
        exc_by_id.setdefault(str(er["entity_id"]), []).append(er)

    contexts: dict[str, dict[str, Any]] = {}
    for row in rows:
        eid = str(row[pk])
        excs = exc_by_id.get(eid, [])
        verified_conditions = [str(e["scope"]) for e in excs if e.get("scope")] + [
            str(e["reason"]) for e in excs if e.get("reason")
        ]
        contexts[eid] = {
            **row,
            "verified_conditions": verified_conditions,
            "supporting_evidence_ids": [str(e["exception_id"]) for e in excs],
        }
    return contexts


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
    verifier = AdversarialVerifierAgent(provider)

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
            all_attempts: list[AttemptRecord] = list(exec_out.attempts)
            verify_summary: ControlVerificationSummary | None = None
            disagreement_notes_round1: list[str] = []
            replanned = False

            if exec_out.succeeded and exec_out.result is not None:
                verify_summary = verifier.verify_control(
                    ir=ir,
                    schema=schema,
                    executor_rows=exec_out.result.rows,
                    execute_fn=lambda q: execute_readonly_duckdb(conn, q, max_rows=20000),
                    dialect="duckdb",
                    history_complete=dq.history_complete,
                )
                if (
                    (verify_summary.disputed > 0 or verify_summary.rejected > 0)
                    and provider is not None
                    and provider._transport is not None
                    and budget.profile.max_verification_attempts > 1
                ):
                    disagreement_notes_round1 = [
                        v.disagreement_note
                        for v in verify_summary.verifications
                        if v.disagreement_note
                    ]
                    prior_note = (
                        f"Verifier disagreement: {'; '.join(disagreement_notes_round1[:5])}"
                    )
                    replan_q, _, _ = _llm_generate_or_repair_sql(
                        plan=plan,
                        schema=schema,
                        prior_error=prior_note,
                        provider=provider,
                        budget=budget,
                    )
                    if replan_q is not None:
                        replan_out = execute_control_with_repair(
                            ir=ir,
                            plan=plan,
                            schema=schema,
                            execute_fn=lambda q: execute_readonly_duckdb(conn, q, max_rows=20000),
                            budget=budget,
                            dialect="duckdb",
                            provider=provider,
                            history_complete=dq.history_complete,
                            override_initial_query=replan_q,
                        )
                        offset_num = len(all_attempts)
                        for att in replan_out.attempts:
                            all_attempts.append(
                                AttemptRecord(
                                    attempt_number=offset_num + att.attempt_number,
                                    sql_hash=att.sql_hash,
                                    error_code=att.error_code,
                                    error_detail=att.error_detail,
                                    repair_rationale="Verifier disagreement replan",
                                    succeeded=att.succeeded,
                                    duration_ms=att.duration_ms,
                                )
                            )
                        replan_res = replan_out.result
                        if replan_out.succeeded and replan_res is not None:
                            exec_out = replan_out
                            verify_summary = verifier.verify_control(
                                ir=ir,
                                schema=schema,
                                executor_rows=replan_res.rows,
                                execute_fn=lambda q: execute_readonly_duckdb(
                                    conn, q, max_rows=20000
                                ),
                                dialect="duckdb",
                                history_complete=dq.history_complete,
                            )
                            replanned = True

            current_res = exec_out.result
            fail_ids = (
                [
                    str(r["entity_id"])
                    for r in current_res.rows
                    if str(r["test_status"]) == ClassificationStatus.FAIL.value
                ]
                if exec_out.succeeded and current_res is not None
                else []
            )
            fail_contexts = _build_fail_contexts(conn, ir.population.entity, fail_ids)
        finally:
            conn.close()

        attempt_ids = list(state["execution_attempt_ids"])
        for att in all_attempts:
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

        if replanned:
            emit_workflow_event(
                db,
                audit_run_id=run_obj.id,
                event_type="VERIFIER_DISAGREEMENT_REPLANNED",
                payload={
                    "control_id": ctrl_id,
                    "prior_disagreements": disagreement_notes_round1[:5],
                },
            )

        pv_obj = db.get(PolicyVersion, state["policy_version_id"])
        policy_hash = pv_obj.sha256 if pv_obj is not None else "unknown"
        pv_version = pv_obj.version if pv_obj is not None else 1
        query_hash = all_attempts[-1].sql_hash if all_attempts else "unknown"
        ver_by_entity = (
            {v.entity_id: v for v in verify_summary.verifications} if verify_summary else {}
        )
        counts_summary = dict(exec_out.reconciliation.counts)

        for r in exec_out.result.rows:
            eid = str(r["entity_id"])
            status_val = str(r["test_status"])
            details = {k: str(v) for k, v in r.items() if k not in {"entity_id", "test_status"}}

            if status_val == ClassificationStatus.FAIL.value:
                lesson_res = retrieve_applicable_lessons(
                    db,
                    workspace_id=run_obj.workspace_id,
                    control_id=[ctrl_id, ir.control_id],
                    policy_version=pv_version,
                    entity_context=fail_contexts.get(eid, {"entity_id": eid}),
                )
                if lesson_res.applicable_lessons:
                    status_val = ClassificationStatus.EXEMPT.value
                    applied_ids = [ls.id for ls in lesson_res.applicable_lessons]
                    details["applied_lesson_ids"] = ",".join(applied_ids)
                    counts_summary[ClassificationStatus.FAIL.value] = max(
                        0, counts_summary.get(ClassificationStatus.FAIL.value, 0) - 1
                    )
                    counts_summary[ClassificationStatus.EXEMPT.value] = (
                        counts_summary.get(ClassificationStatus.EXEMPT.value, 0) + 1
                    )
                    emit_workflow_event(
                        db,
                        audit_run_id=run_obj.id,
                        event_type="LESSON_APPLIED",
                        payload={
                            "control_id": ctrl_id,
                            "entity_id": eid,
                            "lesson_ids": applied_ids,
                        },
                    )
                elif lesson_res.context_only_lessons:
                    details["context_lesson_ids"] = ",".join(
                        ls.id for ls in lesson_res.context_only_lessons
                    )

            db.add(
                Classification(
                    control_run_id=cr.id,
                    entity_type=ir.population.entity,
                    entity_key=eid,
                    status=status_val,
                    details=details,
                )
            )
            ev_ver = ver_by_entity.get(eid)
            is_disputed_fn = (
                ev_ver is not None and ev_ver.verification_status == VerificationStatus.DISPUTED
            )
            if status_val == ClassificationStatus.FAIL.value or is_disputed_fn:
                v_status = (
                    ev_ver.verification_status
                    if ev_ver is not None
                    else VerificationStatus.NOT_VERIFIED
                )
                lifecycle = (
                    FindingLifecycleStatus.UNCERTAIN
                    if v_status in {VerificationStatus.UNCERTAIN, VerificationStatus.DISPUTED}
                    else FindingLifecycleStatus.AWAITING_REVIEW
                )
                finding = Finding(
                    audit_run_id=run_obj.id,
                    control_run_id=cr.id,
                    workspace_id=run_obj.workspace_id,
                    entity_type=ir.population.entity,
                    entity_ids=[eid],
                    lifecycle_status=lifecycle.value,
                    summary=f"Control {ctrl_id} exception on {eid}",
                )
                db.add(finding)
                db.flush()
                db.add(
                    VerificationResult(
                        finding_id=finding.id,
                        status=v_status.value,
                        sampled=ev_ver.sampled if ev_ver else False,
                        disagreement_notes=ev_ver.disagreement_note if ev_ver else None,
                    )
                )
                collect_and_seal_evidence(
                    db,
                    finding_id=finding.id,
                    audit_run_id=run_obj.id,
                    control_id=ir.control_id,
                    control_version=cv.version,
                    policy_hash=policy_hash,
                    snapshot_id=state["dataset_snapshot_id"],
                    query_hash=query_hash,
                    entity_type=ir.population.entity,
                    entity_id=eid,
                    observed=details,
                    expected={"requirement": ir.requirement.model_dump(mode="json")},
                    source_record_ids=[eid],
                    classification=status_val,
                    verification_status=v_status.value,
                )

        if verify_summary is not None:
            emit_workflow_event(
                db,
                audit_run_id=run_obj.id,
                event_type="CONTROL_VERIFICATION_COMPLETED",
                payload={
                    "control_id": ctrl_id,
                    "confirmed": verify_summary.confirmed,
                    "rejected": verify_summary.rejected,
                    "disputed": verify_summary.disputed,
                    "uncertain": verify_summary.uncertain,
                },
            )

        cr.status = ControlStatus.COMPLETED.value
        cr.eligible_count = exec_out.reconciliation.eligible
        cr.counts_summary = counts_summary
        emit_workflow_event(
            db,
            audit_run_id=run_obj.id,
            event_type="CONTROL_EXECUTION_COMPLETED",
            payload={"control_id": ctrl_id, "counts": counts_summary},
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
