"""Stateful LangGraph audit orchestration with per-control branching and crash recovery."""

from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any, cast

import duckdb
from langgraph.graph import END, START, StateGraph
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from backend.app.agents.ambiguity_detector import AmbiguityDetectorAgent
from backend.app.agents.policy_interpreter import PolicyInterpreterAgent
from backend.app.agents.query_repair import (
    AttemptRecord,
    _llm_generate_or_repair_with_rationale,
    execute_control_with_repair,
)
from backend.app.agents.schema_mapper import SchemaMapperAgent
from backend.app.agents.test_designer import TestDesignerAgent, validate_test_plan
from backend.app.agents.verifier import (
    AdversarialVerifierAgent,
    ControlVerificationSummary,
    EntityVerification,
)
from backend.app.agents.verifier_rules import collect_entity_provenance
from backend.app.compiler.ast_guard import DEFAULT_ALLOWED_TABLES
from backend.app.compiler.control_ir import ControlIR
from backend.app.compiler.sql_compiler import CompiledQuery, _render_predicate
from backend.app.compiler.validator import validate_control_ir
from backend.app.models.app_models import (
    AuditRun,
    CheckpointGate,
    Classification,
    Control,
    ControlRun,
    ControlVersion,
    DatasetSnapshot,
    ExecutionAttempt,
    Finding,
    ModelCall,
    PolicyClause,
    PolicyVersion,
    SchemaMapping,
    VerificationResult,
)
from backend.app.models.app_models import TestPlan as TestPlanModel
from backend.app.orchestration.checkpointer import SqlAlchemyCheckpointSaver
from backend.app.orchestration.checkpoints import (
    emit_workflow_event,
    find_committed_attempt,
    find_latest_succeeded_attempt,
    make_idempotency_key,
)
from backend.app.orchestration.state import AuditState
from backend.app.providers.llm import ModelCallRecord, ModelProviderAdapter
from backend.app.schemas.enums import (
    ClassificationStatus,
    ClauseCategory,
    ControlStatus,
    ExecutionErrorCode,
    FindingLifecycleStatus,
    Role,
    RunStatus,
    VerificationStatus,
)
from backend.app.services.budget_tracker import BudgetTracker
from backend.app.services.data_quality import assess_p2p_data_quality_duckdb
from backend.app.services.evidence import collect_and_seal_evidence
from backend.app.services.ingestion import ChunkedClause
from backend.app.services.memory import retrieve_applicable_lessons
from backend.app.services.storage import open_verified_snapshot_duckdb
from backend.app.tools.evidence_tool import get_records_duckdb
from backend.app.tools.gateway import GatewayContext, ToolGateway
from backend.app.tools.schema_tool import SchemaInspection, inspect_schema_duckdb
from backend.app.tools.sql_tool import execute_readonly_duckdb


def _parse_utc(value: object) -> datetime | None:
    if isinstance(value, datetime):
        return value if value.tzinfo is not None else value.replace(tzinfo=UTC)
    if isinstance(value, str) and value:
        try:
            dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
            return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)
        except ValueError:
            return None
    return None


def _persist_model_calls(
    db: Session,
    audit_run_id: str,
    calls: list[ModelCallRecord],
) -> None:
    for call in calls:
        db.add(
            ModelCall(
                audit_run_id=audit_run_id,
                agent_id=call.agent_id,
                model_id=call.model_id,
                prompt_version=call.prompt_version,
                input_tokens=call.input_tokens,
                output_tokens=call.output_tokens,
                cost_inr=call.cost_inr,
            )
        )


def _ensure_gate(
    db: Session,
    *,
    audit_run_id: str,
    workspace_id: str,
    gate_code: str,
    target_type: str,
    target_id: str,
    status: str = "PENDING",
    required: bool = True,
) -> CheckpointGate:
    existing = db.execute(
        select(CheckpointGate).where(
            CheckpointGate.audit_run_id == audit_run_id,
            CheckpointGate.gate_code == gate_code,
            CheckpointGate.target_id == target_id,
        )
    ).scalar_one_or_none()
    if existing is not None:
        return existing
    gate = CheckpointGate(
        audit_run_id=audit_run_id,
        workspace_id=workspace_id,
        gate_code=gate_code,
        target_type=target_type,
        target_id=target_id,
        status=status,
        required=required,
    )
    db.add(gate)
    db.flush()
    return gate


def _build_fixture_check_fn(
    schema: SchemaInspection,
    allowed_tables: frozenset[str],
) -> Callable[[CompiledQuery], list[str]]:
    """Build deterministic semantic pre-flight check verifying SQL structure against schema."""

    def _check(query: CompiledQuery) -> list[str]:
        with duckdb.connect(":memory:") as fix_conn:
            for tbl, info in schema.tables.items():
                if not info.columns:
                    continue
                col_defs = ", ".join(
                    f"{c['name']} {c.get('type') or 'VARCHAR'}" for c in info.columns
                )
                fix_conn.execute(f"CREATE TABLE IF NOT EXISTS {tbl} ({col_defs})")
            try:
                execute_readonly_duckdb(
                    fix_conn, query, max_rows=None, allowed_tables=allowed_tables
                )
                return []
            except Exception as exc:
                return [f"Semantic fixture check failed: {exc}"]

    return _check


def _build_fail_contexts(
    conn: duckdb.DuckDBPyConnection,
    entity_type: str,
    fail_ids: list[str],
    *,
    mappings: dict[str, str] | None = None,
    allowed_tables: frozenset[str] | None = None,
    control_id: str | None = None,
    schema_tables: set[str] | None = None,
    get_records_fn: Callable[..., list[dict[str, Any]]] | None = None,
) -> dict[str, dict[str, Any]]:
    """Fetch entity attributes and control-scoped, date-bounded, authorized exceptions."""
    if not fail_ids:
        return {}
    default_tbl, default_pk = (
        ("purchase_orders", "po_id")
        if entity_type == "purchase_order"
        else ("payment_allocations", "allocation_id")
    )
    table = mappings.get(entity_type, default_tbl) if mappings else default_tbl
    pk = (
        mappings.get(f"{entity_type}.{default_pk}", default_pk).split(".")[-1]
        if mappings
        else default_pk
    )
    exc_tbl = (
        mappings.get("approved_exceptions", "approved_exceptions")
        if mappings
        else "approved_exceptions"
    )
    auth_tbl = (
        mappings.get("employee_authorizations", "employee_authorizations")
        if mappings
        else "employee_authorizations"
    )
    fetcher = get_records_fn or (
        lambda **kw: get_records_duckdb(conn, allowed_tables=allowed_tables, **kw)
    )
    max_lim = max(500, len(fail_ids))
    rows = fetcher(table=table, key_column=pk, entity_ids=fail_ids, limit=max_lim)
    exc_rows: list[dict[str, Any]] = []
    if schema_tables is None or exc_tbl in schema_tables:
        exc_rows = fetcher(
            table=exc_tbl, key_column="entity_id", entity_ids=fail_ids, limit=max_lim
        )

    exc_by_id: dict[str, list[dict[str, Any]]] = {}
    approver_ids: list[str] = []
    for er in exc_rows:
        exc_by_id.setdefault(str(er["entity_id"]), []).append(er)
        approver_val = er.get("approver_id") or er.get("approved_by")
        if approver_val:
            approver_ids.append(str(approver_val))

    auth_by_emp: dict[str, list[dict[str, Any]]] = {}
    has_auth_tbl = bool(approver_ids) and (schema_tables is None or auth_tbl in schema_tables)
    if has_auth_tbl:
        auth_rows = fetcher(
            table=auth_tbl,
            key_column="employee_id",
            entity_ids=sorted(set(approver_ids)),
            limit=500,
        )
        for ar in auth_rows:
            auth_by_emp.setdefault(str(ar["employee_id"]), []).append(ar)

    contexts: dict[str, dict[str, Any]] = {}
    fallback_now = datetime.now(UTC)
    for row in rows:
        eid = str(row[pk])
        ref_dt = _parse_utc(row.get("issued_at") or row.get("paid_at")) or fallback_now
        active_exceptions: list[dict[str, Any]] = []
        for er in exc_by_id.get(eid, []):
            vf = _parse_utc(er.get("valid_from"))
            vt = _parse_utc(er.get("valid_to") or er.get("valid_until"))
            in_window = (vf is None or ref_dt >= vf) and (vt is None or ref_dt <= vt)
            approver = str(er.get("approver_id") or er.get("approved_by") or "")
            authorized = True
            if has_auth_tbl:
                emp_auths = auth_by_emp.get(approver, [])
                authorized = False
                for a in emp_auths:
                    auth_vf = _parse_utc(a.get("valid_from"))
                    auth_vt = _parse_utc(a.get("valid_to") or a.get("valid_until"))
                    if (auth_vf is None or ref_dt >= auth_vf) and (
                        auth_vt is None or ref_dt <= auth_vt
                    ):
                        authorized = True
                        break
            if in_window and authorized:
                active_exceptions.append(
                    {
                        "exception_id": str(er.get("exception_id") or ""),
                        "scope": str(er.get("scope") or ""),
                        "reason": str(er.get("reason") or ""),
                        "valid_from": er.get("valid_from"),
                        "valid_to": er.get("valid_to"),
                        "approved_by": approver,
                        "authorized": True,
                        "control_id": er.get("control_id") or control_id,
                    }
                )

        verified_conditions = [str(e["scope"]) for e in active_exceptions if e.get("scope")] + [
            str(e["reason"]) for e in active_exceptions if e.get("reason")
        ]
        contexts[eid] = {
            **row,
            "entity_as_of": ref_dt,
            "active_exceptions": active_exceptions,
            "verified_conditions": verified_conditions,
            "supporting_evidence_ids": [
                str(e["exception_id"]) for e in active_exceptions if e.get("exception_id")
            ],
        }
    return contexts


def _compute_snapshot_eligible_keys(
    conn: duckdb.DuckDBPyConnection,
    ir: ControlIR,
    schema: Any,
    *,
    mappings: dict[str, str],
    allowed_tables: frozenset[str],
) -> set[str]:
    """Independently compute the snapshot eligible entity keyset for reconciliation."""
    default_tbl = (
        f"{ir.population.entity}s"
        if not ir.population.entity.endswith("s")
        else ir.population.entity
    )
    entity_table = mappings.get(ir.population.entity, default_tbl)
    pk = mappings.get(
        f"{ir.population.entity}.{ir.population.primary_key}", ir.population.primary_key
    ).split(".")[-1]
    curr_col = mappings.get(f"{ir.population.entity}.currency", "currency").split(".")[-1]

    params: dict[str, Any] = {}
    app_clauses = [
        _render_predicate("p", pred, params, i, mappings, curr_col)
        for i, pred in enumerate(ir.applicability.predicates)
    ]
    joiner = " AND " if ir.applicability.mode == "all" else " OR "
    app_where = f"WHERE ({joiner.join(app_clauses)})" if app_clauses else ""

    amend_tbl = mappings.get("po_amendments", "po_amendments")
    if (
        ir.requirement.operation == "count_distinct"
        and ir.population.entity == "purchase_order"
        and amend_tbl in schema.tables
    ):
        amt_col = mappings.get("purchase_order.amount", "amount").split(".")[-1]
        issued_col = mappings.get("purchase_order.issued_at", "issued_at").split(".")[-1]
        sql = f"""
        WITH latest_amendments AS (
            SELECT a.po_id, a.revised_value
            FROM (
                SELECT am.po_id,
                       am.revised_value,
                       ROW_NUMBER() OVER (
                           PARTITION BY am.po_id ORDER BY am.effective_at DESC
                       ) AS rn
                FROM {amend_tbl} AS am
                JOIN {entity_table} AS p0 ON p0.{pk} = am.po_id
                WHERE am.effective_at <= p0.{issued_col}
            ) AS a
            WHERE a.rn = 1
        ),
        effective_orders AS (
            SELECT p.{pk} AS entity_id,
                   COALESCE(la.revised_value, p.{amt_col}) AS {amt_col},
                   p.{curr_col} AS {curr_col},
                   p.{issued_col} AS {issued_col}
            FROM {entity_table} AS p
            LEFT JOIN latest_amendments AS la ON la.po_id = p.{pk}
        )
        SELECT DISTINCT p.entity_id
        FROM effective_orders AS p
        {app_where}
        """
    else:
        sql = f"SELECT DISTINCT p.{pk} AS entity_id FROM {entity_table} AS p {app_where}"

    res = execute_readonly_duckdb(
        conn,
        CompiledQuery(ir.control_id, sql.strip(), params, ir.population.entity),
        max_rows=None,
        allowed_tables=allowed_tables,
    )
    return {str(r["entity_id"]) for r in res.rows}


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
    if snapshot is None or snapshot.workspace_id != audit_run.workspace_id:
        raise ValueError(f"DatasetSnapshot {audit_run.dataset_snapshot_id} not found.")

    verify_conn = open_verified_snapshot_duckdb(snapshot)
    verify_conn.close()

    budget = BudgetTracker.from_dict(audit_run.budget_profile, audit_run.budget_used)
    gateway = ToolGateway(app_db=db)
    interpreter = PolicyInterpreterAgent(provider)
    ambiguity = AmbiguityDetectorAgent()
    mapper = SchemaMapperAgent(provider)
    designer = TestDesignerAgent()
    verifier = AdversarialVerifierAgent(provider)

    def _gw_ctx(agent_id: str) -> GatewayContext:
        return GatewayContext(
            audit_run_id=audit_run.id,
            workspace_id=audit_run.workspace_id,
            actor_id="system-worker",
            role=Role.SERVICE_ACCOUNT,
            agent_id=agent_id,
        )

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
            _persist_model_calls(db, run_obj.id, ext.model_calls)
            for ir in ext.accepted:
                scoped_ctrl_id = f"{pv.policy_id}:{ir.control_id}"
                ctrl = db.execute(
                    select(Control).where(Control.id == scoped_ctrl_id).with_for_update()
                ).scalar_one_or_none()
                if ctrl is None:
                    db.add(
                        Control(
                            id=scoped_ctrl_id,
                            workspace_id=run_obj.workspace_id,
                            policy_id=pv.policy_id,
                            family=ir.family,
                        )
                    )
                    db.flush()
                max_cv = db.execute(
                    select(func.coalesce(func.max(ControlVersion.version), 0)).where(
                        ControlVersion.control_id == scoped_ctrl_id
                    )
                ).scalar_one()
                next_cv_ver = int(max_cv) + 1
                synced_ir = ir.model_copy(
                    update={
                        "control_version": next_cv_ver,
                        "source": ir.source.model_copy(update={"policy_version": pv.version}),
                    }
                )
                cv = ControlVersion(
                    control_id=scoped_ctrl_id,
                    policy_version_id=pv.id,
                    version=next_cv_ver,
                    ir_payload=synced_ir.model_dump(mode="json"),
                    status=synced_ir.status.value,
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
        completed_ids: list[str] = list(state["completed_control_ids"])
        blocked: list[str] = []
        pending_reviews: list[str] = []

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

            if cr.status == ControlStatus.COMPLETED.value:
                control_ids.append(ctrl_id)
                continue

            amb_finding = ambiguity.inspect(ir)
            if amb_finding is not None or ir.status == ControlStatus.UNSUPPORTED_CONTROL:
                if amb_finding is not None:
                    interp = ambiguity.create_clarification(db, cv.id, amb_finding)
                    pending_reviews.append(interp.id)
                    _ensure_gate(
                        db,
                        audit_run_id=run_obj.id,
                        workspace_id=run_obj.workspace_id,
                        gate_code="H1",
                        target_type="interpretation",
                        target_id=interp.id,
                        status="PENDING",
                        required=True,
                    )
                    cr.status = ControlStatus.AMBIGUOUS.value
                else:
                    cr.status = ControlStatus.UNSUPPORTED_CONTROL.value
                blocked.append(ctrl_id)
            else:
                control_ids.append(ctrl_id)

        _ensure_gate(
            db,
            audit_run_id=run_obj.id,
            workspace_id=run_obj.workspace_id,
            gate_code="H8",
            target_type="audit_run",
            target_id=run_obj.id,
            status="PENDING",
            required=True,
        )
        run_obj.status = RunStatus.RUNNING.value
        run_obj.budget_used = budget.to_dict()
        db.commit()
        return {
            "control_ids": control_ids,
            "completed_control_ids": completed_ids,
            "blocked_control_ids": blocked,
            "pending_review_ids": pending_reviews,
            "budget_used": budget.to_dict(),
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

        prior_attempt = (
            find_latest_succeeded_attempt(db, cr.id)
            if cr.status == ControlStatus.COMPLETED.value
            else find_committed_attempt(
                db, make_idempotency_key(run_obj.id, ctrl_id, cv.version, 1, "execute")
            )
        )
        if (
            prior_attempt is not None
            and prior_attempt.succeeded
            and cr.status == ControlStatus.COMPLETED.value
        ):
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
        snap_now = db.get(DatasetSnapshot, state["dataset_snapshot_id"])
        if snap_now is None:
            raise ValueError("DatasetSnapshot missing during execution.")
        conn = open_verified_snapshot_duckdb(snap_now)
        all_model_calls: list[ModelCallRecord] = []
        try:
            raw_auth = snap_now.manifest.get("authorized_tables")
            allowed_tables: frozenset[str] = (
                frozenset(str(t) for t in raw_auth)
                if isinstance(raw_auth, list) and raw_auth
                else DEFAULT_ALLOWED_TABLES
            )
            gateway.register(
                "inspect_schema",
                lambda: inspect_schema_duckdb(conn, allowed_tables=allowed_tables),
            )
            gateway.register(
                "validate_test_plan",
                lambda plan_obj, schema_obj: validate_test_plan(plan_obj, schema_obj),
            )
            gateway.register(
                "run_sql",
                lambda q: execute_readonly_duckdb(
                    conn, q, max_rows=None, allowed_tables=allowed_tables
                ),
            )
            gateway.register(
                "get_records",
                lambda **kw: get_records_duckdb(conn, allowed_tables=allowed_tables, **kw),
            )
            gateway.register(
                "search_lessons",
                lambda **kw: retrieve_applicable_lessons(
                    db, workspace_id=audit_run.workspace_id, **kw
                ),
            )

            schema = gateway.invoke(_gw_ctx("assay-schema-mapper"), "inspect_schema")
            map_out = mapper.map_control(ir, schema)
            if not map_out.resolved:
                cr.status = ControlStatus.BLOCKED.value
                db.commit()
                return {"blocked_control_ids": [*state["blocked_control_ids"], ctrl_id]}

            dq = assess_p2p_data_quality_duckdb(
                conn,
                schema,
                expected_po_count=snap_now.manifest.get("purchase_orders"),
                expected_months=snap_now.manifest.get("period_months"),
                mappings=map_out.mappings,
            )
            if dq.blocking_errors:
                cr.status = ControlStatus.BLOCKED.value
                db.commit()
                return {"blocked_control_ids": [*state["blocked_control_ids"], ctrl_id]}

            schema_cols = {
                tbl: {c["name"] for c in info.columns} for tbl, info in schema.tables.items()
            }
            val_rep = validate_control_ir(
                ir,
                allowed_schema=schema_cols,
                strict_execution=True,
                mappings=map_out.mappings,
                allowed_tables=allowed_tables,
            )
            if not val_rep.valid:
                cr.status = ControlStatus.FAILED.value
                db.commit()
                return {"blocked_control_ids": [*state["blocked_control_ids"], ctrl_id]}

            ctrl_history_complete = dq.complete_for_control(ir)
            expected_population_keys = _compute_snapshot_eligible_keys(
                conn,
                ir,
                schema,
                mappings=map_out.mappings,
                allowed_tables=allowed_tables,
            )

            sm = SchemaMapping(
                dataset_snapshot_id=state["dataset_snapshot_id"],
                workspace_id=state["workspace_id"],
                schema_fingerprint=map_out.schema_fingerprint,
                mappings=map_out.mappings,
            )
            db.add(sm)
            db.flush()

            plan = designer.design_plan(
                ir, map_out.mappings, history_complete=ctrl_history_complete
            )
            plan_val = gateway.invoke(
                _gw_ctx("assay-test-designer"),
                "validate_test_plan",
                plan_obj=plan,
                schema_obj=schema,
            )
            if not plan_val.valid:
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

            fixture_fn = _build_fixture_check_fn(schema, allowed_tables)
            exec_out = execute_control_with_repair(
                ir=ir,
                plan=plan,
                schema=schema,
                execute_fn=lambda q: gateway.invoke(_gw_ctx("assay-query-repair"), "run_sql", q=q),
                budget=budget,
                dialect="duckdb",
                provider=provider,
                history_complete=ctrl_history_complete,
                fixture_check_fn=fixture_fn,
                mappings=map_out.mappings,
                allowed_tables=allowed_tables,
                expected_eligible_count=len(expected_population_keys),
                expected_population_keys=expected_population_keys,
            )
            all_model_calls.extend(exec_out.model_calls)
            all_attempts: list[AttemptRecord] = list(exec_out.attempts)
            verify_summary: ControlVerificationSummary | None = None
            round1_summary: ControlVerificationSummary | None = None
            round1_sql_hash: str | None = (
                exec_out.attempts[-1].sql_hash if exec_out.attempts else None
            )
            disagreement_notes_round1: list[str] = []
            replanned = False

            if exec_out.succeeded and exec_out.result is not None:
                init_fail_ids = [
                    str(r["entity_id"])
                    for r in exec_out.result.rows
                    if str(r["test_status"]) == ClassificationStatus.FAIL.value
                ]
                init_prov = collect_entity_provenance(
                    conn,
                    ir,
                    init_fail_ids,
                    mappings=map_out.mappings,
                    allowed_tables=allowed_tables,
                )
                init_ev_sets = {k: set(v) for k, v in init_prov.items()}
                verify_summary = verifier.verify_control(
                    ir=ir,
                    schema=schema,
                    executor_rows=exec_out.result.rows,
                    execute_fn=lambda q: gateway.invoke(_gw_ctx("assay-verifier"), "run_sql", q=q),
                    dialect="duckdb",
                    history_complete=ctrl_history_complete,
                    mappings=map_out.mappings,
                    allowed_tables=allowed_tables,
                    executor_evidence=init_ev_sets,
                    verifier_evidence=init_ev_sets,
                )
                all_model_calls.extend(verify_summary.model_calls)
                if (
                    (verify_summary.disputed > 0 or verify_summary.rejected > 0)
                    and provider is not None
                    and provider._transport is not None
                    and budget.profile.max_verification_attempts > 1
                ):
                    round1_summary = verify_summary
                    disagreement_notes_round1 = [
                        v.disagreement_note
                        for v in verify_summary.verifications
                        if v.disagreement_note
                    ]
                    prior_note = (
                        f"Verifier disagreement: {'; '.join(disagreement_notes_round1[:5])}"
                    )
                    replan_q, replan_mcall, _, replan_rat = _llm_generate_or_repair_with_rationale(
                        plan=plan,
                        schema=schema,
                        prior_error=prior_note,
                        provider=provider,
                        budget=budget,
                    )
                    if replan_mcall is not None:
                        all_model_calls.append(replan_mcall)
                    if replan_q is not None:
                        replan_out = execute_control_with_repair(
                            ir=ir,
                            plan=plan,
                            schema=schema,
                            execute_fn=lambda q: gateway.invoke(
                                _gw_ctx("assay-query-repair"), "run_sql", q=q
                            ),
                            budget=budget,
                            dialect="duckdb",
                            provider=provider,
                            history_complete=ctrl_history_complete,
                            fixture_check_fn=fixture_fn,
                            override_initial_query=replan_q,
                            mappings=map_out.mappings,
                            allowed_tables=allowed_tables,
                            expected_eligible_count=len(expected_population_keys),
                            expected_population_keys=expected_population_keys,
                        )
                        all_model_calls.extend(replan_out.model_calls)
                        offset_num = len(all_attempts)
                        for att in replan_out.attempts:
                            all_attempts.append(
                                AttemptRecord(
                                    attempt_number=offset_num + att.attempt_number,
                                    sql_hash=att.sql_hash,
                                    error_code=att.error_code,
                                    error_detail=att.error_detail,
                                    repair_rationale=att.repair_rationale
                                    or replan_rat
                                    or "Verifier disagreement replan",
                                    succeeded=att.succeeded,
                                    duration_ms=att.duration_ms,
                                )
                            )
                        replan_res = replan_out.result
                        if replan_out.succeeded and replan_res is not None:
                            exec_out = replan_out
                            r2_fail_ids = [
                                str(r["entity_id"])
                                for r in replan_res.rows
                                if str(r["test_status"]) == ClassificationStatus.FAIL.value
                            ]
                            r2_prov = collect_entity_provenance(
                                conn,
                                ir,
                                r2_fail_ids,
                                mappings=map_out.mappings,
                                allowed_tables=allowed_tables,
                            )
                            r2_ev_sets = {k: set(v) for k, v in r2_prov.items()}
                            verify_summary = verifier.verify_control(
                                ir=ir,
                                schema=schema,
                                executor_rows=replan_res.rows,
                                execute_fn=lambda q: gateway.invoke(
                                    _gw_ctx("assay-verifier"), "run_sql", q=q
                                ),
                                dialect="duckdb",
                                history_complete=ctrl_history_complete,
                                mappings=map_out.mappings,
                                allowed_tables=allowed_tables,
                                executor_evidence=r2_ev_sets,
                                verifier_evidence=r2_ev_sets,
                            )
                            all_model_calls.extend(verify_summary.model_calls)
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
            disputed_or_ver_ids = (
                [v.entity_id for v in verify_summary.verifications] if verify_summary else []
            )
            all_prov_ids = sorted(set(fail_ids) | set(disputed_or_ver_ids))
            provenance_by_entity = collect_entity_provenance(
                conn,
                ir,
                all_prov_ids,
                mappings=map_out.mappings,
                allowed_tables=allowed_tables,
            )
            fail_contexts = _build_fail_contexts(
                conn,
                ir.population.entity,
                fail_ids,
                mappings=map_out.mappings,
                allowed_tables=allowed_tables,
                control_id=ir.control_id,
                schema_tables=set(schema.tables),
                get_records_fn=lambda **kw: gateway.invoke(
                    _gw_ctx("assay-verifier"), "get_records", **kw
                ),
            )
        finally:
            conn.close()

        _persist_model_calls(db, run_obj.id, all_model_calls)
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
                    repair_rationale=att.repair_rationale,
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
            run_obj.budget_used = budget.to_dict()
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
                    "round1_sql_hash": round1_sql_hash,
                    "round1_disputed": round1_summary.disputed if round1_summary else 0,
                    "round1_rejected": round1_summary.rejected if round1_summary else 0,
                    "round2_sql_hash": all_attempts[-1].sql_hash if all_attempts else None,
                    "prior_disagreements": disagreement_notes_round1[:5],
                },
            )

        pv_obj = db.get(PolicyVersion, state["policy_version_id"])
        policy_hash = pv_obj.sha256 if pv_obj is not None else "unknown"
        pv_version = pv_obj.version if pv_obj is not None else 1
        query_hash = all_attempts[-1].sql_hash if all_attempts else "unknown"
        ver_by_entity: dict[str, EntityVerification] = (
            {v.entity_id: v for v in verify_summary.verifications} if verify_summary else {}
        )
        replan_meta: dict[str, Any] | None = (
            {
                "round1_sql_hash": round1_sql_hash,
                "round1_disputed": round1_summary.disputed if round1_summary else 0,
                "round1_rejected": round1_summary.rejected if round1_summary else 0,
                "round1_notes": disagreement_notes_round1[:5],
                "round2_sql_hash": query_hash,
            }
            if replanned
            else None
        )
        counts_summary = dict(exec_out.reconciliation.counts)
        seen_exec_ids: set[str] = set()

        def _persist_finding_and_evidence(
            eid_arg: str,
            status_arg: str,
            details_arg: dict[str, Any],
            ev_ver_arg: EntityVerification | None,
        ) -> None:
            v_status = (
                ev_ver_arg.verification_status
                if ev_ver_arg is not None
                else VerificationStatus.NOT_VERIFIED
            )
            lifecycle = (
                FindingLifecycleStatus.UNCERTAIN
                if v_status in {VerificationStatus.UNCERTAIN, VerificationStatus.DISPUTED}
                else FindingLifecycleStatus.AWAITING_REVIEW
            )
            notes = ev_ver_arg.disagreement_note if ev_ver_arg else None
            if replan_meta is not None and disagreement_notes_round1:
                notes = (
                    f"{notes} | R1: {disagreement_notes_round1[0]}"
                    if notes
                    else f"R1: {disagreement_notes_round1[0]}"
                )
            finding = Finding(
                audit_run_id=run_obj.id,
                control_run_id=cr.id,
                workspace_id=run_obj.workspace_id,
                entity_type=ir.population.entity,
                entity_ids=[eid_arg],
                lifecycle_status=lifecycle.value,
                summary=f"Control {ctrl_id} exception on {eid_arg}",
            )
            db.add(finding)
            db.flush()
            _ensure_gate(
                db,
                audit_run_id=run_obj.id,
                workspace_id=run_obj.workspace_id,
                gate_code=(
                    "H6"
                    if v_status in {VerificationStatus.DISPUTED, VerificationStatus.UNCERTAIN}
                    else "H5"
                ),
                target_type="finding",
                target_id=finding.id,
                status="PENDING",
                required=True,
            )
            db.add(
                VerificationResult(
                    finding_id=finding.id,
                    status=v_status.value,
                    sampled=ev_ver_arg.sampled if ev_ver_arg else False,
                    disagreement_notes=notes,
                )
            )
            obs_payload: dict[str, Any] = dict(details_arg)
            if replan_meta is not None:
                obs_payload["replan_comparison"] = replan_meta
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
                entity_id=eid_arg,
                observed=obs_payload,
                expected={"requirement": ir.requirement.model_dump(mode="json")},
                source_record_ids=provenance_by_entity.get(eid_arg, [eid_arg]),
                classification=status_arg,
                verification_status=v_status.value,
            )

        for idx, r in enumerate(exec_out.result.rows, start=1):
            eid = str(r["entity_id"])
            seen_exec_ids.add(eid)
            status_val = str(r["test_status"])
            details = {k: str(v) for k, v in r.items() if k not in {"entity_id", "test_status"}}

            if status_val == ClassificationStatus.FAIL.value:
                ent_ctx = fail_contexts.get(eid, {"entity_id": eid})
                if idx == 1 or eid == fail_ids[0]:
                    lesson_res = gateway.invoke(
                        _gw_ctx("assay-verifier"),
                        "search_lessons",
                        workspace_id=run_obj.workspace_id,
                        control_id=[ctrl_id, ir.control_id],
                        policy_version=pv_version,
                        entity_context=ent_ctx,
                    )
                else:
                    lesson_res = retrieve_applicable_lessons(
                        db,
                        workspace_id=run_obj.workspace_id,
                        control_id=[ctrl_id, ir.control_id],
                        policy_version=pv_version,
                        entity_context=ent_ctx,
                    )
                if lesson_res.applicable_lessons:
                    status_val = ClassificationStatus.EXEMPT.value
                    applied_ids = [ls.id for ls in lesson_res.applicable_lessons]
                    details["original_classification"] = ClassificationStatus.FAIL.value
                    details["applied_lesson_ids"] = ",".join(applied_ids)
                    details["exemption_evidence_ids"] = ",".join(
                        str(x) for x in ent_ctx.get("supporting_evidence_ids", [])
                    )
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
            if idx % 2000 == 0:
                db.flush()
            ev_ver = ver_by_entity.get(eid)
            is_disputed_fn = (
                ev_ver is not None and ev_ver.verification_status == VerificationStatus.DISPUTED
            )
            if status_val == ClassificationStatus.FAIL.value or is_disputed_fn:
                _persist_finding_and_evidence(eid, status_val, details, ev_ver)

        # Persist verifier-only entities missed by executor SQL
        for v_eid, ev_ver in ver_by_entity.items():
            if v_eid in seen_exec_ids:
                continue
            v_details = {
                "verifier_only": "true",
                "verifier_status": ev_ver.verifier_status,
            }
            db.add(
                Classification(
                    control_run_id=cr.id,
                    entity_type=ir.population.entity,
                    entity_key=v_eid,
                    status=ClassificationStatus.NOT_TESTED.value,
                    details=v_details,
                )
            )
            counts_summary[ClassificationStatus.NOT_TESTED.value] = (
                counts_summary.get(ClassificationStatus.NOT_TESTED.value, 0) + 1
            )
            _persist_finding_and_evidence(
                v_eid, ClassificationStatus.NOT_TESTED.value, v_details, ev_ver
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
        run_obj.budget_used = budget.to_dict()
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

        pending_gates = (
            db.execute(
                select(CheckpointGate).where(
                    CheckpointGate.audit_run_id == run_obj.id,
                    CheckpointGate.required.is_(True),
                    CheckpointGate.status.in_(["PENDING", "ESCALATED"]),
                )
            )
            .scalars()
            .all()
        )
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
        elif pending_gates:
            final_status = RunStatus.REVIEWING.value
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
                "pending_gates": len(pending_gates),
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

    checkpointer = SqlAlchemyCheckpointSaver(db)
    graph = builder.compile(checkpointer=checkpointer)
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
    result = cast(
        AuditState,
        graph.invoke(
            initial_state,
            config={"configurable": {"thread_id": audit_run.id}},
            durability="sync",
        ),
    )
    checkpointer.sync_to_session(db)
    return result
