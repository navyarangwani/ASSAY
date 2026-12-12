"""Bounded SQL compilation, fallback generation, error classification, and self-repair loop."""

import hashlib
import json
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from decimal import Decimal

from pydantic import BaseModel

from backend.app.agents.test_designer import TestPlan
from backend.app.compiler.ast_guard import DEFAULT_ALLOWED_TABLES, inspect_sql_ast
from backend.app.compiler.control_ir import ControlIR
from backend.app.compiler.sql_compiler import CompiledQuery, compile_control_ir
from backend.app.prompts.registry import PROMPT_REGISTRY
from backend.app.providers.llm import ModelCallRecord, ModelProviderAdapter, ModelTier
from backend.app.schemas.enums import ExecutionErrorCode
from backend.app.services.budget_tracker import BudgetExhaustedError, BudgetTracker
from backend.app.services.reconciliation import ReconciliationReport, reconcile_classifications
from backend.app.tools.schema_tool import SchemaInspection
from backend.app.tools.sql_tool import ExecutionResult


class SQLRepairOutput(BaseModel):
    sql: str
    rationale: str


@dataclass(frozen=True)
class AttemptRecord:
    attempt_number: int
    sql_hash: str
    error_code: ExecutionErrorCode | None
    error_detail: str | None
    repair_rationale: str | None
    succeeded: bool
    duration_ms: int


@dataclass
class ControlExecutionOutcome:
    control_id: str
    succeeded: bool
    result: ExecutionResult | None = None
    reconciliation: ReconciliationReport | None = None
    attempts: list[AttemptRecord] = field(default_factory=list)
    model_calls: list[ModelCallRecord] = field(default_factory=list)
    terminal_error: ExecutionErrorCode | None = None
    terminal_reason: str | None = None


def _hash_sql(sql: str) -> str:
    return hashlib.sha256(sql.strip().encode("utf-8")).hexdigest()


def _classify_db_error(message: str) -> ExecutionErrorCode:
    low = message.lower()
    if "timeout" in low or "canceling statement" in low:
        return ExecutionErrorCode.QUERY_TIMEOUT
    if "column" in low and ("does not exist" in low or "not found" in low):
        return ExecutionErrorCode.UNKNOWN_COLUMN
    if "type" in low or "cast" in low or "conversion" in low:
        return ExecutionErrorCode.TYPE_MISMATCH
    if "permission" in low or "read-only" in low or "denied" in low:
        return ExecutionErrorCode.PERMISSION_DENIED
    return ExecutionErrorCode.SQL_PARSE_ERROR


def execute_control_with_repair(
    *,
    ir: ControlIR,
    plan: TestPlan,
    schema: SchemaInspection,
    execute_fn: Callable[[CompiledQuery], ExecutionResult],
    budget: BudgetTracker,
    dialect: str = "postgres",
    provider: ModelProviderAdapter | None = None,
    history_complete: bool = True,
    fixture_check_fn: Callable[[CompiledQuery], list[str]] | None = None,
    override_initial_query: CompiledQuery | None = None,
    mappings: dict[str, str] | None = None,
    allowed_tables: frozenset[str] | None = None,
    expected_eligible_count: int | None = None,
    expected_population_keys: set[str] | None = None,
) -> ControlExecutionOutcome:
    """Compile/execute a control with AST guards, fixture checks, and bounded self-repair."""
    outcome = ControlExecutionOutcome(control_id=ir.control_id, succeeded=False)
    seen_hashes: set[str] = set()
    max_attempts = budget.profile.max_repair_attempts_per_control + 1
    current_query: CompiledQuery | None = override_initial_query
    last_error = ""
    repair_rationale: str | None = None

    for attempt_idx in range(1, max_attempts + 1):
        t0 = time.perf_counter()
        if current_query is None:
            try:
                current_query = compile_control_ir(
                    ir,
                    dialect=dialect,
                    mappings=mappings,
                    allowed_tables=allowed_tables,
                )
                if "history_complete" in current_query.params:
                    current_query.params["history_complete"] = history_complete
            except ValueError as compile_err:
                if provider is None or provider._transport is None:
                    outcome.terminal_error = ExecutionErrorCode.MODEL_UNAVAILABLE
                    outcome.terminal_reason = str(compile_err)
                    return outcome
                current_query, mcall, err_code, rationale_note = (
                    _llm_generate_or_repair_with_rationale(
                        plan=plan,
                        schema=schema,
                        prior_error=str(compile_err),
                        provider=provider,
                        budget=budget,
                    )
                )
                repair_rationale = rationale_note or "Generated via LLM fallback"
                if mcall:
                    outcome.model_calls.append(mcall)
                if current_query is None:
                    outcome.terminal_error = err_code
                    outcome.terminal_reason = str(compile_err)
                    return outcome

        sql_hash = _hash_sql(current_query.sql)
        if sql_hash in seen_hashes:
            outcome.attempts.append(
                AttemptRecord(
                    attempt_idx,
                    sql_hash,
                    ExecutionErrorCode.COUNT_MISMATCH,
                    "Identical SQL hash repeated; halting repair loop.",
                    repair_rationale,
                    False,
                    int((time.perf_counter() - t0) * 1000),
                )
            )
            outcome.terminal_error = ExecutionErrorCode.COUNT_MISMATCH
            outcome.terminal_reason = "Repeated identical SQL detected."
            return outcome
        seen_hashes.add(sql_hash)

        # 1. SQLGlot AST Security Guard
        guard = inspect_sql_ast(
            current_query.sql,
            dialect=dialect,
            allowed_tables=allowed_tables if allowed_tables is not None else DEFAULT_ALLOWED_TABLES,
        )
        if not guard.allowed:
            err_code = (
                ExecutionErrorCode.PERMISSION_DENIED
                if guard.security_violation
                else ExecutionErrorCode.SQL_PARSE_ERROR
            )
            outcome.attempts.append(
                AttemptRecord(
                    attempt_idx,
                    sql_hash,
                    err_code,
                    guard.error,
                    repair_rationale,
                    False,
                    int((time.perf_counter() - t0) * 1000),
                )
            )
            if guard.security_violation:
                outcome.terminal_error = ExecutionErrorCode.PERMISSION_DENIED
                outcome.terminal_reason = guard.error
                return outcome  # Never repair security denials
            last_error = guard.error or "SQL parse failure"
        else:
            # 2. Optional Semantic Micro-Fixture Pre-flight
            fixture_errors = fixture_check_fn(current_query) if fixture_check_fn else []
            if fixture_errors:
                last_error = "; ".join(fixture_errors)
                outcome.attempts.append(
                    AttemptRecord(
                        attempt_idx,
                        sql_hash,
                        ExecutionErrorCode.COUNT_MISMATCH,
                        last_error,
                        repair_rationale,
                        False,
                        int((time.perf_counter() - t0) * 1000),
                    )
                )
            else:
                # 3. Read-only snapshot execution + count reconciliation
                try:
                    result = execute_fn(current_query)
                    recon = reconcile_classifications(
                        result.rows,
                        total_rows=result.total_rows,
                        truncated=result.truncated,
                        expected_eligible_count=expected_eligible_count,
                        expected_population_keys=expected_population_keys,
                    )
                    if recon.valid:
                        outcome.attempts.append(
                            AttemptRecord(
                                attempt_idx,
                                sql_hash,
                                None,
                                None,
                                repair_rationale,
                                True,
                                int((time.perf_counter() - t0) * 1000),
                            )
                        )
                        outcome.succeeded = True
                        outcome.result = result
                        outcome.reconciliation = recon
                        return outcome
                    last_error = "; ".join(recon.errors)
                    outcome.attempts.append(
                        AttemptRecord(
                            attempt_idx,
                            sql_hash,
                            ExecutionErrorCode.COUNT_MISMATCH,
                            last_error,
                            repair_rationale,
                            False,
                            int((time.perf_counter() - t0) * 1000),
                        )
                    )
                except Exception as db_exc:
                    last_error = str(db_exc)
                    err_code = _classify_db_error(last_error)
                    outcome.attempts.append(
                        AttemptRecord(
                            attempt_idx,
                            sql_hash,
                            err_code,
                            last_error,
                            repair_rationale,
                            False,
                            int((time.perf_counter() - t0) * 1000),
                        )
                    )
                    if err_code == ExecutionErrorCode.PERMISSION_DENIED:
                        outcome.terminal_error = err_code
                        outcome.terminal_reason = last_error
                        return outcome

        # Attempt bounded repair if budget & provider allow
        if not budget.can_repair(ir.control_id) or attempt_idx >= max_attempts:
            break
        if provider is None or provider._transport is None:
            break
        budget.record_repair(ir.control_id)
        repaired, mcall, err_code, rationale_note = _llm_generate_or_repair_with_rationale(
            plan=plan,
            schema=schema,
            prior_error=last_error,
            provider=provider,
            budget=budget,
        )
        if mcall:
            outcome.model_calls.append(mcall)
        if repaired is None:
            outcome.terminal_error = err_code
            outcome.terminal_reason = last_error
            return outcome
        repair_rationale = rationale_note or "Repaired from sanitized diagnostic"
        current_query = repaired

    outcome.terminal_error = outcome.terminal_error or ExecutionErrorCode.COUNT_MISMATCH
    outcome.terminal_reason = (
        outcome.terminal_reason or f"Maximum repair attempts reached: {last_error}"
    )
    return outcome


def _llm_generate_or_repair_with_rationale(
    *,
    plan: TestPlan,
    schema: SchemaInspection,
    prior_error: str,
    provider: ModelProviderAdapter,
    budget: BudgetTracker,
) -> tuple[CompiledQuery | None, ModelCallRecord | None, ExecutionErrorCode | None, str | None]:
    spec = PROMPT_REGISTRY["query_repair"]
    est_cost = Decimal("0.35")
    try:
        reserved = budget.reserve(est_cost, calls=1)
    except BudgetExhaustedError:
        return None, None, ExecutionErrorCode.BUDGET_EXCEEDED, None

    payload = json.dumps(
        {
            "test_plan": plan.model_dump(),
            "allowed_tables": sorted(schema.tables),
            "prior_error": prior_error[:400],
        }
    )
    try:
        out, mcall = provider.generate_structured(
            tier=ModelTier.REPAIR,
            agent_id=spec.agent_id,
            prompt_version=spec.version,
            system_prompt=spec.system_template,
            user_payload=payload,
            response_model=SQLRepairOutput,
        )
        budget.reconcile(reserved, mcall.cost_inr, actual_calls=1)
        return (
            CompiledQuery(plan.control_id, out.sql, {}, plan.target_grain),
            mcall,
            None,
            out.rationale,
        )
    except ValueError:
        budget.reconcile(reserved, est_cost, actual_calls=1)
        return None, None, ExecutionErrorCode.MODEL_UNAVAILABLE, None


def _llm_generate_or_repair_sql(
    *,
    plan: TestPlan,
    schema: SchemaInspection,
    prior_error: str,
    provider: ModelProviderAdapter,
    budget: BudgetTracker,
) -> tuple[CompiledQuery | None, ModelCallRecord | None, ExecutionErrorCode | None]:
    query, mcall, err_code, _ = _llm_generate_or_repair_with_rationale(
        plan=plan,
        schema=schema,
        prior_error=prior_error,
        provider=provider,
        budget=budget,
    )
    return query, mcall, err_code
