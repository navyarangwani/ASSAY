"""Agent 5: Two-Stage Blind Adversarial Verifier (independent of executor compiler)."""

import json
import random
from collections.abc import Callable
from dataclasses import dataclass, field

from pydantic import BaseModel

from backend.app.agents.verifier_rules import build_independent_verification_query
from backend.app.compiler.ast_guard import DEFAULT_ALLOWED_TABLES, inspect_sql_ast
from backend.app.compiler.control_ir import ControlIR
from backend.app.compiler.query_types import CompiledQuery
from backend.app.prompts.registry import PROMPT_REGISTRY
from backend.app.providers.llm import ModelCallRecord, ModelProviderAdapter, ModelTier
from backend.app.schemas.enums import ClassificationStatus, VerificationStatus
from backend.app.tools.schema_tool import SchemaInspection
from backend.app.tools.sql_tool import ExecutionResult


class VerifierSQLOutput(BaseModel):
    sql: str
    methodology: str


@dataclass(frozen=True)
class EntityVerification:
    entity_id: str
    executor_status: str
    verifier_status: str
    verification_status: VerificationStatus
    sampled: bool
    disagreement_note: str | None = None
    executor_evidence_ids: list[str] = field(default_factory=list)
    verifier_evidence_ids: list[str] = field(default_factory=list)


@dataclass
class ControlVerificationSummary:
    control_id: str
    sampled: bool
    provenance_mode: str = "unavailable"
    confirmed: int = 0
    rejected: int = 0
    disputed: int = 0
    uncertain: int = 0
    missed_violations_found: int = 0
    verifications: list[EntityVerification] = field(default_factory=list)
    model_calls: list[ModelCallRecord] = field(default_factory=list)


class AdversarialVerifierAgent:
    """Reconstructs control logic blindly using independent provenance before comparing findings."""

    def __init__(
        self,
        provider: ModelProviderAdapter | None = None,
        *,
        allow_rule_verification: bool = True,
    ) -> None:
        self._provider = provider
        self._allow_rule_verification = allow_rule_verification

    def verify_control(
        self,
        *,
        ir: ControlIR,
        schema: SchemaInspection,
        executor_rows: list[dict[str, object]],
        execute_fn: Callable[[CompiledQuery], ExecutionResult],
        dialect: str = "duckdb",
        full_population: bool = True,
        pass_sample_size: int = 25,
        seed: int = 42,
        history_complete: bool = True,
        mappings: dict[str, str] | None = None,
        allowed_tables: frozenset[str] | None = None,
        executor_evidence: dict[str, set[str]] | None = None,
        verifier_evidence: dict[str, set[str]] | None = None,
    ) -> ControlVerificationSummary:
        """Run Stage 1 blind reconstruction and Stage 2 status + evidence comparison."""
        independent_query, model_calls, provenance_mode = self._stage1_blind_reconstruct(
            ir=ir,
            schema=schema,
            dialect=dialect,
            history_complete=history_complete,
            mappings=mappings,
            allowed_tables=allowed_tables,
        )
        summary = ControlVerificationSummary(
            control_id=ir.control_id,
            sampled=not full_population,
            provenance_mode=provenance_mode,
            model_calls=model_calls,
        )

        if independent_query is None:
            for row in executor_rows:
                eid = str(row["entity_id"])
                est = str(row["test_status"])
                if est == ClassificationStatus.FAIL.value:
                    summary.uncertain += 1
                    summary.verifications.append(
                        EntityVerification(
                            entity_id=eid,
                            executor_status=est,
                            verifier_status="NOT_VERIFIED",
                            verification_status=VerificationStatus.NOT_VERIFIED,
                            sampled=not full_population,
                            disagreement_note=(
                                "Independent verifier formulation unavailable; "
                                "emitted NOT_VERIFIED."
                            ),
                        )
                    )
            return summary

        verifier_res = execute_fn(independent_query)
        verifier_map = {str(r["entity_id"]): str(r["test_status"]) for r in verifier_res.rows}
        executor_map = {str(r["entity_id"]): str(r["test_status"]) for r in executor_rows}

        fail_or_unknown = {
            eid
            for eid, st in executor_map.items()
            if st in {ClassificationStatus.FAIL.value, ClassificationStatus.UNKNOWN.value}
        }
        verifier_only = set(verifier_map) - set(executor_map)
        if full_population:
            target_ids = sorted(set(executor_map) | set(verifier_map))
        else:
            pass_ids = sorted(
                eid for eid, st in executor_map.items() if st == ClassificationStatus.PASS.value
            )
            rng = random.Random(seed)
            sampled_pass = set(rng.sample(pass_ids, min(pass_sample_size, len(pass_ids))))
            missed_in_verifier = {
                eid
                for eid, vst in verifier_map.items()
                if vst == ClassificationStatus.FAIL.value and executor_map.get(eid) != vst
            }
            target_ids = sorted(fail_or_unknown | sampled_pass | missed_in_verifier | verifier_only)

        for eid in target_ids:
            ex_st = executor_map.get(eid, ClassificationStatus.NOT_TESTED.value)
            vf_st = verifier_map.get(eid, ClassificationStatus.NOT_TESTED.value)
            ex_ev = sorted(executor_evidence.get(eid, set())) if executor_evidence else []
            vf_ev = sorted(verifier_evidence.get(eid, set())) if verifier_evidence else []

            evidence_mismatch = bool(ex_ev and vf_ev and ex_ev != vf_ev)

            if (
                ex_st == ClassificationStatus.PASS.value
                and vf_st == ClassificationStatus.PASS.value
                and not evidence_mismatch
            ):
                continue

            if ex_st == vf_st and not evidence_mismatch:
                if ex_st == ClassificationStatus.UNKNOWN.value:
                    v_status = VerificationStatus.UNCERTAIN
                    summary.uncertain += 1
                else:
                    v_status = VerificationStatus.CONFIRMED
                    summary.confirmed += 1
                summary.verifications.append(
                    EntityVerification(
                        entity_id=eid,
                        executor_status=ex_st,
                        verifier_status=vf_st,
                        verification_status=v_status,
                        sampled=not full_population,
                        executor_evidence_ids=ex_ev,
                        verifier_evidence_ids=vf_ev,
                    )
                )
                continue

            if ex_st == vf_st and evidence_mismatch:
                summary.disputed += 1
                note = f"Evidence mismatch for {eid}: executor={ex_ev} vs verifier={vf_ev}."
                v_status = VerificationStatus.DISPUTED
            elif ex_st == ClassificationStatus.FAIL.value and vf_st in {
                ClassificationStatus.PASS.value,
                ClassificationStatus.EXEMPT.value,
                ClassificationStatus.NOT_APPLICABLE.value,
            }:
                summary.rejected += 1
                note = f"Verifier classified {vf_st} (contradicts executor FAIL)."
                v_status = VerificationStatus.REJECTED
            elif (
                vf_st == ClassificationStatus.FAIL.value
                and ex_st != ClassificationStatus.FAIL.value
            ):
                summary.missed_violations_found += 1
                summary.disputed += 1
                note = f"Potential false negative: verifier found FAIL vs executor {ex_st}."
                v_status = VerificationStatus.DISPUTED
            else:
                summary.disputed += 1
                note = f"Executor={ex_st} vs Verifier={vf_st}."
                v_status = VerificationStatus.DISPUTED

            summary.verifications.append(
                EntityVerification(
                    entity_id=eid,
                    executor_status=ex_st,
                    verifier_status=vf_st,
                    verification_status=v_status,
                    sampled=not full_population,
                    disagreement_note=note,
                    executor_evidence_ids=ex_ev,
                    verifier_evidence_ids=vf_ev,
                )
            )

        return summary

    def _stage1_blind_reconstruct(
        self,
        *,
        ir: ControlIR,
        schema: SchemaInspection,
        dialect: str,
        history_complete: bool,
        mappings: dict[str, str] | None = None,
        allowed_tables: frozenset[str] | None = None,
    ) -> tuple[CompiledQuery | None, list[ModelCallRecord], str]:
        calls: list[ModelCallRecord] = []
        eff_tables = allowed_tables if allowed_tables is not None else DEFAULT_ALLOWED_TABLES
        if self._provider is not None and self._provider._transport is not None:
            spec = PROMPT_REGISTRY["verifier"]
            blind_payload = json.dumps(
                {
                    "control_ir": ir.model_dump(mode="json"),
                    "allowed_tables": sorted(schema.tables),
                    "mappings": mappings or {},
                }
            )
            try:
                out, call = self._provider.generate_structured(
                    tier=ModelTier.VERIFIER,
                    agent_id=spec.agent_id,
                    prompt_version=spec.version,
                    system_prompt=spec.system_template,
                    user_payload=blind_payload,
                    response_model=VerifierSQLOutput,
                )
                calls.append(call)
                guard = inspect_sql_ast(out.sql, dialect=dialect, allowed_tables=eff_tables)
                if guard.allowed:
                    return (
                        CompiledQuery(ir.control_id, out.sql, {}, ir.population.entity),
                        calls,
                        "llm_blind",
                    )
            except ValueError:
                pass

        if self._allow_rule_verification:
            rule_query = build_independent_verification_query(
                ir,
                dialect=dialect,
                history_complete=history_complete,
                mappings=mappings,
                allowed_tables=eff_tables,
            )
            if rule_query is not None:
                return rule_query, calls, "independent_rules"

        return None, calls, "unavailable"
