"""Agent 1: Policy Interpreter — extracts atomic, source-grounded ControlIR definitions."""

import json
import re
from dataclasses import dataclass, field

from pydantic import BaseModel, Field

from backend.app.compiler.control_ir import (
    ApplicabilitySpec,
    ControlIR,
    ControlRequirement,
    PopulationSpec,
    Predicate,
    SourceRef,
)
from backend.app.compiler.validator import validate_control_ir
from backend.app.prompts.registry import PROMPT_REGISTRY
from backend.app.providers.llm import ModelCallRecord, ModelProviderAdapter, ModelTier
from backend.app.schemas.enums import ClauseCategory, ControlStatus
from backend.app.services.ingestion import ChunkedClause


class ExtractedControlsEnvelope(BaseModel):
    controls: list[ControlIR] = Field(default_factory=list)


@dataclass
class ExtractionOutcome:
    accepted: list[ControlIR] = field(default_factory=list)
    rejected: list[dict[str, str]] = field(default_factory=list)
    omitted_clauses: list[dict[str, str]] = field(default_factory=list)
    model_calls: list[ModelCallRecord] = field(default_factory=list)


class PolicyInterpreterAgent:
    """Extracts atomic controls with exact quote checks and deterministic fallback splitting."""

    def __init__(self, provider: ModelProviderAdapter | None = None) -> None:
        self._provider = provider

    def interpret_clauses(
        self,
        *,
        policy_id: str,
        policy_version: int,
        clauses: list[ChunkedClause],
    ) -> ExtractionOutcome:
        outcome = ExtractionOutcome()
        spec = PROMPT_REGISTRY["policy_interpreter"]
        ctrl_seq = 1

        for clause in clauses:
            if clause.category not in {ClauseCategory.TESTABLE_CONTROL, ClauseCategory.AMBIGUOUS}:
                outcome.omitted_clauses.append(
                    {
                        "section": clause.section,
                        "category": clause.category.value,
                        "text": clause.raw_text,
                    }
                )
                continue

            if self._provider is not None and self._provider._transport is not None:
                payload = json.dumps(
                    {
                        "policy_id": policy_id,
                        "policy_version": policy_version,
                        "page": clause.page_number,
                        "section": clause.section,
                        "clause_text": clause.raw_text,
                    }
                )
                try:
                    env, call = self._provider.generate_structured(
                        tier=ModelTier.EXTRACTION,
                        agent_id=spec.agent_id,
                        prompt_version=spec.version,
                        system_prompt=spec.system_template,
                        user_payload=payload,
                        response_model=ExtractedControlsEnvelope,
                    )
                    outcome.model_calls.append(call)
                    candidates = env.controls
                except ValueError as exc:
                    outcome.rejected.append({"section": clause.section, "error": str(exc)})
                    continue
            else:
                candidates = self._deterministic_extract(
                    policy_id, policy_version, clause, ctrl_seq
                )

            for ir in candidates:
                report = validate_control_ir(ir, source_document_text=clause.raw_text)
                blocking_errors = [
                    e
                    for e in report.errors
                    if not (
                        (e.startswith("C4:") and ir.status == ControlStatus.AMBIGUOUS)
                        or (e.startswith("C5:") and ir.status == ControlStatus.UNSUPPORTED_CONTROL)
                    )
                ]
                if blocking_errors:
                    outcome.rejected.append(
                        {"control_id": ir.control_id, "error": "; ".join(blocking_errors)}
                    )
                    continue
                outcome.accepted.append(ir)
                ctrl_seq += 1

        return outcome

    def _deterministic_extract(
        self,
        policy_id: str,
        policy_version: int,
        clause: ChunkedClause,
        start_seq: int,
    ) -> list[ControlIR]:
        """Rule-based extractor used in offline/mockless tests and fallback baselines."""
        low = clause.raw_text.lower()
        source = SourceRef(
            policy_id=policy_id,
            policy_version=policy_version,
            page=clause.page_number,
            section=clause.section,
            clause=clause.raw_text,
            char_start=clause.char_start,
            char_end=clause.char_end,
        )
        extracted: list[ControlIR] = []
        seq = start_seq

        amt_match = re.search(r"inr\s*([\d,]+)", low)
        if ("two" in low or "2" in low) and "approv" in low and amt_match:
            threshold = int(amt_match.group(1).replace(",", ""))
            extracted.append(
                ControlIR(
                    control_id=f"P2P-{seq:03d}",
                    family="threshold",
                    source=source,
                    objective="Ensure dual authorized approval above threshold",
                    population=PopulationSpec(entity="purchase_order", primary_key="po_id"),
                    applicability=ApplicabilitySpec(
                        predicates=[
                            Predicate(
                                field="purchase_order.amount",
                                operator="gt",
                                value=threshold,
                                currency="INR",
                            )
                        ]
                    ),
                    requirement=ControlRequirement(
                        operation="count_distinct",
                        relationship="po_approvals",
                        field="employee_id",
                        operator="gte",
                        value=2,
                    ),
                )
            )
            seq += 1

        if any(w in low for w in ("requester", "requesting")) and (
            "cannot" in low or "not approve" in low or "same" in low
        ):
            extracted.append(
                ControlIR(
                    control_id=f"P2P-{seq:03d}",
                    family="segregation_of_duties",
                    source=source,
                    objective="Prevent purchase order self-approval",
                    population=PopulationSpec(entity="purchase_order", primary_key="po_id"),
                    requirement=ControlRequirement(
                        operation="not_exists", relationship="po_approvals"
                    ),
                )
            )
            seq += 1

        if "before" in low and "issu" in low and "approv" in low and not amt_match:
            extracted.append(
                ControlIR(
                    control_id=f"P2P-{seq:03d}",
                    family="temporal_ordering",
                    source=source,
                    objective="Ensure PO approvals occur before issuance",
                    population=PopulationSpec(entity="purchase_order", primary_key="po_id"),
                    requirement=ControlRequirement(operation="before", relationship="po_approvals"),
                )
            )
            seq += 1

        if "payment" in low and "receipt" in low:
            extracted.append(
                ControlIR(
                    control_id=f"P2P-{seq:03d}",
                    family="temporal_ordering",
                    source=source,
                    objective="Ensure goods receipt precedes payment allocation",
                    population=PopulationSpec(
                        entity="payment_allocation", primary_key="allocation_id"
                    ),
                    requirement=ControlRequirement(
                        operation="after", relationship="goods_receipts"
                    ),
                )
            )
            seq += 1

        if not extracted:
            status = (
                ControlStatus.AMBIGUOUS
                if clause.category == ClauseCategory.AMBIGUOUS
                else ControlStatus.UNSUPPORTED_CONTROL
            )
            extracted.append(
                ControlIR(
                    control_id=f"P2P-{seq:03d}",
                    family="threshold",
                    source=source,
                    objective="Requires clarification or unsupported mapping",
                    population=PopulationSpec(entity="purchase_order", primary_key="po_id"),
                    requirement=ControlRequirement(operation="exists", relationship="po_approvals"),
                    status=status,
                )
            )

        return extracted
