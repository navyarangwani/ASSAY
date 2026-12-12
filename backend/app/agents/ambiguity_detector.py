"""Agent 2: Ambiguity Detector and Human Clarification Resolution (Checkpoint H1)."""

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, Field, ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.compiler.control_ir import ControlIR
from backend.app.compiler.validator import validate_control_ir
from backend.app.config.permissions import has_permission
from backend.app.models.app_models import CheckpointGate, Control, ControlVersion, Interpretation
from backend.app.schemas.enums import AmbiguityType, ControlStatus, Role

_AMBIGUITY_KEYWORDS: dict[AmbiguityType, tuple[str, ...]] = {
    AmbiguityType.THRESHOLD: ("significant", "material", "large", "substantial"),
    AmbiguityType.TIME: ("timely", "promptly", "reasonable time", "soon"),
    AmbiguityType.AUTHORITY: ("appropriate approval", "senior approval", "proper authority"),
    AmbiguityType.BOUNDARY: ("tolerance", "reasonable tolerance", "approximately"),
}


class ThresholdResolution(BaseModel):
    threshold: float | int = Field(gt=0)
    currency: str = "INR"
    operator: Literal["gt", "gte", "lt", "lte", "eq"] = "gt"
    rationale: str | None = None


class TimeResolution(BaseModel):
    window_days: int | None = Field(default=None, ge=0)
    temporal_relation: Literal["before", "after"] | None = None
    rationale: str | None = None


class AuthorityResolution(BaseModel):
    required_role: str = Field(min_length=1)
    max_amount: float | None = Field(default=None, gt=0)
    rationale: str | None = None


class BoundaryResolution(BaseModel):
    inclusive: bool
    threshold: float | int | None = Field(default=None, gt=0)
    rationale: str | None = None


class ScopeResolution(BaseModel):
    included_categories: list[str] = Field(min_length=1)
    threshold: float | int | None = Field(default=None, gt=0)
    rationale: str | None = None


_RESOLUTION_SCHEMAS: dict[AmbiguityType, type[BaseModel]] = {
    AmbiguityType.THRESHOLD: ThresholdResolution,
    AmbiguityType.TIME: TimeResolution,
    AmbiguityType.AUTHORITY: AuthorityResolution,
    AmbiguityType.BOUNDARY: BoundaryResolution,
    AmbiguityType.SCOPE: ScopeResolution,
}


@dataclass(frozen=True)
class AmbiguityFinding:
    control_id: str
    ambiguity_type: AmbiguityType
    question: str
    source_clause: str


class AmbiguityDetectorAgent:
    """Identifies unspecified semantics and manages H1 human clarification checkpoints."""

    def inspect(self, ir: ControlIR) -> AmbiguityFinding | None:
        """Return an AmbiguityFinding if the control lacks deterministic semantics."""
        clause_low = ir.source.clause.lower()
        for amb_type, cues in _AMBIGUITY_KEYWORDS.items():
            matched = [cue for cue in cues if cue in clause_low]
            if matched and not ir.interpretation_id:
                return AmbiguityFinding(
                    control_id=ir.control_id,
                    ambiguity_type=amb_type,
                    question=(
                        f"What exact operational definition applies to '{matched[0]}' "
                        f"in clause {ir.source.section}?"
                    ),
                    source_clause=ir.source.clause,
                )
        if ir.status == ControlStatus.AMBIGUOUS and not ir.interpretation_id:
            return AmbiguityFinding(
                control_id=ir.control_id,
                ambiguity_type=AmbiguityType.SCOPE,
                question=f"Clarify scope and threshold for ambiguous clause {ir.source.section}.",
                source_clause=ir.source.clause,
            )
        return None

    def create_clarification(
        self,
        db: Session,
        control_version_id: str,
        finding: AmbiguityFinding,
    ) -> Interpretation:
        """Persist a PENDING Interpretation record for Checkpoint H1."""
        interp = Interpretation(
            control_version_id=control_version_id,
            ambiguity_type=finding.ambiguity_type.value,
            question=finding.question,
            resolution=None,
            status="PENDING",
        )
        db.add(interp)
        db.commit()
        db.refresh(interp)
        return interp


def resolve_clarification(
    db: Session,
    *,
    clarification_id: str,
    reviewer_id: str,
    reviewer_role: Role,
    resolution_payload: dict[str, Any],
    workspace_id: str | None = None,
    allowed_schema: dict[str, set[str]] | None = None,
) -> ControlVersion:
    """Validate typed clarification payload, re-validate ControlIR, and bump ControlVersion."""
    if not has_permission(reviewer_role, "clarification:resolve"):
        raise PermissionError(f"Role {reviewer_role.value} cannot resolve clarifications.")

    interp = db.get(Interpretation, clarification_id)
    if interp is None:
        raise ValueError(f"Clarification {clarification_id} not found.")
    if interp.status != "PENDING":
        raise ValueError(f"Clarification {clarification_id} is already {interp.status}.")

    prior_cv = db.get(ControlVersion, interp.control_version_id)
    if prior_cv is None:
        raise ValueError("Parent ControlVersion not found.")
    if workspace_id is not None:
        ctrl = db.get(Control, prior_cv.control_id)
        if ctrl is None or ctrl.workspace_id != workspace_id:
            raise ValueError(f"Clarification {clarification_id} not found.")

    try:
        amb_type = AmbiguityType(interp.ambiguity_type)
    except ValueError:
        amb_type = AmbiguityType.SCOPE

    schema_cls = _RESOLUTION_SCHEMAS.get(amb_type, ScopeResolution)
    try:
        typed_res = schema_cls.model_validate(resolution_payload)
    except ValidationError as exc:
        raise ValueError(
            f"Invalid {amb_type.value} clarification resolution payload: {exc}"
        ) from exc

    updated_ir = dict(prior_cv.ir_payload)
    updated_ir["control_version"] = prior_cv.version + 1
    updated_ir["interpretation_id"] = interp.id
    updated_ir["status"] = ControlStatus.VALIDATED.value

    if isinstance(typed_res, ThresholdResolution):
        app_spec = dict(updated_ir.get("applicability") or {"mode": "all", "predicates": []})
        preds = list(app_spec.get("predicates") or [])
        if preds:
            p0 = dict(preds[0])
            p0["value"] = typed_res.threshold
            p0["operator"] = typed_res.operator
            p0["currency"] = typed_res.currency
            preds[0] = p0
        else:
            entity_name = str((updated_ir.get("population") or {}).get("entity", "purchase_order"))
            preds = [
                {
                    "field": f"{entity_name}.amount",
                    "operator": typed_res.operator,
                    "value": typed_res.threshold,
                    "currency": typed_res.currency,
                }
            ]
        app_spec["predicates"] = preds
        updated_ir["applicability"] = app_spec
    elif isinstance(typed_res, BoundaryResolution):
        app_spec = dict(updated_ir.get("applicability") or {"mode": "all", "predicates": []})
        preds = list(app_spec.get("predicates") or [])
        if preds:
            p0 = dict(preds[0])
            if p0.get("operator") in {"gt", "gte"}:
                p0["operator"] = "gte" if typed_res.inclusive else "gt"
            elif p0.get("operator") in {"lt", "lte"}:
                p0["operator"] = "lte" if typed_res.inclusive else "lt"
            if typed_res.threshold is not None:
                p0["value"] = typed_res.threshold
            preds[0] = p0
            app_spec["predicates"] = preds
            updated_ir["applicability"] = app_spec
    elif isinstance(typed_res, TimeResolution) and typed_res.temporal_relation is not None:
        req = dict(updated_ir.get("requirement") or {})
        req["operation"] = typed_res.temporal_relation
        updated_ir["requirement"] = req

    parsed_ir = ControlIR.model_validate(updated_ir)
    val_report = validate_control_ir(
        parsed_ir,
        allowed_schema=allowed_schema,
        strict_execution=(allowed_schema is not None),
    )
    if not val_report.valid:
        raise ValueError(
            "Resolved ControlIR failed validation gates: " + "; ".join(val_report.errors)
        )

    interp.resolution = typed_res.model_dump(mode="json")
    interp.status = "RESOLVED"
    interp.resolved_by = reviewer_id
    interp.resolved_at = datetime.now(UTC)

    h1_gates = (
        db.execute(
            select(CheckpointGate).where(
                CheckpointGate.gate_code == "H1",
                CheckpointGate.target_id == clarification_id,
            )
        )
        .scalars()
        .all()
    )
    for gate in h1_gates:
        gate.status = "APPROVED"
        gate.resolved_by = reviewer_id
        gate.resolved_at = datetime.now(UTC)

    new_cv = ControlVersion(
        control_id=prior_cv.control_id,
        policy_version_id=prior_cv.policy_version_id,
        version=prior_cv.version + 1,
        ir_payload=parsed_ir.model_dump(mode="json"),
        status=ControlStatus.VALIDATED.value,
    )
    db.add(new_cv)
    db.commit()
    db.refresh(new_cv)
    return new_cv
