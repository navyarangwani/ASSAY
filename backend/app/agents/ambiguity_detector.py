"""Agent 2: Ambiguity Detector and Human Clarification Resolution (Checkpoint H1)."""

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.orm import Session

from backend.app.compiler.control_ir import ControlIR
from backend.app.config.permissions import has_permission
from backend.app.models.app_models import Control, ControlVersion, Interpretation
from backend.app.schemas.enums import AmbiguityType, ControlStatus, Role

_AMBIGUITY_KEYWORDS: dict[AmbiguityType, tuple[str, ...]] = {
    AmbiguityType.THRESHOLD: ("significant", "material", "large", "substantial"),
    AmbiguityType.TIME: ("timely", "promptly", "reasonable time", "soon"),
    AmbiguityType.AUTHORITY: ("appropriate approval", "senior approval", "proper authority"),
    AmbiguityType.BOUNDARY: ("tolerance", "reasonable tolerance", "approximately"),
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
) -> ControlVersion:
    """Authenticate reviewer, seal immutable Interpretation, and increment control_version."""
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

    interp.resolution = resolution_payload
    interp.status = "RESOLVED"
    interp.resolved_by = reviewer_id
    interp.resolved_at = datetime.now(UTC)

    updated_ir = dict(prior_cv.ir_payload)
    updated_ir["control_version"] = prior_cv.version + 1
    updated_ir["interpretation_id"] = interp.id
    updated_ir["status"] = ControlStatus.VALIDATED.value
    if "threshold" in resolution_payload and updated_ir.get("applicability"):
        preds = updated_ir["applicability"].get("predicates", [])
        if preds:
            preds[0]["value"] = resolution_payload["threshold"]

    new_cv = ControlVersion(
        control_id=prior_cv.control_id,
        policy_version_id=prior_cv.policy_version_id,
        version=prior_cv.version + 1,
        ir_payload=updated_ir,
        status=ControlStatus.VALIDATED.value,
    )
    db.add(new_cv)
    db.commit()
    db.refresh(new_cv)
    return new_cv
