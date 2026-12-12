"""Deterministic validation checkpoints C1-C7 for ControlIR before compilation."""

from dataclasses import dataclass, field

from backend.app.compiler.control_ir import ControlIR
from backend.app.schemas.enums import ControlStatus

_VAGUE_TOKENS = frozenset(
    {"significant", "timely", "appropriate", "reasonable", "adequate", "promptly"}
)


@dataclass
class ValidationReport:
    valid: bool
    passed_gates: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def validate_control_ir(
    ir: ControlIR,
    source_document_text: str | None = None,
    allowed_schema: dict[str, set[str]] | None = None,
) -> ValidationReport:
    """Run checkpoints C1-C7 on a ControlIR instance."""
    passed: list[str] = []
    errors: list[str] = []

    # C1: Source fidelity
    if not ir.source.clause.strip() or not ir.source.section.strip():
        errors.append("C1: Missing source clause or section.")
    elif source_document_text is not None and ir.source.clause not in source_document_text:
        errors.append("C1: Exact source clause quote not found in document.")
    else:
        passed.append("C1")

    # C2: Semantic completeness
    if not ir.objective.strip() or not ir.population.entity or not ir.time_basis:
        errors.append("C2: Missing objective, population entity, or time basis.")
    else:
        passed.append("C2")

    # C3: Type correctness
    type_ok = True
    for pred in ir.applicability.predicates:
        if "amount" in pred.field and isinstance(pred.value, (int, float)) and not pred.currency:
            errors.append(f"C3: Monetary predicate on {pred.field} requires currency.")
            type_ok = False
    if type_ok:
        passed.append("C3")

    # C4: Ambiguity check
    if ir.status == ControlStatus.AMBIGUOUS:
        errors.append("C4: Control is marked AMBIGUOUS and awaits human clarification.")
    else:
        clause_words = set(ir.source.clause.lower().split())
        if (clause_words & _VAGUE_TOKENS) and not ir.interpretation_id:
            errors.append("C4: Unresolved ambiguous terminology requires interpretation_id.")
        else:
            passed.append("C4")

    # C5: Expressibility
    if ir.status == ControlStatus.UNSUPPORTED_CONTROL:
        errors.append("C5: Control marked UNSUPPORTED_CONTROL.")
    else:
        passed.append("C5")

    # C6: Schema compatibility
    if allowed_schema is not None:
        entity_cols = allowed_schema.get(ir.population.entity)
        if not entity_cols or ir.population.primary_key not in entity_cols:
            errors.append(
                f"C6: {ir.population.entity}.{ir.population.primary_key} missing in schema."
            )
        else:
            passed.append("C6")
    else:
        passed.append("C6")

    # C7: Executability
    if not errors:
        passed.append("C7")

    return ValidationReport(valid=len(errors) == 0, passed_gates=passed, errors=errors)
