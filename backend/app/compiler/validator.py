"""Deterministic validation checkpoints C1-C7 for ControlIR before compilation."""

from dataclasses import dataclass, field

from backend.app.compiler.control_ir import ControlIR
from backend.app.compiler.sql_compiler import compile_control_ir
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
    *,
    strict_execution: bool = False,
    mappings: dict[str, str] | None = None,
    allowed_tables: frozenset[str] | None = None,
) -> ValidationReport:
    """Run checkpoints C1-C7 on a ControlIR instance, failing closed when strict."""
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

    # C3: Type and currency correctness
    type_ok = True
    seen_currencies: set[str] = set()
    for pred in ir.applicability.predicates:
        if "amount" in pred.field and isinstance(pred.value, (int, float)) and not pred.currency:
            errors.append(f"C3: Monetary predicate on {pred.field} requires currency.")
            type_ok = False
        if pred.currency:
            seen_currencies.add(pred.currency.upper())
    if len(seen_currencies) > 1:
        errors.append(f"C3: Conflicting currencies across predicates: {sorted(seen_currencies)}.")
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
    schema_ok = True
    if allowed_schema is None:
        if strict_execution:
            errors.append("C6: Strict execution validation requires verified allowed_schema.")
            schema_ok = False
        else:
            passed.append("C6")
    else:
        mapped_tbl = (
            mappings.get(ir.population.entity, ir.population.entity)
            if mappings
            else ir.population.entity
        )
        mapped_pk = (
            mappings.get(
                f"{ir.population.entity}.{ir.population.primary_key}", ir.population.primary_key
            ).split(".")[-1]
            if mappings
            else ir.population.primary_key
        )
        entity_cols = allowed_schema.get(mapped_tbl) or allowed_schema.get(ir.population.entity)
        if not entity_cols or mapped_pk not in entity_cols:
            errors.append(f"C6: {mapped_tbl}.{mapped_pk} missing in schema.")
            schema_ok = False
        elif strict_execution:
            for pred in ir.applicability.predicates:
                col = (
                    mappings.get(pred.field, pred.field.split(".")[-1]).split(".")[-1]
                    if mappings
                    else pred.field.split(".")[-1]
                )
                if col not in entity_cols:
                    errors.append(f"C6: Predicate field {pred.field!r} missing in schema.")
                    schema_ok = False
            if ir.requirement.relationship:
                rel_tbl = (
                    mappings.get(ir.requirement.relationship, ir.requirement.relationship)
                    if mappings
                    else ir.requirement.relationship
                )
                if rel_tbl not in allowed_schema:
                    errors.append(f"C6: Relationship table {rel_tbl!r} missing in schema.")
                    schema_ok = False
        if schema_ok:
            passed.append("C6")

    # C7: Executability (when strict, confirm compiler accepts IR grammar & passes AST guard)
    if errors:
        return ValidationReport(valid=False, passed_gates=passed, errors=errors)

    if strict_execution:
        try:
            compile_control_ir(ir, mappings=mappings, allowed_tables=allowed_tables)
        except ValueError as exc:
            errors.append(f"C7: ControlIR unsupported for deterministic compilation: {exc}")
            return ValidationReport(valid=False, passed_gates=passed, errors=errors)

    passed.append("C7")
    return ValidationReport(valid=True, passed_gates=passed, errors=errors)
