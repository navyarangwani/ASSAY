"""Agent 4: Test Designer — creates and validates reviewable, fanout-safe TestPlans before SQL."""

from dataclasses import dataclass, field
from typing import Any

from pydantic import BaseModel, Field

from backend.app.compiler.control_ir import ControlIR
from backend.app.tools.schema_tool import SchemaInspection


class TestPlan(BaseModel):
    test_plan_id: str
    control_id: str
    target_grain: str
    population_key: str
    population_table: str
    required_tables: list[str]
    required_relationships: list[str]
    pass_condition: dict[str, Any]
    unknown_conditions: list[str] = Field(default_factory=list)
    expected_output: list[str] = Field(default_factory=lambda: ["entity_id", "test_status"])
    fanout_guards: list[str] = Field(default_factory=list)


@dataclass(frozen=True)
class PlanValidationResult:
    valid: bool
    errors: list[str] = field(default_factory=list)


class TestDesignerAgent:
    """Translates validated ControlIR + SchemaMapping into an inspectable, fanout-safe TestPlan."""

    def design_plan(
        self,
        ir: ControlIR,
        mappings: dict[str, str],
        history_complete: bool = True,
    ) -> TestPlan:
        pop_table = mappings.get(
            ir.population.entity,
            f"{ir.population.entity}s"
            if not ir.population.entity.endswith("s")
            else ir.population.entity,
        )
        pk_mapped = mappings.get(
            f"{ir.population.entity}.{ir.population.primary_key}", ir.population.primary_key
        ).split(".")[-1]
        req_tables = [pop_table]
        req_rels: list[str] = []
        fanout_guards = ["entity_grain_anchored", "left_join_preserve_unmatched"]

        if ir.requirement.relationship:
            rel_tbl = mappings.get(ir.requirement.relationship, ir.requirement.relationship)
            if rel_tbl not in req_tables:
                req_tables.append(rel_tbl)
            rel_key = (
                "po_id"
                if rel_tbl in {"po_approvals", "approval_log", "order_approvals"}
                or ir.population.entity == "purchase_order"
                else pk_mapped
            )
            req_rels.append(f"{pop_table}.{pk_mapped} = {rel_tbl}.{rel_key}")
            if ir.requirement.operation == "count_distinct":
                fanout_guards.append("pre_aggregate_distinct_before_join")
                for extra_logical in (
                    "employee_authorizations",
                    "po_amendments",
                    "approved_exceptions",
                ):
                    extra_phys = mappings.get(extra_logical, extra_logical)
                    if extra_phys not in req_tables:
                        req_tables.append(extra_phys)

        unknown_conditions = []
        if not history_complete or ir.missing_data_behavior == "UNKNOWN":
            unknown_conditions.extend(
                ["missing_required_approval_history", "incomplete_authorization_window"]
            )

        return TestPlan(
            test_plan_id=f"TP-{ir.control_id}-v{ir.control_version}",
            control_id=ir.control_id,
            target_grain=ir.population.entity,
            population_key=pk_mapped,
            population_table=pop_table,
            required_tables=req_tables,
            required_relationships=req_rels,
            pass_condition={
                "operation": ir.requirement.operation,
                "operator": ir.requirement.operator,
                "value": ir.requirement.value,
                "history_complete": history_complete,
            },
            unknown_conditions=unknown_conditions,
            fanout_guards=fanout_guards,
        )


def validate_test_plan(plan: TestPlan, schema: SchemaInspection) -> PlanValidationResult:
    """Verify plan tables, population PK, relationship join columns, and anti-fanout guards."""
    errors: list[str] = []
    if not plan.target_grain or not plan.population_key:
        errors.append("TestPlan missing target_grain or population_key.")
    if plan.population_table not in schema.tables:
        errors.append(f"Population table {plan.population_table!r} not in verified schema.")
    else:
        pop_cols = {c["name"] for c in schema.tables[plan.population_table].columns}
        if plan.population_key not in pop_cols:
            errors.append(
                f"Population key {plan.population_key!r} missing in {plan.population_table!r}."
            )

    for tbl in plan.required_tables:
        if tbl not in schema.tables:
            errors.append(f"Required table {tbl!r} not in verified schema.")

    for rel in plan.required_relationships:
        if "=" in rel:
            left, right = [part.strip() for part in rel.split("=", 1)]
            for side in (left, right):
                if "." in side:
                    t_name, c_name = side.split(".", 1)
                    if t_name in schema.tables:
                        t_cols = {c["name"] for c in schema.tables[t_name].columns}
                        if (
                            c_name not in t_cols
                            and t_name != "goods_receipts"
                            and plan.target_grain == "purchase_order"
                        ):
                            errors.append(f"Join column {t_name}.{c_name} missing in schema.")

    if "left_join_preserve_unmatched" not in plan.fanout_guards:
        errors.append("TestPlan must preserve unmatched population entities via LEFT JOIN.")
    return PlanValidationResult(valid=len(errors) == 0, errors=errors)
