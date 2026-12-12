"""Typed Control Intermediate Representation (ControlIR) with strict anti-SQL validation."""

import re
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

from backend.app.schemas.enums import ControlStatus

ComparisonOp = Literal[
    "eq", "ne", "gt", "gte", "lt", "lte", "in", "not_in", "between", "is_null", "is_not_null"
]
AggregationOp = Literal["count", "count_distinct", "sum", "min", "max", "avg"]
RelationshipOp = Literal["exists", "not_exists", "related_records", "group_by"]
TemporalOp = Literal["before", "after", "within_duration", "days_between", "effective_at"]
LogicalOp = Literal["and", "or", "not", "all", "any"]
ControlFamily = Literal[
    "threshold",
    "authorization",
    "segregation_of_duties",
    "temporal_ordering",
    "existence",
    "reconciliation",
    "duplicates",
    "aggregated_limits",
    "relationship_conflict",
    "eligibility_exceptions",
]

_SQL_FRAGMENT_PATTERN = re.compile(
    r"\b(select|insert|update|delete|drop|alter|union|join|where|from|exec)\b|;|--",
    re.IGNORECASE,
)


def _reject_raw_sql(value: str) -> str:
    if _SQL_FRAGMENT_PATTERN.search(value):
        raise ValueError(f"Raw SQL fragments are forbidden inside ControlIR fields: {value!r}")
    return value


class SourceRef(BaseModel):
    policy_id: str
    policy_version: int = Field(ge=1)
    page: int = Field(ge=1)
    section: str
    clause: str
    char_start: int | None = None
    char_end: int | None = None


class PopulationSpec(BaseModel):
    entity: str
    primary_key: str

    @field_validator("entity", "primary_key")
    @classmethod
    def _clean_identifier(cls, val: str) -> str:
        if not re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_]*", val):
            raise ValueError(f"Invalid logical identifier: {val!r}")
        return val


class Predicate(BaseModel):
    field: str
    operator: ComparisonOp | TemporalOp
    value: Any = None
    reference_field: str | None = None
    currency: str | None = None

    @field_validator("field", "reference_field")
    @classmethod
    def _no_sql(cls, val: str | None) -> str | None:
        if val is not None:
            _reject_raw_sql(val)
        return val


class ApplicabilitySpec(BaseModel):
    mode: Literal["all", "any"] = "all"
    predicates: list[Predicate] = Field(default_factory=list)


class ControlRequirement(BaseModel):
    operation: AggregationOp | RelationshipOp | TemporalOp
    relationship: str | None = None
    field: str | None = None
    operator: ComparisonOp | TemporalOp | None = None
    value: Any = None
    reference_field: str | None = None
    filters: list[Predicate] = Field(default_factory=list)

    @field_validator("relationship", "field", "reference_field")
    @classmethod
    def _no_sql(cls, val: str | None) -> str | None:
        if val is not None:
            _reject_raw_sql(val)
        return val


class ExceptionRule(BaseModel):
    exception_type: str
    scope: str
    table: str = "approved_exceptions"


class ControlIR(BaseModel):
    control_id: str
    control_version: int = Field(default=1, ge=1)
    family: ControlFamily
    source: SourceRef
    objective: str
    population: PopulationSpec
    applicability: ApplicabilitySpec = Field(default_factory=ApplicabilitySpec)
    requirement: ControlRequirement
    exceptions: list[ExceptionRule] = Field(default_factory=list)
    time_basis: str = "event_time"
    missing_data_behavior: Literal["UNKNOWN", "FAIL_IF_COMPLETE"] = "UNKNOWN"
    interpretation_id: str | None = None
    status: ControlStatus = ControlStatus.EXTRACTED
