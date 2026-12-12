"""Execution budget profiles and hard operational ceilings."""

from decimal import Decimal

from pydantic import BaseModel, Field


class BudgetProfile(BaseModel):
    """Hard limits applied to each audit run to prevent unbounded loops or cost spikes."""

    name: str
    max_run_cost_inr: Decimal = Decimal("200.00")
    max_repair_attempts_per_control: int = Field(default=3, ge=1, le=10)
    max_verification_attempts: int = Field(default=2, ge=1, le=5)
    max_clarification_rounds: int = Field(default=3, ge=1, le=10)
    max_query_runtime_seconds: int = Field(default=30, ge=1, le=120)
    max_concurrent_controls: int = Field(default=2, ge=1, le=8)
    max_model_calls: int = Field(default=100, ge=1, le=1000)
    max_result_detail_rows: int = Field(default=5000, ge=100, le=50000)


BUDGET_PROFILES: dict[str, BudgetProfile] = {
    "DEMO": BudgetProfile(
        name="DEMO",
        max_run_cost_inr=Decimal("50.00"),
        max_model_calls=40,
        max_query_runtime_seconds=15,
    ),
    "STANDARD": BudgetProfile(name="STANDARD"),
}
