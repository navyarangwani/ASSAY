"""Reservation-based execution budget tracker enforcing run cost and call ceilings."""

from dataclasses import dataclass, field
from decimal import Decimal
from typing import Any

from backend.app.config.budgets import BUDGET_PROFILES, BudgetProfile


class BudgetExhaustedError(RuntimeError):
    """Raised before launching an action when a budget ceiling would be exceeded."""


@dataclass
class BudgetTracker:
    profile: BudgetProfile
    spent_inr: Decimal = Decimal("0.00")
    reserved_inr: Decimal = Decimal("0.00")
    model_calls: int = 0
    reserved_calls: int = 0
    control_repairs: dict[str, int] = field(default_factory=dict)

    @classmethod
    def from_profile_name(cls, name: str) -> "BudgetTracker":
        return cls(profile=BUDGET_PROFILES.get(name, BUDGET_PROFILES["DEMO"]))

    @classmethod
    def from_dict(cls, profile_name: str, data: dict[str, Any] | None) -> "BudgetTracker":
        """Restore persisted BudgetTracker state across worker crashes and restarts."""
        tracker = cls.from_profile_name(profile_name)
        if not data:
            return tracker
        tracker.spent_inr = Decimal(str(data.get("spent_inr", "0.00")))
        tracker.reserved_inr = Decimal("0.00")  # Uncommitted reservations lapse cleanly on crash
        tracker.model_calls = int(data.get("model_calls", 0))
        tracker.reserved_calls = 0
        raw_repairs = data.get("control_repairs")
        if isinstance(raw_repairs, dict):
            tracker.control_repairs = {str(k): int(v) for k, v in raw_repairs.items()}
        return tracker

    def reserve(self, estimated_cost_inr: Decimal, calls: int = 1) -> Decimal:
        """Verify quota, reserve budget before execution, and return reservation amount."""
        if (
            self.spent_inr + self.reserved_inr + estimated_cost_inr
        ) > self.profile.max_run_cost_inr:
            raise BudgetExhaustedError("Run cost budget exhausted before action.")
        if (self.model_calls + self.reserved_calls + calls) > self.profile.max_model_calls:
            raise BudgetExhaustedError("Run model-call budget exhausted before action.")
        self.reserved_inr += estimated_cost_inr
        self.reserved_calls += calls
        return estimated_cost_inr

    def reconcile(
        self, reserved_cost: Decimal, actual_cost: Decimal, actual_calls: int = 1
    ) -> None:
        """Release reservation and commit actual observed cost and call count."""
        self.reserved_inr = max(Decimal("0.00"), self.reserved_inr - reserved_cost)
        self.reserved_calls = max(0, self.reserved_calls - 1)
        self.spent_inr += actual_cost
        self.model_calls += actual_calls

    def release_failed(self, reserved_cost: Decimal, calls: int = 1) -> None:
        """Release unused reservation when an action aborts prior to provider call."""
        self.reserved_inr = max(Decimal("0.00"), self.reserved_inr - reserved_cost)
        self.reserved_calls = max(0, self.reserved_calls - calls)

    def can_repair(self, control_id: str) -> bool:
        return (
            self.control_repairs.get(control_id, 0) < self.profile.max_repair_attempts_per_control
        )

    def record_repair(self, control_id: str) -> None:
        self.control_repairs[control_id] = self.control_repairs.get(control_id, 0) + 1

    def to_dict(self) -> dict[str, Any]:
        return {
            "profile": self.profile.name,
            "spent_inr": str(self.spent_inr),
            "reserved_inr": str(self.reserved_inr),
            "model_calls": self.model_calls,
            "reserved_calls": self.reserved_calls,
            "control_repairs": dict(self.control_repairs),
            "max_run_cost_inr": str(self.profile.max_run_cost_inr),
            "max_model_calls": self.profile.max_model_calls,
        }
