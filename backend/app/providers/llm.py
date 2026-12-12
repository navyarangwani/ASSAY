"""Model provider adapter with tiered routing, structured output parsing, and cost tracking."""

import json
import time
from collections.abc import Callable
from dataclasses import dataclass
from decimal import Decimal
from enum import StrEnum
from typing import TypeVar

from pydantic import BaseModel, ValidationError

T = TypeVar("T", bound=BaseModel)


class ModelTier(StrEnum):
    EXTRACTION = "extraction"
    AMBIGUITY = "ambiguity"
    PLANNING = "planning"
    REPAIR = "repair"
    VERIFIER = "verifier"
    NARRATION = "narration"


DEFAULT_TIER_MODELS: dict[ModelTier, tuple[str, Decimal]] = {
    ModelTier.EXTRACTION: ("fast-structured-model", Decimal("0.05")),
    ModelTier.AMBIGUITY: ("intermediate-reasoning-model", Decimal("0.15")),
    ModelTier.PLANNING: ("strong-reasoning-model", Decimal("0.40")),
    ModelTier.REPAIR: ("strong-repair-model", Decimal("0.35")),
    ModelTier.VERIFIER: ("independent-verifier-model", Decimal("0.50")),
    ModelTier.NARRATION: ("low-cost-narration-model", Decimal("0.02")),
}


@dataclass(frozen=True)
class ModelCallRecord:
    agent_id: str
    model_id: str
    prompt_version: str
    input_tokens: int
    output_tokens: int
    cost_inr: Decimal
    duration_ms: int
    retries: int


TransportFn = Callable[[str, str, str], tuple[str, int, int]]


class ModelProviderAdapter:
    """Routes structured reasoning calls across model tiers with bounded JSON validation retries."""

    def __init__(self, transport: TransportFn | None = None) -> None:
        self._transport = transport

    def generate_structured(
        self,
        *,
        tier: ModelTier,
        agent_id: str,
        prompt_version: str,
        system_prompt: str,
        user_payload: str,
        response_model: type[T],
        max_retries: int = 2,
    ) -> tuple[T, ModelCallRecord]:
        """Invoke configured model transport and validate output against a Pydantic schema."""
        if self._transport is None:
            raise RuntimeError(
                f"No live LLM transport configured for tier={tier.value}; pass transport or mock."
            )

        model_id, unit_cost = DEFAULT_TIER_MODELS[tier]
        last_error = ""
        total_in = 0
        total_out = 0
        t0 = time.perf_counter()

        for attempt in range(max_retries + 1):
            payload = (
                user_payload if attempt == 0 else f"{user_payload}\nFix JSON error: {last_error}"
            )
            raw_text, in_tok, out_tok = self._transport(model_id, system_prompt, payload)
            total_in += in_tok
            total_out += out_tok
            try:
                parsed = response_model.model_validate(json.loads(raw_text))
                record = ModelCallRecord(
                    agent_id=agent_id,
                    model_id=model_id,
                    prompt_version=prompt_version,
                    input_tokens=total_in,
                    output_tokens=total_out,
                    cost_inr=unit_cost * Decimal(attempt + 1),
                    duration_ms=int((time.perf_counter() - t0) * 1000),
                    retries=attempt,
                )
                return parsed, record
            except (json.JSONDecodeError, ValidationError) as exc:
                last_error = str(exc)

        raise ValueError(
            f"Structured output validation failed after {max_retries + 1} attempts: {last_error}"
        )
