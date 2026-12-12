"""Shared compiled query type independent of any specific compiler implementation."""

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class CompiledQuery:
    control_id: str
    sql: str
    params: dict[str, Any]
    entity_type: str
