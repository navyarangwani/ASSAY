"""Agent 3: Schema Mapper — binds logical ControlIR concepts to physical columns."""

import json
from dataclasses import dataclass, field

from pydantic import BaseModel, Field

from backend.app.compiler.control_ir import ControlIR
from backend.app.prompts.registry import PROMPT_REGISTRY
from backend.app.providers.llm import ModelProviderAdapter, ModelTier
from backend.app.tools.schema_tool import SchemaInspection

_LOGICAL_SYNONYMS: dict[str, tuple[str, ...]] = {
    "purchase_order": ("purchase_orders", "po_header", "orders"),
    "purchase_order.po_id": ("po_id", "order_id"),
    "purchase_order.amount": ("amount", "net_value", "total_amount"),
    "purchase_order.issued_at": ("issued_at", "released_at", "issue_date"),
    "purchase_order.vendor_id": ("vendor_id", "supplier_ref", "supplier_id"),
    "purchase_order.requester_id": ("requester_id", "requested_by"),
    "po_approvals": ("po_approvals", "approval_log", "order_approvals"),
    "payment_allocation": ("payment_allocations", "ap_allocations"),
    "payment_allocation.allocation_id": ("allocation_id", "alloc_id"),
}


class SchemaMappingCandidate(BaseModel):
    logical_to_physical: dict[str, str] = Field(default_factory=dict)
    uncertain_fields: list[str] = Field(default_factory=list)


@dataclass
class MappingOutcome:
    resolved: bool
    schema_fingerprint: str
    mappings: dict[str, str] = field(default_factory=dict)
    uncertain_fields: list[str] = field(default_factory=list)


class SchemaMapperAgent:
    """Resolves logical ControlIR entity/field names onto physical tables/columns."""

    def __init__(self, provider: ModelProviderAdapter | None = None) -> None:
        self._provider = provider

    def map_control(self, ir: ControlIR, schema: SchemaInspection) -> MappingOutcome:
        required_logical = [
            ir.population.entity,
            f"{ir.population.entity}.{ir.population.primary_key}",
        ]
        for pred in ir.applicability.predicates:
            required_logical.append(pred.field)
        if ir.requirement.relationship:
            required_logical.append(ir.requirement.relationship)

        mappings: dict[str, str] = {}
        unresolved: list[str] = []

        # Deterministic synonym resolution first
        entity_table = self._match_table(ir.population.entity, schema)
        if entity_table:
            mappings[ir.population.entity] = entity_table
            table_cols = {c["name"] for c in schema.tables[entity_table].columns}
            for logical in required_logical:
                if "." not in logical:
                    tbl = self._match_table(logical, schema)
                    if tbl:
                        mappings[logical] = tbl
                    else:
                        unresolved.append(logical)
                    continue
                col_match = self._match_column(logical, table_cols)
                if col_match:
                    mappings[logical] = f"{entity_table}.{col_match}"
                else:
                    unresolved.append(logical)
        else:
            unresolved.extend(required_logical)

        # Optional LLM fallback for renamed schemas not covered by deterministic synonyms
        if unresolved and self._provider is not None and self._provider._transport is not None:
            spec = PROMPT_REGISTRY["schema_mapper"]
            payload = json.dumps(
                {
                    "unresolved": unresolved,
                    "schema": {
                        t: [c["name"] for c in info.columns] for t, info in schema.tables.items()
                    },
                }
            )
            try:
                cand, _ = self._provider.generate_structured(
                    tier=ModelTier.PLANNING,
                    agent_id=spec.agent_id,
                    prompt_version=spec.version,
                    system_prompt=spec.system_template,
                    user_payload=payload,
                    response_model=SchemaMappingCandidate,
                )
                for key, target in cand.logical_to_physical.items():
                    if self._verify_physical_target(target, schema):
                        mappings[key] = target
                unresolved = [u for u in unresolved if u not in mappings] + cand.uncertain_fields
            except ValueError:
                pass

        return MappingOutcome(
            resolved=len(unresolved) == 0,
            schema_fingerprint=schema.schema_fingerprint,
            mappings=mappings,
            uncertain_fields=sorted(set(unresolved)),
        )

    def _match_table(self, logical: str, schema: SchemaInspection) -> str | None:
        candidates = _LOGICAL_SYNONYMS.get(logical, (logical, f"{logical}s"))
        for cand in candidates:
            if cand in schema.tables:
                return cand
        return None

    def _match_column(self, logical: str, available_cols: set[str]) -> str | None:
        field_only = logical.split(".")[-1]
        candidates = _LOGICAL_SYNONYMS.get(logical, (field_only,))
        for cand in candidates:
            if cand in available_cols:
                return cand
        return None

    def _verify_physical_target(self, target: str, schema: SchemaInspection) -> bool:
        if "." not in target:
            return target in schema.tables
        tbl, col = target.split(".", 1)
        return tbl in schema.tables and any(c["name"] == col for c in schema.tables[tbl].columns)
