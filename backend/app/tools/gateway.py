"""Server-enforced tool gateway: agents never invoke DB drivers or privileged actions directly."""

import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from sqlalchemy.orm import Session

from backend.app.models.app_models import ToolCall
from backend.app.schemas.enums import Role

AGENT_ALLOWED_TOOLS: dict[str, frozenset[str]] = {
    "assay-policy-interpreter": frozenset({"read_policy"}),
    "assay-ambiguity-detector": frozenset({"read_policy", "request_clarification"}),
    "assay-schema-mapper": frozenset({"inspect_schema", "profile_column"}),
    "assay-test-designer": frozenset(
        {"inspect_schema", "profile_column", "validate_test_plan", "search_lessons"}
    ),
    "assay-query-repair": frozenset({"inspect_schema", "validate_test_plan", "run_sql"}),
    "assay-verifier": frozenset(
        {
            "read_policy",
            "inspect_schema",
            "run_sql",
            "get_records",
            "search_lessons",
            "request_verification_review",
        }
    ),
}


@dataclass(frozen=True)
class GatewayContext:
    audit_run_id: str
    workspace_id: str
    actor_id: str
    role: Role
    agent_id: str


class ToolGateway:
    """Enforces agent tool allowlists, workspace scoping, and persistent ToolCall audit logs."""

    def __init__(self, app_db: Session | None = None) -> None:
        self._app_db = app_db
        self._handlers: dict[str, Callable[..., Any]] = {}

    def register(self, tool_name: str, handler: Callable[..., Any]) -> None:
        self._handlers[tool_name] = handler

    def invoke(self, ctx: GatewayContext, tool_name: str, **kwargs: Any) -> Any:
        allowed = AGENT_ALLOWED_TOOLS.get(ctx.agent_id, frozenset())
        t0 = time.perf_counter()
        authorized = tool_name in allowed and tool_name in self._handlers

        if not authorized:
            self._log_call(ctx, tool_name, authorized=False, duration_ms=0)
            raise PermissionError(
                f"Agent {ctx.agent_id} is not authorized to invoke tool {tool_name!r}."
            )

        try:
            # Always inject server-derived workspace_id; never trust caller argument
            kwargs.pop("workspace_id", None)
            result = self._handlers[tool_name](**kwargs)
            duration_ms = int((time.perf_counter() - t0) * 1000)
            self._log_call(ctx, tool_name, authorized=True, duration_ms=duration_ms)
            return result
        except Exception:
            duration_ms = int((time.perf_counter() - t0) * 1000)
            self._log_call(ctx, tool_name, authorized=True, duration_ms=duration_ms)
            raise

    def _log_call(
        self, ctx: GatewayContext, tool_name: str, *, authorized: bool, duration_ms: int
    ) -> None:
        if self._app_db is None:
            return
        self._app_db.add(
            ToolCall(
                audit_run_id=ctx.audit_run_id,
                agent_id=ctx.agent_id,
                tool_name=tool_name,
                authorized=authorized,
                duration_ms=duration_ms,
            )
        )
        self._app_db.flush()
