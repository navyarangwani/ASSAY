"""Shared FastAPI dependencies for server-derived tenant isolation and RBAC."""

from dataclasses import dataclass
from typing import Annotated

from fastapi import Depends, Header, HTTPException, status
from sqlalchemy.orm import Session

from backend.app.config.permissions import has_permission
from backend.app.db.session import get_app_db
from backend.app.schemas.enums import Role


@dataclass(frozen=True)
class ActorContext:
    workspace_id: str
    user_id: str
    role: Role


def get_actor_context(
    x_workspace_id: Annotated[str | None, Header()] = None,
    x_user_id: Annotated[str | None, Header()] = None,
    x_user_role: Annotated[str | None, Header()] = None,
) -> ActorContext:
    """Derive authenticated actor and workspace identity from request headers."""
    if not x_workspace_id or not x_user_id or not x_user_role:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing authentication headers (X-Workspace-ID, X-User-ID, X-User-Role).",
        )
    try:
        role = Role(x_user_role.upper())
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid role.") from exc
    return ActorContext(workspace_id=x_workspace_id, user_id=x_user_id, role=role)


def require_permission(ctx: ActorContext, permission: str) -> None:
    if not has_permission(ctx.role, permission):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Role {ctx.role.value} lacks permission {permission}.",
        )


DbDep = Annotated[Session, Depends(get_app_db)]
ActorDep = Annotated[ActorContext, Depends(get_actor_context)]
