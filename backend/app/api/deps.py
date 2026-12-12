"""Shared FastAPI dependencies for credential verification, DB membership, and RBAC."""

from dataclasses import dataclass
from typing import Annotated

from fastapi import Depends, Header, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.config.permissions import has_permission
from backend.app.db.session import get_app_db
from backend.app.models.app_models import User, Workspace, WorkspaceMembership
from backend.app.schemas.enums import Role
from backend.app.services.auth import verify_access_token


@dataclass(frozen=True)
class ActorContext:
    workspace_id: str
    user_id: str
    role: Role


DbDep = Annotated[Session, Depends(get_app_db)]


def get_actor_context(
    db: DbDep,
    authorization: Annotated[str | None, Header()] = None,
    x_workspace_id: Annotated[str | None, Header()] = None,
    x_user_id: Annotated[str | None, Header()] = None,
    x_user_role: Annotated[str | None, Header()] = None,
) -> ActorContext:
    """Verify bearer credential and resolve active DB workspace membership and role."""
    if not authorization or not authorization.startswith("Bearer ") or not x_workspace_id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing Bearer credential or X-Workspace-ID header.",
        )

    token = authorization[len("Bearer ") :].strip()
    try:
        user_id = verify_access_token(token)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Invalid authentication credential: {exc}",
        ) from exc

    if x_user_id is not None and x_user_id != user_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Credential subject does not match X-User-ID.",
        )

    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authenticated user record not found.",
        )

    workspace = db.get(Workspace, x_workspace_id)
    if workspace is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Workspace access denied.",
        )

    membership = db.execute(
        select(WorkspaceMembership).where(
            WorkspaceMembership.workspace_id == x_workspace_id,
            WorkspaceMembership.user_id == user.id,
        )
    ).scalar_one_or_none()
    if membership is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Active workspace membership required.",
        )

    try:
        role = Role(membership.role.upper())
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="Invalid membership role."
        ) from exc

    if x_user_role is not None and x_user_role.upper() != role.value:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Requested role does not match workspace membership.",
        )

    return ActorContext(workspace_id=workspace.id, user_id=user.id, role=role)


def require_permission(ctx: ActorContext, permission: str) -> None:
    if not has_permission(ctx.role, permission):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Role {ctx.role.value} lacks permission {permission}.",
        )


ActorDep = Annotated[ActorContext, Depends(get_actor_context)]
