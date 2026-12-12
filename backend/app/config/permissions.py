"""Role-based access control permissions enforced at the server gateway."""

from backend.app.schemas.enums import Role

ROLE_PERMISSIONS: dict[Role, frozenset[str]] = {
    Role.ANALYST: frozenset({"policy:upload", "dataset:register", "run:create", "run:read"}),
    Role.REVIEWER: frozenset(
        {"run:read", "clarification:resolve", "finding:review", "lesson:propose", "lesson:approve"}
    ),
    Role.MANAGER: frozenset(
        {"run:read", "workpaper:approve", "override:approve", "lesson:revoke", "governance:export"}
    ),
    Role.ADMINISTRATOR: frozenset({"workspace:manage", "user:manage", "config:manage"}),
    Role.SERVICE_ACCOUNT: frozenset({"run:execute", "evidence:append"}),
}


def has_permission(role: Role, permission: str) -> bool:
    """Return True if the role explicitly holds the given permission."""
    return permission in ROLE_PERMISSIONS.get(role, frozenset())
