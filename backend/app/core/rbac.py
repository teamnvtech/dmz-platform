"""Role-based access control. Permissions are coarse verbs per resource; the
role matrix is documented in docs/security/rbac.md."""

from app.models.entities import Role

READ = "read"
WRITE = "write"
SCAN = "scan"  # start assessments that send traffic
ADMIN = "admin"  # users, integrations, org settings
AUDIT = "audit"  # read audit logs

ROLE_PERMISSIONS: dict[Role, set[str]] = {
    Role.SUPER_ADMIN: {READ, WRITE, SCAN, ADMIN, AUDIT},
    Role.ORG_ADMIN: {READ, WRITE, SCAN, ADMIN, AUDIT},
    Role.SECURITY_ADMIN: {READ, WRITE, SCAN},
    Role.SECURITY_ANALYST: {READ, WRITE},
    Role.AUDITOR: {READ, AUDIT},
    Role.VIEWER: {READ},
}


def has_permission(role: Role, permission: str) -> bool:
    return permission in ROLE_PERMISSIONS.get(role, set())
