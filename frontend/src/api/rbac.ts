/** Mirrors backend/app/core/rbac.py. The API enforces permissions; the UI only
 * uses this to hide actions a role cannot perform. */
const WRITE_ROLES = new Set(["super_admin", "org_admin", "security_admin", "security_analyst"]);

export const canWrite = (role: string | undefined): boolean => !!role && WRITE_ROLES.has(role);
