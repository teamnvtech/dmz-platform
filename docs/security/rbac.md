# Role-based access control

Permissions are coarse verbs checked on every endpoint (`backend/app/core/rbac.py`). Data is
always limited to the caller's organization; only `super_admin` crosses organizations.

| Role | read | write | scan | admin | audit |
| --- | :-: | :-: | :-: | :-: | :-: |
| `super_admin` | ✓ | ✓ | ✓ | ✓ | ✓ |
| `org_admin` | ✓ | ✓ | ✓ | ✓ | ✓ |
| `security_admin` | ✓ | ✓ | ✓ | | |
| `security_analyst` | ✓ | ✓ | | | |
| `auditor` | ✓ | | | | ✓ |
| `viewer` | ✓ | | | | |

- **read:** dashboards, assets, findings, topology, reports.
- **write:** import configs and scanner results, edit assets, zones, policies, finding status,
  remediation, evidence.
- **scan:** start discovery jobs and connectivity validation (inside an approved scope only).
  Cancelling a pending or running discovery job (or a whole split request) needs only `write`,
  so analysts can stop a scan; every cancellation is audit-logged.
- **admin:** users, environments, scope approval and revocation, integrations, intelligence feeds.
- **audit:** read the append-only audit log.

Separation of duties: scope approval needs `admin`, while scanning needs `scan`. Give the people
who run scans `security_admin` and keep approval with `org_admin` so no single person both
authorizes and runs a scan. Every approval, revocation, scan start and import is audit-logged.

Authentication: local accounts (bcrypt, lockout after 5 failed attempts for 15 minutes) or OIDC.
MFA is enforced by your identity provider; we recommend OIDC with MFA for all production users.
