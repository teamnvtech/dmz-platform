# REST API

- Base path: `/api/v1`. OpenAPI schema: `/api/v1/openapi.json`. Interactive docs: `/api/docs`.
- Authentication: `POST /api/v1/auth/login` returns an access token (15 min) and a refresh
  token (7 days, rotated on every use). Send `Authorization: Bearer <access_token>`.
  With OIDC configured, tokens issued by your identity provider are also accepted.
- Errors: `{"error": {"code": "...", "message": "...", "details": ...}}`. Objects from another
  organization return 404.
- Lists support `limit` and `offset` and return `{items, total, limit, offset}`.
- Long-running work (discovery, connectivity validation, intel sync) returns `202` with a job id.

## Main resources

| Area | Endpoints |
| --- | --- |
| Auth | `POST /auth/login`, `/auth/refresh`, `/auth/logout`, `GET /auth/me` |
| Administration | `/organizations`, `/users`, `/audit-logs`, `/notifications` |
| Environments | `/environments`, `/zones`, `/zone-policies`, `/scopes` (+ `/approve`, `/revoke`) |
| Assets | `/assets` (filter), `/assets/import`, `/assets/export` (CSV), `/assets/{id}` (PATCH `authorized` to confirm), `/assets/{id}/services`, `/assets/{id}/vulnerabilities`, `/asset-categories` |
| Discovery | `/discovery/jobs` (+ `/{id}/cancel`, results), `/discovery/batches/{batch_id}/cancel` (all jobs of a split request; write permission, audit-logged), `/imports`, `/integrations/plugins`, `/connectivity/validate` |
| Findings | `/findings` (filter by type, severity, status, asset), `/findings/{id}` (GET detail, PATCH status/owner), `/findings/{id}/remediation`, `/findings/{id}/evidence`, `/evidence/{id}`, `/remediation-tasks`, `/vulnerabilities` |
| Firewalls | `/firewalls`, `/firewalls/vendors`, `/firewalls/{id}/configurations`, `/rules`, `/findings`, `/analyze`, `/connection` (GET/PUT/DELETE, admin), `/collect` (pull live, scan permission) |
| Segmentation and risk | `/topology`, `/topology/import`, `/connectivity`, `/analysis/run`, `/risk/scenarios`, `/risk/graph` |
| Compliance | `/compliance/frameworks`, `/compliance/summary`, `/compliance/mappings/{id}` |
| Reports | `/reports/types`, `/reports`, `/reports/{id}/download` |
| Dashboard | `/dashboard/summary`, `/severity`, `/trends`, `/exposure`, `/remediation` |
| Intelligence | `/intel/sync`, `/intel/import` |
| Assistant | `/findings/{id}/explain`, `/assistant/ask` |

## Example: import a firewall config and list attack paths

```bash
API=http://localhost:8080/api/v1
TOKEN=$(curl -s $API/auth/login -H 'content-type: application/json' \
  -d '{"email":"admin@example.com","password":"..."}' | jq -r .access_token)
H="Authorization: Bearer $TOKEN"

FW=$(curl -s -H "$H" -H 'content-type: application/json' $API/firewalls \
  -d "{\"environment_id\":\"$ENV\",\"vendor\":\"cisco_asa\",\"hostname\":\"edge-asa-01\"}" | jq -r .id)
curl -s -H "$H" -F file=@edge-asa.cfg $API/firewalls/$FW/configurations
curl -s -H "$H" -H 'content-type: application/json' $API/analysis/run -d "{\"environment_id\":\"$ENV\"}"
curl -s -H "$H" "$API/risk/scenarios?environment_id=$ENV" | jq '.[].title'
```
