# Local API reference

All endpoints currently run on the unauthenticated single-user local server. Do not expose to untrusted networks. JSON request bodies; responses use JSON except CSV export.

- `GET /api/v1/health` — local service and database mode.
- `GET /api/v1/overview` — live event/finding counts and recent activity.
- `GET /api/v1/events` — latest 500 normalized events.
- `GET /api/v1/findings` — findings and status.
- `GET /api/v1/audit` — latest 100 audit events.
- `POST /api/v1/ingestion` — event object, `Records` array, or event array. Max 5 MiB and 20,000 records. Returns accepted, invalid, duplicate counts.
- `POST /api/v1/findings/{id}/status` — JSON `{"status":"Acknowledged"}`; accepted values New, Acknowledged, Investigating, Resolved, False Positive.
- `POST /api/v1/findings/{id}/notes` — JSON `{"note":"..."}`, 1–2,000 characters.
- `GET /api/v1/reports/{id}` and `.csv` — bounded evidence report.
- `POST /api/v1/identities/import` — `cloudsentinel.iam/v1` fixture, 5 MiB cap. Replaces the one local inventory.
- `GET /api/v1/identities`, `/api/v1/attack-graph` — bounded inventory analysis / partial graph.

Pagination, authentication, tenant scope, OpenAPI, CSRF controls, API rate limits, schema versions beyond the fixture contract, and API compatibility guarantees are not implemented.
