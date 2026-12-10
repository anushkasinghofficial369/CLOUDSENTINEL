# CloudSentinel REST API Reference (`/api/v1`)

Interactive OpenAPI 3.1 documentation is automatically served at `/api/v1/docs` (Swagger UI), `/api/v1/redoc`, and `/api/v1/openapi.json`.

## Authentication, CSRF & Error Contract

- **Session Cookie**: `cs_session` (`HttpOnly`, `SameSite=Lax`, `Secure` in production).
- **CSRF Protection**: Cookie-authenticated `POST`, `PUT`, `PATCH`, and `DELETE` requests must send `X-CSRF-Token` matching the `cs_csrf` cookie (except `/api/v1/auth/login` and `/api/v1/auth/bootstrap`).
- **Workspace Scoping**: Active workspace defaults to the session's bound workspace or can be overridden per request via `X-Workspace-ID` (subject to verified `WorkspaceMembership`).
- **Consistent Error Envelope**:
  ```json
  {
    "error": {
      "code": "insufficient_permissions",
      "message": "Role 'Viewer' lacks required permission 'findings:write'."
    }
  }
  ```

---

## Endpoint Catalogue by Domain

### 1. `/api/v1/auth` — Authentication & Session Management
- `GET /api/v1/auth/bootstrap-status` — Check first-run initialization state and non-production demo role metadata.
- `POST /api/v1/auth/bootstrap` — Provision initial Administrator and primary Workspace (returns `409 Conflict` once initialized).
- `POST /api/v1/auth/login` — Authenticate with Argon2id password verification and sliding-window rate limiting (`429` on excess attempts).
- `POST /api/v1/auth/logout` — Revoke server-side session record and clear cookies.
- `GET /api/v1/auth/me` — Return current user profile, active workspace, RBAC role, permission list, and CSRF token.
- `POST /api/v1/auth/switch-workspace` — Switch active session workspace (`403` if user is not a member).

### 2. `/api/v1/workspaces` & `/api/v1/users` — Multi-Tenant Administration & RBAC
- `GET /api/v1/workspaces` — List all workspaces the user belongs to (`workspace:read`).
- `POST /api/v1/workspaces` — Create a new isolated workspace (`workspace:manage`).
- `GET /api/v1/workspaces/current/settings` — Retrieve retention policy, detection preferences, and role definitions (`workspace:read`).
- `PATCH /api/v1/workspaces/current/settings` — Update retention days and detection preferences (`workspace:manage`).
- `POST /api/v1/workspaces/current/retention/purge` — Delete `CloudEvent` records older than workspace `retention_days` (`workspace:manage`).
- `GET /api/v1/users` — List workspace members and assigned roles (`workspace:read`).
- `POST /api/v1/users` — Provision a user and assign workspace RBAC role (`members:manage`).
- `PATCH /api/v1/users/{target_user_id}/role` — Update member role with self-demotion protection (`members:manage`).

### 3. `/api/v1/ingestion` — Telemetry Upload & Job Tracking
- `GET /api/v1/ingestion/sources` — List registered workspace data sources (`sources:read`).
- `GET /api/v1/ingestion/jobs` — Paginated ingestion job history with processed, duplicate, malformed, and finding counts (`sources:read`).
- `GET /api/v1/ingestion/jobs/{job_id}` — Detailed status and line-level parse errors for a specific job (`sources:read`).
- `POST /api/v1/ingestion/upload` — Multipart upload (`.json` / `.jsonl` CloudTrail or OCSF `v1.1.0`) supporting synchronous or background execution (`sources:write`).
- `POST /api/v1/ingestion/events` — Direct JSON payload ingestion (`sources:write`).
- `POST /api/v1/ingestion/sample-dataset` — Load synthetic `normal_cloudtrail`, `suspicious_cloudtrail`, `ocsf_sample`, `iam_inventory`, or `full_demo_scenario` (`sources:write`).

### 4. `/api/v1/overview` & `/api/v1/events` — Analytics & Normalized Event Store
- `GET /api/v1/overview` — Workspace KPIs, severity & composite risk distributions, rule trigger volume, top risky identities, and recent jobs (`events:read`).
- `GET /api/v1/events` — Paginated, filterable normalized event search (`search`, `outcome`, `region`, `event_source`, `principal`, time range) (`events:read`).
- `GET /api/v1/events/{event_id}` — Full canonical fields, OCSF `v1.1.0` mapped object, and redacted raw JSON (`events:read`).

### 5. `/api/v1/findings`, `/api/v1/detections`, `/api/v1/investigations`, `/api/v1/reports`
- `GET /api/v1/findings` — Paginated findings queue with allowlisted sorting (`risk_score`, `first_observed_at`, `last_observed_at`, `severity`, `status`, `rule_id`) (`findings:read`).
- `GET /api/v1/findings/{finding_id}` — Detailed finding record (`findings:read`).
- `PATCH /api/v1/findings/{finding_id}/status` — Transition finding across `New`, `Acknowledged`, `Investigating`, `Resolved`, `False Positive` (`findings:write`).
- `PATCH /api/v1/findings/{finding_id}/assign` — Assign or unassign a workspace responder (`findings:write`).
- `POST /api/v1/findings/{finding_id}/notes` — Append an immutable analyst/triage/remediation note (`findings:write`).
- `GET /api/v1/detections` — List all 10 versioned YAML rules, MITRE mappings, trigger counts, and overrides (`rules:read`).
- `PATCH /api/v1/detections/{rule_id}` — Enable/disable rule or override correlation threshold/window (`rules:manage`).
- `POST /api/v1/detections/run` — Re-evaluate workspace events and IAM policies against enabled rules (`findings:write`).
- `GET /api/v1/investigations/{finding_id}` — Full correlated investigation bundle (finding + triggering events + ±2h timeline + identity posture + attack paths + notes) (`findings:read`).
- `GET /api/v1/reports/findings/{finding_id}?format=json|csv` — Export structured JSON or formula-injection-safe CSV incident report (`reports:export`).

### 6. `/api/v1/identities`, `/api/v1/attack-graph`, `/api/v1/aws`, `/api/v1/audit`, `/api/v1/health`
- `GET /api/v1/identities` — Normalized IAM users, roles, groups, sensitive resources, and evaluated policy summaries (`identities:read`).
- `POST /api/v1/identities/import` — Upload and analyze IAM posture JSON snapshot (`sources:write`).
- `GET /api/v1/attack-graph` — Interactive graph nodes, edges, and direct/transitive potential access paths (`identities:read`).
- `GET /api/v1/attack-graph/export` — Download workspace attack-path graph JSON (`reports:export`).
- `GET /api/v1/aws/specification` — Inspect opt-in state, allowlisted read-only APIs, and least-privilege IAM policy template (`sources:read`).
- `POST /api/v1/aws/verify` — Verify STS caller identity via Boto3 credential chain (`workspace:manage`).
- `POST /api/v1/aws/collect` — Execute allowlisted read-only CloudTrail/IAM/Access Analyzer snapshot collection (`workspace:manage`).
- `GET /api/v1/audit` — Paginated, filterable workspace security audit log (`audit:read`).
- `GET /api/v1/health`, `GET /api/v1/health/live`, `GET /api/v1/health/ready`, `GET /api/v1/health/metrics` — Liveness, DB readiness, and workspace operational counters.
