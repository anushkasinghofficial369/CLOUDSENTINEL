# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `1.0.x` | Yes |
| Legacy single-file prototype (`legacy/prototype/`) | Preserved for historical reference only |

## Security Architecture & Hardening Controls

CloudSentinel is engineered as security-sensitive defensive software:

1. **Authentication & Session Security**:
   - Passwords are hashed exclusively with **Argon2id** (`argon2-cffi`).
   - Session tokens are generated with 256 bits of cryptographic entropy and stored as **SHA-256 digests** in `user_sessions` (raw tokens are never persisted).
   - Cookies use `HttpOnly`, `SameSite=Lax`, and `Secure=true` (enforced by startup validation when `CLOUDSENTINEL_ENVIRONMENT=production`).
   - Cookie-authenticated state-changing endpoints (`POST`, `PUT`, `PATCH`, `DELETE`) enforce constant-time double-submit `X-CSRF-Token` verification.
   - Sliding-window login rate limiting protects `/api/v1/auth/login` against credential stuffing and brute-force attempts.

2. **Authorization & Tenant Isolation**:
   - Server-side RBAC (`Administrator`, `Security Analyst`, `Viewer`) is enforced on every `/api/v1` route via `require_permission(...)` dependencies.
   - All workspace data (`CloudEvent`, `Finding`, `IdentityEntity`, `IAMPolicyRecord`, `IngestionJob`, `InvestigationNote`, `AuditEvent`) is strictly isolated by `workspace_id` and verified by automated cross-workspace isolation tests.

3. **Data Sanitization & AWS Safety**:
   - Uploaded CloudTrail/OCSF events pass through recursive secret redaction before database persistence or structured logging.
   - The optional AWS Connector is **disabled by default** (`CLOUDSENTINEL_AWS_CONNECTOR_ENABLED=false`), never accepts or stores AWS secret keys in the database, and enforces a strict 25-operation read-only allowlist (`READ_ONLY_AWS_ALLOWLIST`).

4. **Production Startup Fail-Closed Guardrails**:
   - When `CLOUDSENTINEL_ENVIRONMENT=production`, startup aborts immediately if `CLOUDSENTINEL_SECRET_KEY` is a default/short secret (`< 32` chars), if `CLOUDSENTINEL_COOKIE_SECURE` is `false`, if `CLOUDSENTINEL_DATABASE_URL` points to SQLite instead of PostgreSQL, or if demo seeding is enabled.

## Reporting a Vulnerability

Please report suspected security vulnerabilities privately via GitHub Security Advisories rather than public issues. Include:
- Affected commit SHA and component (`backend/`, `frontend/`, `detection-rules/`, or `infrastructure/`)
- Minimal reproduction steps (using synthetic data only — never include customer logs or live credentials)
- Security impact and suggested remediation

 Note: CloudSentinel has been verified with automated SAST (`Bandit`), type-checking (`Mypy`, `TypeScript`), dependency vulnerability audits (`pip-audit`, `npm audit`), and API security/RBAC test suites, but no external third-party penetration test or formal compliance certification is claimed.
