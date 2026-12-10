# CloudSentinel Threat Model & Security Controls

## 1. Assets Protected
1. **User Credentials & Active Sessions**: Analyst passwords, session tokens, and CSRF tokens.
2. **Workspace Security Telemetry**: Uploaded CloudTrail/OCSF events, IAM posture snapshots, investigation notes, and exported reports.
3. **Optional AWS Account Access**: Read-only Boto3 calls when an administrator explicitly opts in.

## 2. Trust Boundaries & Mitigations

| Threat / Vector | Concrete Control Implemented | Verification |
| :--- | :--- | :--- |
| Credential database leak | Passwords hashed exclusively with **Argon2id** (`argon2-cffi`); raw session tokens hashed with SHA-256 before DB persistence | `test_core_and_engines.py`, `test_api_security_and_workflows.py` |
| Cross-Site Request Forgery (CSRF) | Cookie-authenticated `POST`/`PATCH`/`PUT`/`DELETE` requests require matching constant-time `X-CSRF-Token` header (`403` on mismatch/omission) | `test_api_security_and_workflows.py` |
| Brute-force login attacks | Sliding-window per-IP + per-account rate limiter (`429 Too Many Requests`) + audit event logging | `test_api_security_and_workflows.py` |
| Cross-workspace data leakage (IDOR) | Every query filters by authenticated `workspace_id`; cross-workspace IDs return `404`/`403` | `test_api_security_and_workflows.py` |
| Privilege escalation across roles | Server-side `require_permission(...)` dependencies enforce `Administrator`, `Security Analyst`, and `Viewer` permissions | `test_admin_and_lifecycle.py`, `live-fullstack-workflow.test.tsx` |
| Insecure production deployment | `Settings` validator raises startup error if `environment == "production"` with default/short `SECRET_KEY` or `SESSION_COOKIE_SECURE=False` | `test_core_and_engines.py` |
| Secret leakage in uploaded logs | Recursive key/pattern redaction (`aws_secret_access_key`, `sessionToken`, `password`, bearer tokens) prior to DB persistence and structured logging | `test_core_and_engines.py` |
| Mutating AWS API calls | Hardcoded `ALLOWED_AWS_READONLY_OPERATIONS` frozenset in `AWSReadOnlyConnector`; any non-allowlisted service/operation raises `DisallowedAWSOperationError` before network dispatch, and AWS credentials are never stored in CloudSentinel | `test_core_and_engines.py` |
| CSV formula injection in exports | Leading `=`, `+`, `-`, `@`, `\t`, `\r` characters prefixed safely in `render_investigation_csv` | `service.py` |
| Browser XSS / Clickjacking | Middleware sets `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin` | `test_api_security_and_workflows.py` |
