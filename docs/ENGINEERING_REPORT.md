# CloudSentinel engineering status report

Updated: 2026-12-08. This report describes the code present in this repository revision and is deliberately explicit about incomplete work.

## Delivered in this revision

- Local browser dashboard and versioned JSON API.
- CloudTrail JSON individual/Records-array import and browser-parsed JSONL, with 5 MiB and 20,000-row limits, malformed row accounting, stable-ID/fingerprint duplicate suppression and recursive selected-key secret redaction.
- SQLite persistence for normalized events, findings, a singleton IAM fixture, bounded notes and audit actions.
- Eight deterministic activity detection rules; policy fixture analyzer and partial relationship graph; JSON and CSV finding reports.
- Synthetic normal/suspicious activity and IAM fixture; setup, architecture and threat model documentation.

## Not delivered

Production authentication, RBAC, workspace/tenant isolation, PostgreSQL, migrations, FastAPI/Pydantic/SQLAlchemy, job queue, OCSF schema interoperability, full IAM semantics, React Flow graph visualization, live AWS collection, rule YAML/version/tuning administration, assignment, full investigation timeline, formal risk scoring, E2E suite, CI, Docker deployment, public domain or production release. Current application must not be exposed to untrusted users.

## Architecture / data model

Python 3 standard-library HTTP server and static HTML/CSS/JS; SQLite with `events`, `findings`, `audit`, singleton `inventory`, `notes` tables. Database schema is created during startup; no migration mechanism. The service binds `0.0.0.0` to support the live preview. Runtime dependencies: none beyond Python standard library. Tested environment: Python 3.11.2 and Node.js 22.22.3 (Node only used to syntax-check UI script).

## Detection catalogue

CS-AUTH-001 failed ConsoleLogin threshold (identity or source IP, forward ten-minute window); CS-AUTH-002 explicit false MFA on success; CS-ROOT-001 root activity; CS-IAM-001 selected key/policy mutation; CS-CT-001 trail configuration changes; CS-IAM-002 role assumption observation; CS-IAM-003 trust policy modification observation; CS-S3-001 bucket policy/ACL/public-access control change observation. IAM policy fixture analysis separately highlights wildcard allow statements. No detection asserts confirmed compromise or public exposure.

## API groups present

Health, overview, events, findings, detection catalogue, ingestion, identity inventory import/read, partial attack graph read/export, finding status and notes, JSON/CSV report, and audit. See `API.md` for routes and request shapes. All endpoints are unauthenticated.

## Verification performed

- `python -m unittest -v`: **13 tests passed** (normalizer/redaction, malformed rows, idempotent findings, ten-minute correlation, unknown MFA, trust/storage observations, bounded IAM analyzer, API ingest/status/note/report/inventory endpoints).
- `python -m py_compile app.py identity_analysis.py test_api.py test_app.py test_identity_analysis.py`: passed.
- Extracted inline browser script and ran `node --check`: passed.
- `git diff --check`: passed.
- GitHub Actions run 48136525449: passed all unit/API, Python syntax and frontend JavaScript syntax checks. GitHub emitted an upstream action Node.js 20 deprecation warning; the runner forced Node.js 24.
- Live server startup and HTTP smoke check: passed in local preview; sample ingestion accepted 7 events and generated 3 findings.

No line coverage measurement, frontend component tests, E2E browser workflow, static security lint, dependency scan, container scan, or external security review was run. Therefore no vulnerability-free claim is made.

## Exact local run / demo

```sh
python app.py
# visit http://localhost:8000
python -m unittest -v
```

Import `sample-data/normal.json`, then `sample-data/suspicious.json` under Data Sources; review Findings; change status/add note and export JSON/CSV; import `sample-data/iam-inventory.json` in Identity Centre and review the partial relationship graph. All fixtures are synthetic.

## Risk / recommendations before any public release

The unauthenticated write API is the most immediate blocker. Add secure login/session and CSRF defense, backend RBAC, workspace isolation and corresponding cross-workspace tests; then move to PostgreSQL with migrations, deploy behind TLS/reverse proxy, add request rate limits and operational controls. Implement full report evidence limits, structured audit attribution, retention, and a maintained CI/test/security-scan pipeline. Do not configure public hosting until those controls are implemented and independently reviewed.
