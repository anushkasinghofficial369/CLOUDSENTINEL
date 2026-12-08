# CloudSentinel

CloudSentinel is a local-first defensive cloud activity triage application. This repository currently delivers a functional single-user demonstrator: ingest CloudTrail JSON/JSONL, normalize and persist events in SQLite, run a small deterministic rule set, review findings, change finding status, and inspect audit entries. It is not an enterprise-ready security platform and makes no claim to replace SIEM/CSPM/ITDR products.

## Run it

Requires Python 3.11+; no third-party Python packages or credentials required.

```sh
python app.py
# open http://localhost:8000
python -m unittest -v
```

For another port use `PORT=8080 python app.py`; for another database path set `CLOUDSENTINEL_DB=/path/to/data.sqlite`. The default database `cloudsentinel.db` is local and should not be exposed publicly. Import the bundled samples from Data Sources using the UI.

## Demonstration

1. Import `sample-data/normal.json` and review events.
2. Import `sample-data/suspicious.json`.
3. Open Findings and review rule IDs, evidence event references and status selector.
4. Change a finding status; Audit log shows the action.
5. Re-import a dataset: stable identifiers make records idempotent.

All bundled activity is synthetic, using reserved example IP addresses. Do not interpret it as customer telemetry.

## Current architecture

```text
Browser (static HTML/CSS/JS) → Python standard-library HTTP service → SQLite
                                                         ├─ CloudTrail normalizer + redaction
                                                         ├─ deterministic rule evaluator
                                                         └─ findings and audit trail
```

The service binds to `0.0.0.0` for local preview use. API routes are under `/api/v1/`; `/api/v1/health`, `/overview`, `/events`, `/findings`, `/audit`, `/ingestion`, and finding status updates are implemented. Static UI is served at `/`. Upload limits: 5 MiB and 20,000 records. Supported input: CloudTrail record, `Records` array, or JSONL (UI parser). Malformed individual records are counted and reported (up to 20 error details). Duplicate event IDs/fingerprints are ignored.

## Implemented detections

- CS-AUTH-001: five failed ConsoleLogin events sharing a principal or source IP within a forward ten-minute window.
- CS-AUTH-002: successful ConsoleLogin only when the available evidence explicitly indicates MFA false; unknown MFA is not treated as disabled.
- CS-ROOT-001: root identity activity.
- CS-IAM-001: selected access-key creation and IAM policy mutations.
- CS-CT-001: StopLogging, DeleteTrail, UpdateTrail observations.
- CS-IAM-002: role-assumption observation (low severity, not a maliciousness verdict).
- CS-IAM-003: role trust-policy modification observation (review required; conditions are not evaluated).
- CS-S3-001: selected bucket policy, ACL, or public-access control change observation (does not assert public exposure).

These are intentionally bounded demonstrations, not a complete catalogue. Rules rerun over stored events after import and use unique evidence to avoid repeat findings.

## Security properties and limitations

- No authentication, workspace isolation, roles, CSRF controls, production deployment hardening, multi-user support, or retention scheduler is implemented. Keep this service bound to a trusted development environment; do not deploy it as-is or expose it to untrusted networks.
- No AWS connection or cloud credential handling, OCSF schema validation, background workers, PostgreSQL, Docker, migrations, or production infrastructure is implemented.
- A versioned `cloudsentinel.iam/v1` fixture importer now supports basic identity/policy/resource relationships and wildcard-allow flags. Its intentionally partial graph is a relationship table (not a full interactive graph canvas); it is not a complete AWS IAM evaluator and does not evaluate trust conditions, explicit deny across policy layers, permission boundaries, session policies, Organizations SCPs, or resource policies.
- Finding status, analyst notes, and JSON/CSV report exports are implemented in the local single-user mode. The report contains only available stored event evidence; there is no assignment workflow, team collaboration, or user attribution.
- Uploads are parsed in memory; content is never executed. Recursive redaction masks keys containing secret access key, session token, authorization, or password. Treat stored evidence as sensitive regardless.
- The single-user status update endpoint has no auth. It is not safe for multi-user use.
- No actual AWS calls are made. The product cannot confirm compromise or exploitability.
- Static UI uses no third-party dependencies. Security testing and coverage are limited to the included unit tests; no vulnerability scan or production security audit has been performed.

See [ARCHITECTURE.md](docs/ARCHITECTURE.md), [THREAT_MODEL.md](docs/THREAT_MODEL.md), [DETECTION_RULES.md](docs/DETECTION_RULES.md), [TESTING.md](docs/TESTING.md), and [CHANGELOG.md](CHANGELOG.md).
