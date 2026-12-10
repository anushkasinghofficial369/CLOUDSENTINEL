# CloudSentinel — Final Engineering & Verification Report (Section 27 Deliverable)

**Date**: 2026-12-08 (UTC)  
**Version**: `1.0.0`  
**Repository Branch**: `arena/c36e35d6-cloudsentinel`

---

## 1. Features Actually Implemented

- **Module 1 — Data Ingestion Engine (`backend/app/services/ingestion/pipeline.py`, `backend/app/api/v1/ingestion.py`)**:
  - Multipart file upload (`/api/v1/ingestion/upload`), raw JSON payload ingestion (`/api/v1/ingestion/events`), and bundled synthetic scenario loading (`/api/v1/ingestion/sample-dataset`).
  - Supports AWS CloudTrail JSON (`Records` array or single event object), CloudTrail JSONL, OCSF `v1.1.0` JSON, and IAM inventory JSON snapshots.
  - Validates upload size, binary/file content signatures, filename path-traversal safety, and JSON structure; tracks job states (`Pending`, `Processing`, `Completed`, `Completed with errors`, `Failed`) with processed, duplicate, malformed, and generated-finding counts; supports both synchronous and FastAPI background execution.
- **Module 2 — Event Normalization & OCSF v1.1.0 Layer (`backend/app/services/normalization/normalizer.py`)**:
  - Canonical event representation with recursive secret/token redaction, masked access keys (`AKIA...MPLE`), SHA-256 idempotent deduplication fingerprints, and distinct `unknown` handling when CloudTrail `MFAUsed` is absent.
  - Explicit OCSF `v1.1.0` mapping across Authentication (`3002`), Account Change (`3001`), and API Activity (`6003` / `3005`), rejecting unsupported OCSF schema versions cleanly.
- **Module 3 — Deterministic YAML Detection Engine (`detection-rules/aws-cloudtrail/core_rules.yaml`, `backend/app/services/detection/engine.py`)**:
  - Versioned YAML rule catalogue (`RuleVersion` history tracked in DB), single-event predicate matching, sliding time-window threshold correlation (`principal_id`, `source_ip`), static IAM policy posture checks, workspace-level rule enable/disable controls, threshold/window overrides, manual workspace re-scan, and exact MITRE ATT&CK® Cloud Matrix `v16.1` mappings.
- **Module 4 — Identity Intelligence Engine (`backend/app/services/identity/evaluator.py`)**:
  - Normalized IAM users, roles, groups, managed/inline policies, policy versions, trust policies, permission boundaries, and sensitive resources.
  - Deliberately bounded AWS IAM policy evaluator supporting `Effect` (`Explicit Deny` overrides `Allow`), `Action`, `NotAction`, `Resource`, `NotResource`, `Principal`, permission boundaries, and documented `Condition` operators (`StringEquals`, `StringLike`, `Bool`, `IpAddress`), returning explicit `partial` / `unsupported_elements` metadata when encountering unsupported condition operators.
- **Module 5 — Attack-Path Graph Engine (`backend/app/services/attack_graph/builder.py`, `frontend/src/features/attack-graph-view.tsx`)**:
  - Constructs graph nodes and edges across users, groups, roles, policies, accounts, and sensitive resources; computes direct and multi-hop (`AssumeRole`, `PassRole`, policy-mutation) paths; filters by principal and target resource; highlights selected paths interactively in React Flow; labels uncertain/bounded conditions (`partial_conditions`); and exports graph JSON.
- **Module 6 — Opt-In Read-Only AWS Connector (`backend/app/services/aws/connector.py`)**:
  - Disabled by default (`CLOUDSENTINEL_AWS_CONNECTOR_ENABLED=false`), uses Boto3 standard credential chains (`~/.aws/config` profiles / IAM roles) with zero credential storage in CloudSentinel, verifies caller identity via STS, previews required permissions, requires explicit user confirmation, handles throttling/pagination/partial collection (`AccessDenied`), and enforces a strict 20-operation read-only allowlist (`SafeReadOnlyAWSClient`).
- **Module 7 — Explainable Risk Scoring Engine (`backend/app/services/risk/scorer.py`)**:
  - Computes a weighted `0–100` composite risk score separate from **Rule Severity** and **Confidence**, exposing all 6 contributing factors, max weights, point contributions, evidence, assumptions, and limitations.
- **Module 8 — Security Investigation Centre & Reporting (`backend/app/services/investigation/service.py`, `frontend/src/features/findings-and-investigation.tsx`)**:
  - Correlates triggering evidence events, ±2h principal activity timeline, identity risk context, attack paths, status workflow (`New`, `Acknowledged`, `Investigating`, `Resolved`, `False Positive`), responder assignment, timestamped analyst notes, and formula-injection-safe **CSV** and **JSON** report downloads.
- **Module 9 — 9-Page Enterprise Security UI (`frontend/src/`)**:
  - Overview, Events Explorer, Findings, Investigation Centre, Identity Centre, Attack Graph, Detection Rules, Data Sources, and Settings & Audit — with dark/light themes, URL hash deep-linking, pagination, loading/empty/error states, and confirmation prompts on sensitive administrative actions.
- **Module 10 — Authentication, RBAC, Multi-Tenancy & Observability (`backend/app/core/`, `backend/app/api/`)**:
  - Argon2id password hashing, SHA-256 hashed `HttpOnly` sessions, constant-time `X-CSRF-Token` double-submit verification, login rate limiting, production fail-closed startup checks, `X-Request-ID` & `X-Correlation-ID` structured JSON logging with automatic secret scrubbing, `CSP` / `nosniff` / `Referrer-Policy` headers, server-side RBAC (`Administrator`, `Security Analyst`, `Viewer`), strict `workspace_id` isolation, and immutable `AuditEvent` logging.

---

## 2. Features Intentionally Scoped Out / Not Implemented in v1.0

- **PDF Report Rendering**: JSON and formula-safe CSV exports are implemented and tested; binary PDF generation was omitted in favor of deterministic machine- and spreadsheet-readable exports.
- **Automated Cloud Remediation**: Intentionally excluded by safety design — CloudSentinel never mutates live AWS accounts.
- **Full Sigma Compiler / Full AWS Organization SCP Simulation**: Uses CloudSentinel's documented deterministic YAML schema and bounded IAM evaluator rather than claiming unverified full Sigma or AWS Organizations SCP/RCP parity.
- **Multi-Cloud Connectors (Azure / GCP), OIDC/SAML SSO, and Cryptographic Asset Inventory**: Documented as structured Phase 2+ roadmap extensions in `README.md`.

---

## 3. Key Architectural Decisions (`docs/ADR/ADR-001-to-004.md`)

1. **ADR-001**: Deterministic, versioned YAML detection rules + transparent weighted risk math instead of probabilistic LLM alert verdicting.
2. **ADR-002**: Server-side SHA-256 hashed `HttpOnly` sessions + constant-time `X-CSRF-Token` validation instead of `localStorage` bearer JWTs.
3. **ADR-003**: Bounded static IAM policy evaluation (`Explicit Deny > Allow`) with mandatory `partial_conditions` uncertainty disclosures rather than claiming guaranteed exploitability.
4. **ADR-004**: Portable SQLAlchemy 2.x + reversible Alembic schema targeting PostgreSQL 16 in Docker/production and SQLite (with `PRAGMA foreign_keys=ON`) in offline test sandboxes.

---

## 4. Technologies Used & Pinned Versions

| Component | Package / Runtime | Version |
| :--- | :--- | :--- |
| Python Runtime | CPython | `3.11.2` |
| Backend Framework | `fastapi` / `uvicorn` / `pydantic` | `0.135.3` / `0.44.0` / `2.12.5` |
| ORM & Migrations | `sqlalchemy` / `alembic` / `psycopg[binary]` | `2.0.49` / `1.18.4` / `3.3.3` |
| Cryptography & AWS | `argon2-cffi` / `boto3` / `structlog` | `25.1.0` / `1.42.88` / `25.5.0` |
| Backend QA & SAST | `pytest` / `ruff` / `mypy` / `bandit` / `pip-audit` | `9.2.0` / `0.15.10` / `1.20.1` / `1.9.4` / `2.10.0` |
| Frontend Framework | `next` / `react` / `typescript` / `tailwindcss` | `16.5.1` / `19.3.1` / `5.9.3` / `4.3.5` |
| State & Visualization | `@tanstack/react-query` / `@xyflow/react` / `recharts` | `5.91.3` / `12.10.2` / `3.8.1` |
| Frontend QA | `vitest` / `@testing-library/react` / `@playwright/test` | `5.1.2` / `16.3.2` / `1.59.1` |

---

## 5. Database Schema Summary (`docs/DATABASE_DESIGN.md`)

18 SQLAlchemy 2.x domain models (`19` tables including `login_attempts`) managed by Alembic migration `f1954e7f405d_initial_schema.py`:
`users`, `roles`, `workspaces`, `workspace_memberships`, `user_sessions`, `login_attempts`, `data_sources`, `ingestion_jobs`, `cloud_events`, `detection_rules`, `rule_versions`, `findings`, `finding_evidence`, `investigation_notes`, `identity_entities`, `iam_policies`, `graph_relationships`, `audit_events`, and `system_settings`.

---

## 6. API Endpoint Summary (`docs/API.md`)

43 versioned routes under `/api/v1` spanning:
- `/auth` (`bootstrap-status`, `bootstrap`, `login`, `logout`, `me`, `switch-workspace`)
- `/workspaces` & `/users` (list/create workspaces, settings, retention purge, member provisioning & RBAC role updates)
- `/ingestion` (`sources`, `jobs`, `jobs/{id}`, `upload`, `events`, `sample-dataset`)
- `/overview` & `/events` (`overview`, paginated filtered `events`, `events/{id}` OCSF inspector)
- `/findings`, `/detections`, `/investigations`, `/reports` (filtered/sorted queue, status, assign, notes, rule toggle/threshold overrides, manual scan, investigation bundle, JSON/CSV report exports)
- `/identities`, `/attack-graph`, `/aws`, `/audit`, `/health` (`identities`, `identities/import`, `attack-graph`, `attack-graph/export`, `aws/specification`, `aws/verify`, `aws/collect`, paginated `audit`, `health`, `health/live`, `health/ready`, `health/metrics`).

---

## 7. Detection Catalogue (`detection-rules/aws-cloudtrail/core_rules.yaml`)

1. `CS-AWS-CT-001` — Repeated Failed AWS Console Authentication (`Medium`, `T1110.001`, threshold `>=5` in `600s`)
2. `CS-AWS-CT-002` — Successful AWS Console Sign-In Without MFA (`High`, `T1078.004`, missing MFA treated as `unknown`)
3. `CS-AWS-CT-003` — AWS Root Account Interactive or API Activity (`Critical`, `T1078.004`)
4. `CS-AWS-CT-004` — IAM Long-Lived Access Key Creation (`Medium`, `T1098.001`)
5. `CS-AWS-CT-005` — Privilege-Changing IAM Policy or Group Mutation (`High`, `T1098.003`)
6. `CS-AWS-CT-006` — CloudTrail Logging Impairment or Tampering (`Critical`, `T1562.008`)
7. `CS-AWS-CT-007` — Dangerous IAM Role Trust Policy Modification (`Critical`, `T1098`, `T1484.002`)
8. `CS-AWS-CT-008` — S3 Bucket Public Exposure Configuration Change (`High`, `T1530`)
9. `CS-AWS-CT-009` — High-Privilege or Cross-Account Role Assumption (`Medium`, `T1550.001`)
10. `CS-AWS-IAM-010` — High-Risk IAM Policy Permissions: Wildcard / PrivEsc (`High`, `T1078.004`, `T1098.003`)

---

## 8–11. Automated Testing, Coverage & Security Scan Results (Actual Measured Runs)

Executed via `./scripts/run_quality_gates.sh && python3 -m unittest -v`:

| Check | Command | Measured Output |
| :--- | :--- | :--- |
| **Backend Pytest Suite** | `pytest --cov=app --cov-fail-under=80 -v` | **19 passed, 0 failed** |
| **Backend Line Coverage** | `pytest --cov=app` | **87.70% total coverage (`2,983` stmts, `367` missed)** — `risk/scorer.py` 100%, `models/entities.py` 100%, `schemas/api.py` 100%, `investigation/service.py` 98%, `core/config.py` 98%, `core/security.py` 97%, `detection/engine.py` 95%, `attack_graph/builder.py` 89%, `ingestion/pipeline.py` 87%, `normalization/normalizer.py` 87%, `identity/evaluator.py` 85% |
| **Legacy Prototype Compatibility** | `python3 -m unittest -v` | **13 passed, 0 failed** |
| **Alembic Reversible Migrations** | `alembic upgrade head && alembic downgrade base && alembic upgrade head` | **Succeeded cleanly** |
| **Python Linter (Ruff)** | `ruff check app tests` | **All checks passed! (0 errors)** |
| **Python Strict Typing (Mypy)** | `mypy app` | **Success: no issues found in 27 source files** |
| **Python SAST (Bandit)** | `bandit -r app -ll -q` | **0 medium/high/critical issues** |
| **Python CVE Audit (`pip-audit`)** | `pip-audit` | **No known vulnerabilities found (0 CVEs)** |
| **Frontend TypeScript & ESLint** | `npx tsc --noEmit && npm run lint` | **0 type errors, 0 ESLint errors/warnings** |
| **Frontend CVE Audit (`npm audit`)** | `npm audit --audit-level=moderate` | **found 0 vulnerabilities** (510 packages) |
| **Frontend Component + Live 12-Step E2E** | `npm test` (Vitest driving live `:3000` -> `:8000`) | **2 test files passed, 6 tests passed (0 failed)** |
| **Frontend Production Build** | `npm run build` | **Compiled & static bundle verified cleanly** |

**Known Dependency Vulnerabilities**: **0** (`pip-audit` = 0, `npm audit` = 0).

---

## 12. Known Limitations & Sandbox Constraints

1. **Bounded Static IAM Evaluation**: External AWS Organizations SCPs, RCPs, VPC endpoint policies, and runtime context tags absent from imported snapshots cannot be evaluated statically; affected paths are explicitly marked `partial_conditions`.
2. **CloudTrail `LookupEvents` Window**: Live `LookupEvents` covers up to 90 days of management events; S3/Lambda data events require exported CloudTrail JSON/JSONL files.
3. **Sandbox Network Constraints**: In this cloud sandbox, `deb.debian.org` and `cdn.playwright.dev` are blocked by the host egress allowlist. Accordingly, PostgreSQL 16 is configured in `docker-compose.yml` and `.github/workflows/ci.yml` while local sandbox verification runs SQLAlchemy/Alembic against SQLite with foreign keys enforced, and the 12-step end-to-end UI workflow runs against the live Next.js (`:3000`) + FastAPI (`:8000`) servers via `frontend/src/__tests__/live-fullstack-workflow.test.tsx` alongside the Playwright Chromium spec (`frontend/e2e/cloudsentinel-workflow.spec.ts`).

---

## 13 & 14. Exact Local Startup & Demo Instructions

```bash
# 1. Bootstrap Python virtualenv, run Alembic migrations, and seed synthetic demo
./scripts/bootstrap_demo.sh

# 2. Start Backend API (Terminal 1)
cd backend && ../.venv/bin/uvicorn app.main:app --host 0.0.0.0 --port 8000

# 3. Start Next.js Console (Terminal 2)
cd frontend && npm ci && npm run dev -- --hostname 0.0.0.0 --port 3000
```

**Demo Walkthrough (`http://localhost:3000`)**:
1. Sign in as `admin@cloudsentinel.local` / `Admin!CloudSentinel#2026` (or `analyst@cloudsentinel.local` / `Analyst!CloudSentinel#2026`, or `viewer@cloudsentinel.local` / `Viewer!CloudSentinel#2026`).
2. Review KPIs and charts on **Overview**, or go to **Data Sources** and click **Load Full Attack Scenario (Events + OCSF + IAM)**.
3. Open **Events Explorer** and click **JSON / OCSF** on any event to inspect OCSF `v1.1.0` mapping and secret redaction.
4. Open **Findings**, click **Investigate →**, update status to `Investigating`, assign a responder, add an investigation note, and export **JSON** or **CSV** reports.
5. Open **Identity Centre** and **Attack Graph** to inspect IAM policies, privilege-escalation paths, and `partial_conditions` disclosures.
6. Open **Detection Rules** to tune thresholds or re-scan, and **Settings & Audit** to switch/create workspaces, run retention purges, manage RBAC roles, and inspect immutable audit logs.

---

## 15. Future Engineering Recommendations

1. Add S3/SQS event-driven ingestion workers for continuous high-volume CloudTrail log delivery.
2. Extend normalization and IAM graph builders to Azure Entra ID and GCP IAM bindings.
3. Add OIDC/SAML enterprise SSO alongside server-side session binding.
4. Add KMS/ACM/TLS cryptographic algorithm inventory and post-quantum migration readiness tracking.
