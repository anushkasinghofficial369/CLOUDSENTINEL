<div align="center">

<img src="docs/assets/cloudsentinel-banner.svg" alt="CloudSentinel — Cloud Identity Threat Detection & Attack-Path Intelligence for AWS" width="100%" />

<br />

[![CI & Security Gates](https://github.com/anushkasinghofficial369/CLOUDSENTINEL/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/anushkasinghofficial369/CLOUDSENTINEL/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-14b8a6.svg)](LICENSE)
[![Security Policy](https://img.shields.io/badge/Security-Policy-0284c7.svg)](SECURITY.md)
[![MITRE ATT&CK Cloud v16.1](https://img.shields.io/badge/MITRE%20ATT%26CK%20Cloud-v16.1-dc2626.svg)](detection-rules/framework_mappings.yaml)
[![OCSF v1.1.0](https://img.shields.io/badge/OCSF-v1.1.0-0ea5e9.svg)](detection-rules/framework_mappings.yaml)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB.svg)](backend/pyproject.toml)
[![Next.js 16](https://img.shields.io/badge/Next.js-16.5-000000.svg)](frontend/package.json)

**Open-Source Cloud Identity Threat Detection (ITDR), OCSF v1.1.0 Telemetry Analytics & Attack-Path Intelligence for AWS**

[Quick Start](#-quick-start--demo-walkthrough) ·
[Detection Catalogue](#-mitre-attck-cloud-detection-catalogue) ·
[Attack-Path & Risk Engine](#-bounded-iam-evaluator--composite-risk-engine) ·
[Security Architecture](#-defensive-security--hardening-controls) ·
[Documentation](#-documentation--adrs) ·
[Report Vulnerability](SECURITY.md)

</div>

---

## Why CloudSentinel?

Modern AWS intrusions rarely begin with memory corruption or perimeter exploits — adversaries pivot through **compromised IAM principals, long-lived programmatic access keys, over-permissive policies, modified role trust relationships (`UpdateAssumeRolePolicy`), and impaired CloudTrail logging (`StopLogging` / `DeleteTrail`)**. Blue teams and cloud security engineers often face a gap between raw CloudTrail logs and static IAM posture without deploying heavyweight, opaque SIEM/CSPM suites.

**CloudSentinel** unifies **Identity Threat Detection & Response (ITDR)**, **OCSF `v1.1.0` CloudTrail Normalization**, **Bounded Static IAM Policy Evaluation**, **Interactive Attack-Path Graph Analysis**, and **Incident Investigation** in one transparent, self-hosted platform:

- **Deterministic & Zero-LLM Verdicts**: Every security finding cites exact normalized telemetry events, versioned YAML rule logic, MITRE ATT&CK® Cloud Matrix techniques, rule confidence (`0.0–1.0`), and a separate 6-factor weighted risk breakdown (`1.0–100.0`).
- **Disciplined Analytical Honesty**:
  - Detections are presented as structured **analyst triage leads**, never unverified claims of confirmed breach.
  - Attack-path edges represent **statically evaluated IAM reachability** (`evaluated_allow` vs. `partial_conditions`), never overstated as guaranteed runtime exploitability.
  - Omitted CloudTrail MFA fields normalize to `unknown` rather than generating false *"MFA disabled"* alerts.
- **Offline-First + Strictly Read-Only AWS Integration**: Runs 100% locally on synthetic or exported CloudTrail/OCSF/IAM datasets with **zero AWS credentials required**, while offering an opt-in Boto3 connector constrained by a code-enforced 25-operation read-only allowlist.

> **Responsible Use & Scope Notice**: CloudSentinel is an open-source defensive security engineering platform designed for authorized blue-team monitoring, threat hunting, detection engineering, and IAM posture review. It does not perform automated cloud remediation, does not replace multi-cloud enterprise SIEM/CSPM suites, and makes no claim of formal third-party compliance certification.

---

## System Architecture

```mermaid
flowchart TD
    subgraph Sources["Telemetry & Posture Inputs"]
        CT["AWS CloudTrail JSON / JSONL"]
        OCSF["OCSF v1.1.0 Security Events"]
        IAM["IAM Posture Snapshot / Opt-In Read-Only Boto3"]
    end

    CT --> ING["1. Ingestion & Validation Pipeline\n(<=25 MB, Schema Check, Dead-Letter Quarantine)"]
    OCSF --> ING
    IAM --> EVAL["5. Bounded IAM Policy Evaluator\n(Explicit Deny > Boundary > Allow)"]

    ING --> NORM["2. Recursive Secret Redaction &\nOCSF v1.1.0 Normalization + SHA-256 Dedup"]
    NORM --> DB[("3. Workspace-Isolated Store\nPostgreSQL 16 / SQLAlchemy 2.x")]
    EVAL --> DB

    DB --> DET["4. Deterministic YAML Detection Engine\n(Single-Event + Sliding-Window Correlation)"]
    DB --> GRAPH["6. Attack-Path Graph Builder\n(Direct, AssumeRole, PassRole, Policy Mutation)"]

    DET --> RISK["7. Explainable 6-Factor Risk Scorer\n(cs-risk-v1.0 · 1.0–100.0)"]
    GRAPH --> RISK

    RISK --> SOC["8. Next.js 16 Security Operations Console\n9 Views · RBAC · Audit Log · Safe CSV/JSON Exports"]
```

---

## MITRE ATT&CK® Cloud Detection Catalogue

All 10 shipped rules live in [`detection-rules/aws-cloudtrail/core_rules.yaml`](detection-rules/aws-cloudtrail/core_rules.yaml) and are validated against positive, negative, missing-field, 600-second window-boundary, and duplicate-idempotency fixtures in [`backend/tests/integration/test_detection_catalogue.py`](backend/tests/integration/test_detection_catalogue.py).

| Rule ID | Detection Name | Engine Mode | Default Severity | Base Conf. | MITRE ATT&CK® Cloud (v16.1) | Precision & False-Positive Guardrails |
| :--- | :--- | :--- | :---: | :---: | :--- | :--- |
| **`CS-AUTH-001`** | Repeated Failed Console Authentication | Sliding Window (`600s`) | `High` | `0.78` | `T1110`, `T1110.003` | Correlates `>= 5` failed `ConsoleLogin` events per `(principal_id, source_ip)`; per-workspace threshold & window overrides |
| **`CS-AUTH-002`** | Successful Console Login Without MFA | Single Event | `Medium` | `0.88` | `T1078.004` | Fires **only** when `mfa_authenticated == "false"`; SAML/SSO or omitted `MFAUsed` normalizes to `"unknown"` |
| **`CS-ROOT-001`** | AWS Root Account Activity | Single Event | `Critical` | `0.92` | `T1078.004` | Flags interactive/API `Root` actions while excluding AWS internal `AwsServiceEvent` notifications |
| **`CS-IAM-001`** | IAM Programmatic Access Key Creation | Single Event | `High` | `0.82` | `T1098.001` | Captures `CreateAccessKey` and correlates initiating actor vs. target `requestParameters.userName` |
| **`CS-IAM-002`** | Privilege-Modifying IAM Policy Operation | Single Event | `High` | `0.80` | `T1098.003`, `T1484.001` | Covers `Attach*Policy`, `Put*Policy`, `CreatePolicyVersion`, and `SetDefaultPolicyVersion` |
| **`CS-CT-001`** | CloudTrail Logging Impairment or Reconfiguration | Single Event | `Critical` | `0.86` | `T1562.008` | Detects `StopLogging`, `DeleteTrail`, `UpdateTrail`, and `PutEventSelectors` tampering |
| **`CS-IAM-003`** | Dangerous Role Trust-Policy Modification | Single Event | `High` | `0.81` | `T1098`, `T1199` | Inspects `UpdateAssumeRolePolicy` for wildcard principals (`*`) or external AWS account ARNs |
| **`CS-S3-001`** | Storage Bucket Public-Access or Policy Modification | Single Event | `High` | `0.76` | `T1530`, `T1562.007` | Tracks `DeleteBucketPublicAccessBlock`, `PutBucketPublicAccessBlock`, `PutBucketPolicy`, and `PutBucketAcl` |
| **`CS-STS-001`** | Suspicious or High-Privilege Role Assumption | Role Heuristics | `Medium` | `0.72` | `T1550.001` | Identifies cross-account or privileged/sensitive `AssumeRole`, `AssumeRoleWithSAML`, and `AssumeRoleWithWebIdentity` pivots |
| **`CS-IAM-010`** | High-Risk Administrative or Wildcard IAM Policy | Bounded IAM Posture | `High` | `0.85` | `T1078.004`, `T1098.003` | Evaluates managed/inline policies with `Explicit Deny > Allow` precedence; suppresses alerts when `Deny` overrides `*` |

---

## Bounded IAM Evaluator & Composite Risk Engine

### 1. Bounded Static IAM Policy Semantics (`backend/app/services/identity/evaluator.py`)
- **Evaluated Deterministically**: `Effect` (`Explicit Deny` overrides `Allow`), `Action` / `NotAction` wildcard matching, `Resource` / `NotResource`, role trust `Principal`, IAM Permissions Boundaries (effective intersection), and `Condition` operators `StringEquals`, `StringLike`, `Bool`, and `IpAddress`.
- **Transparent Uncertainty Badges**: External AWS Organizations SCPs, RCPs, VPC endpoint policies, and runtime session tags not present in imported snapshots are **never guessed** — affected attack-path edges carry explicit `partial_conditions` metadata in both the API and React Flow UI.

### 2. 6-Factor Explainable Composite Risk Model (`cs-risk-v1.0`)
CloudSentinel tracks **Severity**, **Rule Confidence**, and **Composite Risk (`1.0–100.0`)** as distinct dimensions:

| Factor | Max Weight | What It Measures |
| :--- | :---: | :--- |
| `finding_severity` | **35 pts** | Base rule severity (`Critical: 35`, `High: 26`, `Medium: 16`, `Low: 8`, `Informational: 3`) |
| `identity_privilege_level` | **18 pts** | Evaluated privilege tier of the initiating or affected IAM principal |
| `permission_breadth` | **16 pts** | Wildcard (`*:*`, `iam:*`, `sts:*`) and privilege-escalation action breadth |
| `sensitive_resource_exposure` | **14 pts** | Direct or transitive reachability to crown-jewel S3, KMS, or Secrets Manager assets |
| `high_risk_relationships` | **9 pts** | Connected `AssumeRole`, `PassRole`, or policy-mutation escalation edges |
| `evidence_and_context` | **8 pts** | Rule confidence combined with corroborating event count and root/wildcard indicators |

---

## Security Operations Console (9 Integrated Views)

1. **Executive Overview**: Workspace KPIs, risk distribution histogram, rule trigger volume chart, top risky principals, and ingestion health.
2. **Events Explorer**: Multi-facet CloudTrail & OCSF search (`outcome`, `service`, `region`, free-text) with an accessible OCSF `v1.1.0` + redacted raw JSON inspector modal.
3. **Findings Queue**: Filterable, allowlist-sortable alert queue displaying **Severity**, **Confidence**, and **Composite Risk Score** side by side.
4. **Investigation Centre**: Correlated ±2h principal timeline, attack-path blast radius, status lifecycle (`New` → `Acknowledged` → `Investigating` → `Resolved` / `False Positive`), responder assignment, timestamped analyst notes, and **CSV formula-injection-safe** + **JSON** incident exports.
5. **Identity Centre**: Normalized IAM users, roles, groups, crown-jewel resources, and effective policy evaluation breakdowns.
6. **Attack-Path Graph Studio**: Interactive **React Flow** topology distinguishing `direct` vs. `transitive` paths, highlighting escalation chains on click, surfacing `partial_conditions` badges, and exporting graph JSON.
7. **Detection Rules**: Live rule catalog with per-workspace enable/disable toggles, threshold/window overrides, and on-demand workspace re-scan.
8. **Data Sources & AWS Lab**: Multipart CloudTrail/OCSF/IAM uploads, 1-click synthetic attack-scenario loader, line-level dead-letter diagnostics, and opt-in read-only AWS STS/CloudTrail/IAM collection.
9. **Workspace, RBAC & Audit**: Multi-tenant workspace switcher/creator, data retention purge controls, RBAC user provisioning (`Administrator`, `Security Analyst`, `Viewer`), and append-only security audit trail.

---

## Defensive Security & Hardening Controls

| Control Domain | Implementation (`backend/app/core/`) |
| :--- | :--- |
| **Password & Session Cryptography** | **Argon2id** (`argon2-cffi`) password hashing; 256-bit session tokens stored only as **SHA-256 digests** in `user_sessions` (`HttpOnly`, `SameSite=Lax`, `Secure` in prod) |
| **CSRF & Brute-Force Defense** | Constant-time `hmac.compare_digest` double-submit `X-CSRF-Token` enforcement on all cookie-authenticated mutations + sliding-window login rate limiting (`429`) |
| **Tenant & RBAC Isolation** | Every query scopes by `workspace_id`; server-side `require_permission(...)` guards every route; verified by automated cross-workspace isolation tests |
| **Telemetry Secret Scrubbing** | Recursive redaction of AWS secret keys, session tokens, passwords, and bearer headers prior to DB storage and `structlog` emission |
| **AWS Read-Only Guardrail** | Disabled by default (`CLOUDSENTINEL_AWS_CONNECTOR_ENABLED=false`); zero credential persistence; `SafeReadOnlyAWSClient` blocks any API call outside its 20-action read-only allowlist |
| **Fail-Closed Production Startup** | Refuses to boot in `production` if `SECRET_KEY` is weak/default, `COOKIE_SECURE=false`, SQLite is used instead of PostgreSQL, or demo seeding is enabled |
| **HTTP Security Headers** | Enforces `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, and `X-Request-ID` / `X-Correlation-ID` tracing |

---

## Quick Start & Demo Walkthrough

### Option A: Docker Compose (PostgreSQL 16 + FastAPI + Next.js)
```bash
cp .env.example .env
# Edit .env to set strong POSTGRES_PASSWORD and CLOUDSENTINEL_SECRET_KEY (>=32 chars)
docker compose up --build -d      # docker-compose.override.yml seeds the synthetic demo on first boot
docker compose ps                 # wait for postgres (healthy) + backend + frontend
```
> Re-running `docker compose up` is safe: the demo seed is idempotent and never duplicates
> events or findings on restart. To reseed from scratch, drop the `postgres_data` volume.
- **Security Console**: `http://localhost:3000`
- **OpenAPI / Swagger Docs**: `http://localhost:8000/api/v1/docs`

### Option B: Local Developer Setup (No Docker Required)
```bash
./scripts/bootstrap_demo.sh

# Terminal 1 — FastAPI Backend
cd backend && ../.venv/bin/uvicorn app.main:app --host 0.0.0.0 --port 8000

# Terminal 2 — Next.js Security Console
cd frontend && npm ci && npm run dev -- --hostname 0.0.0.0 --port 3000
```

### Synthetic Demo Accounts (Local Development Only)
| RBAC Role | Email | Password | Permitted Actions |
| :--- | :--- | :--- | :--- |
| **Administrator** | `admin@cloudsentinel.local` | `Admin!CloudSentinel#2026` | Full workspace, member, rule tuning, retention purge, AWS connector & triage control |
| **Security Analyst** | `analyst@cloudsentinel.local` | `Analyst!CloudSentinel#2026` | Ingest telemetry, trigger scans, triage findings, write notes, export CSV/JSON reports |
| **Viewer** | `viewer@cloudsentinel.local` | `Viewer!CloudSentinel#2026` | Read-only access across dashboards, events, findings, attack graph, and report downloads |

### 5-Minute Blue-Team Investigation Walkthrough
1. Sign in as `admin@cloudsentinel.local` and open **Data Sources**.
2. Click **Load Full Attack Scenario (Events + OCSF + IAM)** (or upload [`sample-data/suspicious/cloudtrail_attack_scenario.json`](sample-data/suspicious/cloudtrail_attack_scenario.json) + [`sample-data/iam-inventory/aws_iam_posture.json`](sample-data/iam-inventory/aws_iam_posture.json)).
3. Inspect normalized events and OCSF `v1.1.0` class mappings in **Events Explorer**.
4. Open **Findings**, sort by **Composite Risk Score**, and click **Investigate →** on a `Critical` CloudTrail impairment (`CS-CT-001`) or Root/IAM escalation finding.
5. Inspect the correlated ±2h principal timeline, transition status to `Investigating`, assign a responder, add an investigation note, and download the **JSON** or **CSV** incident report.
6. Open **Attack Graph** to trace multi-hop `AssumeRole` / `PassRole` paths to sensitive S3 and Secrets Manager resources.

---

## Quality, SAST & CI Verification

Run the complete 6-stage quality and security suite locally:
```bash
./scripts/run_quality_gates.sh
```

| Gate | Tooling | Verified Result |
| :--- | :--- | :--- |
| **Python Lint & Strict Typing** | `ruff check app tests` · `mypy app` | `0` warnings / `0` errors across 27 modules |
| **SAST & Dependency CVE Scans** | `bandit -r app -ll` · `pip-audit` · `npm audit` | `0` SAST findings · `0` Python CVEs · `0` npm CVEs |
| **Database Migrations** | `alembic upgrade head` ↔ `downgrade base` | Verified reversible on PostgreSQL 16 & SQLite |
| **Backend Automated Tests** | `pytest --cov=app --cov-fail-under=80` | **22 passed** (`88.4%` line coverage) + **13** frozen prototype regression checks |
| **Frontend & Live E2E Tests** | `tsc --noEmit` · `eslint` · `vitest` · `playwright` | **7 Vitest** + **12-step Chromium Playwright E2E** passing in CI |

---

## Repository Layout

```text
CLOUDSENTINEL/
├── .github/                  # CI workflow, Dependabot, Issue Forms, PR template, CODEOWNERS
├── backend/                  # Python 3.11 FastAPI, SQLAlchemy 2.x, Alembic, engines & Pytest suite
├── frontend/                 # Next.js 16, React 19, TypeScript, Tailwind v4, React Flow & E2E tests
├── detection-rules/          # 10 YAML rules, MITRE ATT&CK v16.1 & OCSF v1.1.0 mappings, fixtures
├── sample-data/              # Synthetic CloudTrail baseline, attack scenario, OCSF & IAM snapshots
├── deploy/terraform/         # Least-privilege AWS IAM read-only role Terraform module
├── infrastructure/           # Production container & infrastructure reference manifests
├── legacy/prototype/         # Frozen single-file v0.1 prototype + 13 zero-dependency regression checks
├── scripts/                  # bootstrap_demo.sh and run_quality_gates.sh
└── docs/                     # Architecture, Threat Model, API, DB, Detection Spec, ADRs & Report
```

---

## Documentation & ADRs

- **Architecture & Data Flow**: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)
- **Threat Model & Trust Boundaries**: [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md)
- **Security Policy & Coordinated Disclosure**: [`SECURITY.md`](SECURITY.md)
- **Detection Catalogue & Risk Math**: [`docs/DETECTION_RULES.md`](docs/DETECTION_RULES.md) · [`docs/DETECTION_AND_RISK_SPEC.md`](docs/DETECTION_AND_RISK_SPEC.md)
- **REST API Reference (`/api/v1`)**: [`docs/API.md`](docs/API.md)
- **Database Schema & Tenant Isolation**: [`docs/DATABASE_DESIGN.md`](docs/DATABASE_DESIGN.md)
- **Read-Only AWS Connector & Terraform**: [`docs/AWS_INTEGRATION.md`](docs/AWS_INTEGRATION.md)
- **Testing & Verification Guide**: [`docs/TESTING.md`](docs/TESTING.md)
- **Deployment & Production Hardening**: [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md)
- **Architecture Decision Records**: [`docs/ADR/ADR-001-to-004.md`](docs/ADR/ADR-001-to-004.md)
- **Measured Engineering Report**: [`docs/ENGINEERING_REPORT.md`](docs/ENGINEERING_REPORT.md)

---

## Contributing, Governance & License

- Read [`CONTRIBUTING.md`](CONTRIBUTING.md) and [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) before submitting pull requests or detection rules.
- Cite this project in research using [`CITATION.cff`](CITATION.cff).
- Released under the [MIT License](LICENSE).
