# CloudSentinel

**Enterprise-Grade Open-Source Cloud Identity Threat Detection & Attack-Path Intelligence Platform for AWS**

[![License: MIT](https://img.shields.io/badge/License-MIT-teal.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB)](backend/pyproject.toml)
[![Next.js 16](https://img.shields.io/badge/Next.js-16.5-000000)](frontend/package.json)
[![OCSF v1.1.0](https://img.shields.io/badge/OCSF-v1.1.0-0ea5e9)](detection-rules/framework_mappings.yaml)
[![MITRE ATT&CK v16.1](https://img.shields.io/badge/MITRE%20ATT%26CK%20Cloud-v16.1-dc2626)](detection-rules/framework_mappings.yaml)

---

## 1. Problem Statement & Product Positioning

Modern cloud breaches rarely start with network exploits — they pivot through **compromised IAM principals, long-lived access keys, over-permissive policies, modified role trust relationships, and impaired CloudTrail logging**. Security teams often struggle to correlate raw CloudTrail JSON events with static IAM privilege-escalation paths without deploying heavyweight, proprietary SIEM/CSPM suites.

**CloudSentinel** bridges **Identity Threat Detection & Response (ITDR)**, **CloudTrail/OCSF Security Analytics**, **Bounded IAM Posture & Attack-Path Intelligence**, and **Incident Investigation** in one transparent, self-hosted platform:
- **Deterministic & Explainable**: Zero LLM alert verdicting. Every finding cites exact normalized events, YAML rule versions, MITRE ATT&CK® Cloud techniques, confidence rationale, and a separate weighted `0–100` risk breakdown.
- **Honest Analytical Scope**: Detections are presented as structured triage leads rather than confirmed breaches; IAM attack paths represent potential static reachability (`evaluated_allow` vs. `partial_conditions`), never overstated as guaranteed exploitability; missing MFA fields normalize to `unknown` rather than false "MFA disabled" claims.
- **Offline-First with Opt-In Read-Only AWS Integration**: Runs completely locally on synthetic or exported datasets with zero AWS credentials required, while providing an optional, strictly allowlisted read-only Boto3 connector.

> Note: CloudSentinel is a focused open-source defensive security platform and does not claim to replace full multi-cloud enterprise SIEM/CSPM suites or hold formal compliance certifications.

---

## 2. System Architecture

```text
  AWS CloudTrail JSON / JSONL        OCSF v1.1.0 Events        IAM Inventory / Opt-In Boto3
               \                             |                             /
                +----------------------------+----------------------------+
                                             |
                                             v
                     [1. Ingestion & Validation Pipeline (Size/Schema)]
                                             |
                                             v
                  [2. Secret Redaction & Canonical + OCSF v1.1 Normalizer]
                                             |
                                             v
                  [3. Workspace-Isolated Store (PostgreSQL 16 / SQLite)]
                                    /                 \
                                   v                   v
            [4. Deterministic YAML Detection]   [5. Bounded IAM Policy Evaluator]
            (Single-Event + Window Threshold)   (Explicit Deny > Allow + Boundaries)
                                   \                   /
                                    v                 v
             [6. Security Findings] <---> [7. Interactive Attack-Path Graph]
                                    \                 /
                                     v               v
                  [8. Explainable Composite Risk Scorer (0–100 Breakdown)]
                                             |
                                             v
               [9. Investigation Centre, RBAC Console & JSON/CSV Reporting]
```

---

## 3. Technology Stack

| Layer | Technologies |
| :--- | :--- |
| **Backend** | Python 3.11, FastAPI, Pydantic v2, SQLAlchemy 2.x, Alembic, PostgreSQL 16 (`psycopg` v3) / SQLite, `argon2-cffi`, Boto3, Structlog, Pytest |
| **Frontend** | Next.js 16 (App Router), React 19, TypeScript 5, Tailwind CSS v4, TanStack Query v5, React Flow (`@xyflow/react`), Recharts, Lucide Icons |
| **Quality & Security** | Ruff, Mypy, Bandit, `pip-audit`, ESLint 9, Vitest, Testing Library, Playwright, `npm audit` |
| **Infrastructure** | Non-root Dockerfiles, Docker Compose, GitHub Actions CI, optional Terraform read-only AWS IAM module |

---

## 4. Complete Feature Matrix (9 Views)

1. **Overview**: Workspace KPIs, composite risk distribution chart, rule trigger volume chart, recent normalized events, top risky identities, and recent ingestion jobs.
2. **Events Explorer**: Searchable, paginated CloudTrail/OCSF store with outcome/region/service facets and an OCSF `v1.1.0` + redacted raw JSON inspector modal.
3. **Findings**: Filterable, allowlist-sortable alert queue displaying separate **Severity**, **Confidence**, and **Composite Risk Score**.
4. **Investigation Centre**: Correlated ±2h principal timeline, attack-path context, status workflow (`New`, `Acknowledged`, `Investigating`, `Resolved`, `False Positive`), responder assignment, timestamped analyst notes, and formula-injection-safe **CSV & JSON report exports**.
5. **Identity Centre**: Normalized IAM users, roles, groups, sensitive resources, and evaluated managed/inline policies with privilege-escalation explanations.
6. **Attack Graph**: Interactive **React Flow** topology distinguishing `direct` vs. `transitive` (`AssumeRole`, `PassRole`, policy-mutation) paths, highlighting paths on selection, badging `partial_conditions` uncertainty, and exporting graph JSON.
7. **Detection Rules**: 10 YAML rules (`CS-AWS-CT-001` – `CS-AWS-IAM-010`) with workspace enable/disable controls, threshold/window overrides, and manual workspace re-scan.
8. **Data Sources**: Multipart CloudTrail/OCSF/IAM uploads, 1-click synthetic demonstration dataset loader, line-level malformed record diagnostics, and opt-in STS/CloudTrail/IAM read-only AWS collection.
9. **Settings & Audit**: Multi-workspace switcher & workspace creation, retention window policy & manual purge, RBAC member management (`Administrator`, `Security Analyst`, `Viewer`), and paginated immutable security audit log.

---

## 5. Quick Start & Local Demo Walkthrough

### Option A: Docker Compose (PostgreSQL 16 + FastAPI + Next.js)
```bash
cp .env.example .env
# Edit .env to set non-default POSTGRES_PASSWORD and CLOUDSENTINEL_SECRET_KEY
docker compose up --build -d
docker compose exec backend python -m app.workers.cli seed-demo
```
- **Web Console**: `http://localhost:3000`
- **OpenAPI / Swagger UI**: `http://localhost:8000/api/v1/docs`

### Option B: Native Local Development
```bash
./scripts/bootstrap_demo.sh

# Terminal 1 — API Server
cd backend && ../.venv/bin/uvicorn app.main:app --host 0.0.0.0 --port 8000

# Terminal 2 — Web UI
cd frontend && npm ci && npm run dev -- --hostname 0.0.0.0 --port 3000
```

### Synthetic Demo Accounts (Development Mode Only)
| RBAC Role | Email | Password | Capabilities |
| :--- | :--- | :--- | :--- |
| **Administrator** | `admin@cloudsentinel.local` | `Admin!CloudSentinel#2026` | Full workspace, member, rule, retention, AWS, and triage administration |
| **Security Analyst** | `analyst@cloudsentinel.local` | `Analyst!CloudSentinel#2026` | Upload telemetry, run scans, triage findings, add notes, export reports |
| **Viewer** | `viewer@cloudsentinel.local` | `Viewer!CloudSentinel#2026` | Read-only access across dashboards, events, findings, graph, and exports |

### End-to-End Demo Scenario
1. Sign in as `admin@cloudsentinel.local`.
2. Open **Data Sources** and click **Load Full Attack Scenario (Events + OCSF + IAM)** (or upload `sample-data/suspicious/cloudtrail_attack_scenario.json` and `sample-data/iam-inventory/aws_iam_posture.json`).
3. Inspect normalized events and OCSF `v1.1.0` payloads in **Events Explorer**.
4. Open **Findings**, sort by **Composite Risk Score**, and click **Investigate →** on the root/privilege-escalation or CloudTrail impairment alert.
5. Review the ±2h timeline, update status to `Investigating`, assign a responder, save an analyst note, and click **Export JSON Report** / **Export CSV Report**.
6. Open **Attack Graph** to trace multi-hop `AssumeRole` / `PassRole` escalation paths to sensitive production S3/Secrets Manager assets.

---

## 6. Running Tests & Security Gates

Run every backend and frontend gate with a single command:
```bash
./scripts/run_quality_gates.sh
```

---

## 7. Known Limitations & Future Roadmap

### Current Documented Limitations
- **Bounded Static IAM Evaluation**: Supports `Allow`/`Deny` (`Explicit Deny` wins), `Action`/`NotAction`, `Resource`/`NotResource`, `Principal`, permission boundaries, and `StringEquals`/`StringLike`/`Bool`/`IpAddress` conditions. External AWS Organizations SCPs, RCPs, and VPC endpoint policies are not evaluated unless included in imported snapshots; paths involving unsupported conditions are explicitly labeled `partial_conditions`.
- **CloudTrail `LookupEvents` Window**: AWS `LookupEvents` returns management events (up to 90 days) and excludes high-volume S3/Lambda data events unless exported as CloudTrail log files.
- **Single-Provider Initial Scope**: Focused deeply on AWS CloudTrail, OCSF `v1.1.0`, and AWS IAM.

### Roadmap Extensions
- **Multi-Cloud Identity & Telemetry**: Microsoft Entra ID / Azure Activity Logs and GCP Cloud Audit Logs + IAM bindings.
- **Advanced Detection Engineering**: Behavioural baseline anomaly scoring alongside deterministic rules, plus CI rule-pack benchmarking.
- **Cryptographic Asset & Post-Quantum Readiness Inventory**: Discovery of KMS/ACM/TLS key algorithms and tracking of post-quantum migration readiness (inventory/readiness tracking, not claiming "quantum-proof" security).
- **Enterprise Integrations**: OIDC/SAML SSO, webhook/Jira/PagerDuty ticketing dispatch, and streaming S3/SQS event ingestion workers.

---

## 8. Documentation Suite

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — Modular architecture & pipeline data flow
- [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) — Assets, trust boundaries, attack surfaces & mitigations
- [`SECURITY.md`](SECURITY.md) — Security controls & vulnerability disclosure policy
- [`docs/API.md`](docs/API.md) — Versioned `/api/v1` REST API contract
- [`docs/DATABASE_DESIGN.md`](docs/DATABASE_DESIGN.md) — 18-model PostgreSQL/SQLAlchemy schema & isolation rules
- [`docs/DETECTION_RULES.md`](docs/DETECTION_RULES.md) & [`docs/DETECTION_AND_RISK_SPEC.md`](docs/DETECTION_AND_RISK_SPEC.md) — 10 YAML rules, OCSF `v1.1.0` & MITRE ATT&CK `v16.1` mappings, and risk scoring math
- [`docs/AWS_INTEGRATION.md`](docs/AWS_INTEGRATION.md) — Opt-in read-only Boto3 connector & Terraform setup
- [`docs/TESTING.md`](docs/TESTING.md) — Unit, integration, RBAC, isolation, and E2E test suites
- [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md) — Docker Compose & production hardening guide
- [`docs/ADR/ADR-001-to-004.md`](docs/ADR/ADR-001-to-004.md) — Architecture Decision Records
- [`docs/ENGINEERING_REPORT.md`](docs/ENGINEERING_REPORT.md) — Complete engineering report with measured coverage and security scan outputs
- [`CONTRIBUTING.md`](CONTRIBUTING.md) & [`CHANGELOG.md`](CHANGELOG.md)
