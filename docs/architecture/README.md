# CloudSentinel Architecture & Data Flow

## 1. Purpose & Design Philosophy
CloudSentinel is an open-source, defensive **Cloud Identity Threat Detection & Attack-Path Intelligence Platform** focused on AWS CloudTrail, OCSF v1.1.0 telemetry, and AWS IAM configuration posture.

Core architectural invariants:
- **Deterministic Verdicts Only**: Every security finding and potential attack path is produced by deterministic, versioned rules and graph algorithms — never by probabilistic LLM verdicting.
- **Evidence vs. Exploitability Discipline**: Detections represent suspicious telemetry patterns requiring analyst review; attack paths represent statically derived potential reachability under bounded policy semantics, never confirmed exploitability.
- **Workspace Isolation & Least Privilege**: Every tenant resource (`DataSource`, `IngestionJob`, `CloudEvent`, `Finding`, `InvestigationNote`, `IamEntity`, `IamPolicy`, `AttackPathEdge`, `AuditEvent`) is scoped by `workspace_id` and enforced on the backend via RBAC dependencies.

## 2. Monorepo Structure
```text
CLOUDSENTINEL/
├── backend/                     # Python 3.11 + FastAPI + SQLAlchemy 2.x + Alembic
│   ├── app/
│   │   ├── api/v1/              # Auth, Workspaces, Ingestion, Events, Findings, Intelligence
│   │   ├── core/                # Config, Argon2id/CSRF/Session security, Structlog redaction, DB
│   │   ├── models/              # 18 normalized SQLAlchemy 2.x ORM tables
│   │   ├── repositories/        # Immutable audit trail & RBAC role definitions
│   │   ├── schemas/             # Strict Pydantic v2 request/response contracts
│   │   ├── services/            # Normalization, Detection, IAM Evaluator, Attack Graph, Risk, AWS
│   │   └── workers/             # Deterministic CLI & non-production synthetic demo seeder
│   ├── migrations/              # Reversible Alembic schema migrations
│   └── tests/                   # Unit, Integration, API, RBAC & Workspace-Isolation suites
├── frontend/                    # Next.js 16 + React 19 + TypeScript + Tailwind v4 + React Flow
│   ├── src/
│   │   ├── app/                 # App Router shell & global theme tokens
│   │   ├── components/          # Providers, Login/Bootstrap gateway, UI primitives, Shell
│   │   ├── features/            # All 9 operational, intelligence, and admin views
│   │   └── lib/                 # Relative /api/v1 client with automatic CSRF header injection
│   └── e2e/                     # Playwright 12-step browser workflow spec
├── detection-rules/             # Versioned YAML ruleset + MITRE ATT&CK v16.1 / OCSF v1.1 mappings
├── sample-data/                 # Synthetic normal/suspicious CloudTrail, OCSF, and IAM fixtures
├── deploy/terraform/            # Optional least-privilege read-only AWS IAM role module
└── docs/                        # Architecture, Threat Model, Detection Spec, AWS Setup, ADRs, Report
```

## 3. End-to-End Processing Pipeline
1. **Ingestion (`app/services/ingestion/pipeline.py`)**: Validates upload size (`<= 25 MB`), media type, and JSON/JSONL structure; tracks malformed records per job (`Pending` → `Processing` → `Completed` / `Completed with errors` / `Failed`).
2. **Redaction & OCSF Normalization (`app/services/normalization/normalizer.py`)**: Recursively strips secret keys/tokens, masks access keys, preserves missing MFA evidence as `unknown` (never conflating missing fields with `MFAUsed == "No"`), computes a stable SHA-256 deduplication fingerprint, and maps each event to OCSF v1.1.0 (`3002` Authentication, `3001` Account Change, `3005` API Activity, `6003` API Activity).
3. **Deterministic Detection Engine (`app/services/detection/engine.py`)**: Evaluates enabled YAML rules (`CS-AWS-CT-001` through `CS-AWS-IAM-010`) with single-event predicates, sliding time-window threshold correlation, and static IAM policy inspection.
4. **Explainable Risk Scoring (`app/services/risk/scorer.py`)**: Computes a separate weighted `0–100` composite risk score alongside rule severity and rule confidence, exposing every factor's weight, contribution, evidence, and assumptions.
5. **Bounded IAM Evaluator & Attack Graph (`app/services/identity/evaluator.py`, `app/services/attack_graph/builder.py`)**: Parses users, roles, groups, policies, trust policies, and boundaries; enforces explicit `Deny` precedence over `Allow`; labels unsupported conditions (`partial_conditions`) honestly; and constructs direct and multi-hop (`AssumeRole`, `PassRole`, policy-mutation) paths for interactive React Flow inspection.
