# Changelog

All notable changes to CloudSentinel are documented in this file.

## [1.0.0] - 2026-12-08

### Added
- **Full-Stack Modular Architecture**: FastAPI + SQLAlchemy 2.x + Alembic + PostgreSQL/SQLite backend (`backend/`) paired with Next.js 16 + React 19 + TypeScript + Tailwind v4 + TanStack Query + React Flow + Recharts frontend (`frontend/`).
- **Authentication, Session Security & RBAC**: Argon2id password hashing, SHA-256 hashed `HttpOnly` server-side sessions, double-submit `X-CSRF-Token` protection, login rate limiting, initial admin bootstrap, production fail-closed config validation, and server-side RBAC (`Administrator`, `Security Analyst`, `Viewer`) with strict `workspace_id` isolation across 18 tables.
- **Ingestion & OCSF v1.1.0 Normalization Engine**: Multipart and JSON/JSONL ingestion for AWS CloudTrail (`Records` array, single object, JSONL) and OCSF `v1.1.0` events, recursive secret redaction, SHA-256 idempotent event fingerprinting, malformed-record job accounting (`Pending`, `Processing`, `Completed`, `Completed with errors`, `Failed`), and distinct `unknown` MFA handling.
- **Deterministic YAML Detection Catalogue**: 10 versioned rules (`CS-AWS-CT-001` through `CS-AWS-IAM-010`) mapped to MITRE ATT&CK® Cloud Matrix `v16.1` with sliding-window threshold correlation, workspace enable/disable controls, threshold/window overrides, and positive/negative test fixtures.
- **Bounded IAM Policy Evaluator & Interactive Attack Graph**: Normalized IAM users, roles, groups, policies, trust policies, and boundaries (`Explicit Deny > Allow`), direct vs. transitive (`AssumeRole`, `PassRole`, policy-mutation) path discovery, explicit `partial_conditions` uncertainty labeling, React Flow visualization, and JSON graph export.
- **Explainable Risk Scoring & Investigation Centre**: Separate rule severity, confidence, and weighted `0–100` composite risk breakdown; ±2h correlated principal timeline; status lifecycle (`New`, `Acknowledged`, `Investigating`, `Resolved`, `False Positive`); responder assignment; analyst notes; and formula-injection-safe CSV & JSON incident report exports.
- **Opt-In Read-Only AWS Connector**: Boto3 credential-chain integration disabled by default, storing zero AWS credentials, backed by a unit-tested 20-operation read-only allowlist and optional Terraform IAM role module.
- **DevSecOps & Documentation**: Non-root backend/frontend `Dockerfile`s, `docker-compose.yml` with PostgreSQL 16 healthchecks, GitHub Actions CI pipeline (`.github/workflows/ci.yml`), scripts, ADRs, and full technical documentation suite.
