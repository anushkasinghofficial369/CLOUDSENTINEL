# Changelog

All notable changes to CloudSentinel are documented in this file.

## [1.0.0] - 2026-12-08

### Added
- **Full-Stack Modular Architecture**: FastAPI + SQLAlchemy 2.x + Alembic + PostgreSQL/SQLite backend (`backend/`) paired with Next.js 16 + React 19 + TypeScript + Tailwind v4 + TanStack Query + React Flow + Recharts frontend (`frontend/`).
- **Authentication, Session Security & RBAC**: Argon2id password hashing, SHA-256 hashed `HttpOnly` server-side sessions, double-submit `X-CSRF-Token` protection, login rate limiting, initial admin bootstrap, production fail-closed config validation, and server-side RBAC (`Administrator`, `Security Analyst`, `Viewer`) with strict `workspace_id` isolation across 18 tables.
- **Ingestion & OCSF v1.1.0 Normalization Engine**: Multipart and JSON/JSONL ingestion for AWS CloudTrail (`Records` array, single object, JSONL) and OCSF `v1.1.0` events, recursive secret redaction, SHA-256 idempotent event fingerprinting, malformed-record job accounting (`Pending`, `Processing`, `Completed`, `Completed with errors`, `Failed`), and distinct `unknown` MFA handling.
- **Deterministic YAML Detection Catalogue**: 10 versioned rules (`CS-AUTH-001` through `CS-IAM-010`) mapped to MITRE ATT&CK® Cloud Matrix `v16.1` with sliding-window threshold correlation, workspace enable/disable controls, threshold/window overrides, and positive/negative test fixtures.
- **Bounded IAM Policy Evaluator & Interactive Attack Graph**: Normalized IAM users, roles, groups, policies, trust policies, and boundaries (`Explicit Deny > Allow`), direct vs. transitive (`AssumeRole`, `PassRole`, policy-mutation) path discovery, explicit `partial_conditions` uncertainty labeling, React Flow visualization, and JSON graph export.
- **Explainable Risk Scoring & Investigation Centre**: Separate rule severity, confidence, and weighted `0–100` composite risk breakdown; ±2h correlated principal timeline; status lifecycle (`New`, `Acknowledged`, `Investigating`, `Resolved`, `False Positive`); responder assignment; analyst notes; and formula-injection-safe CSV & JSON incident report exports.
- **Opt-In Read-Only AWS Connector**: Boto3 credential-chain integration disabled by default, storing zero AWS credentials, backed by a unit-tested 25-operation read-only allowlist and optional Terraform IAM role module.
- **DevSecOps & Documentation**: Non-root backend/frontend `Dockerfile`s, `docker-compose.yml` with PostgreSQL 16 healthchecks, GitHub Actions CI pipeline (`.github/workflows/ci.yml`), scripts, ADRs, and full technical documentation suite.

## [1.1.0] - 2026-12-10

### Added
- **Console Error Boundary**: A rendering fault in one analyst view now degrades to a recoverable
  alert with in-place retry instead of blanking the entire security console (`frontend/src/components/error-boundary.tsx`).
- **App Icon & Viewport Metadata**: Shield favicon (`frontend/src/app/icon.svg`), `applicationName`,
  `themeColor`, and `noindex` robots metadata for the console.
- **Inline IAM Policy Collection**: The opt-in read-only AWS connector now pulls embedded
  (`inlinePolicies`) documents and group memberships (`list_groups_for_user`) so an identity that
  looks narrowly scoped through managed policies but carries an embedded `*:*` document still
  reaches the policy evaluator and Attack Graph.
- **Compose Developer Overlay**: `docker-compose.override.yml` seeds the synthetic dataset on first
  boot, and a repository-wide `.dockerignore` keeps local state and secrets out of image builds.

### Changed
- **Allowlist / Terraform / Docs Alignment**: `READ_ONLY_AWS_ALLOWLIST` advertises the documented
  25 operations (`assume_role`, `describe_trails`, `get_trail_status`, `get_group`,
  `list_groups_for_user`, `list_group_policies`, `get_group_policy`, `get_account_authorization_details`)
  and the Terraform module plus `REQUIRED_IAM_PERMISSIONS` now match it exactly. `assume_role` is
  routed through the same `SafeReadOnlyAWSClient` guard instead of a raw boto3 client.
- **Future-Proof Backend Packaging**: `backend/pyproject.toml` now uses the PEP 639 license
  expression (`license = "MIT"`, `license-files`) with `setuptools>=77`, so `pip install -e ".[dev]"`
  works on both legacy and current setuptools.
- **Idempotent Demo Seeding**: restarting with `CLOUDSENTINEL_SEED_DEMO_ON_STARTUP=true` no longer
  re-ingests fixtures on every boot when telemetry already exists.
- **Repository Hygiene**: the original single-file prototype moved to `legacy/prototype/` (with its
  own README and 13 regression checks), duplicate `docs/*/README.md` mirrors removed, and CI badge
  now tracks the default branch.

### Fixed
- `pip install -e ".[dev]"` failing package metadata generation under older setuptools
  (`project.license` as a bare string).
- CI coverage-gate documentation drift (test counts and allowlist size now match the suite).
