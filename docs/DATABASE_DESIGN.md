# Database Schema & Persistence Architecture

CloudSentinel uses **SQLAlchemy 2.x** with **Alembic** migrations (`backend/migrations/versions/f1954e7f405d_initial_schema.py`), targeting **PostgreSQL 16** (`psycopg` v3) in Docker/production and supporting **SQLite** (with `PRAGMA foreign_keys=ON`) for single-command local verification.

---

## Normalized 18-Table Relational Model (`backend/app/models/entities.py`)

| # | Table Name | ORM Class | Primary Purpose & Key Constraints |
| :--- | :--- | :--- | :--- |
| 1 | `users` | `User` | Analyst/admin accounts (`id` UUID PK, unique `email`, Argon2id `password_hash`, `is_active`, UTC timestamps). |
| 2 | `roles` | `Role` | RBAC role definitions (`Administrator`, `Security Analyst`, `Viewer`) with permission arrays. |
| 3 | `workspaces` | `Workspace` | Tenant isolation boundary (`id` UUID PK, unique `slug`, `retention_days`). |
| 4 | `workspace_memberships` | `WorkspaceMembership` | Many-to-many join (`user_id`, `workspace_id`, `role_id`) with `UniqueConstraint("user_id", "workspace_id")` and `CASCADE` delete. |
| 5 | `user_sessions` | `UserSession` | Server-side sessions storing `token_hash` (SHA-256), `csrf_token`, `active_workspace_id`, `ip_address`, `expires_at`, `revoked_at`. |
| 6 | `login_attempts` | `LoginAttempt` | Sliding-window rate-limiting ledger indexed by `(email, ip_address, attempted_at)`. |
| 7 | `data_sources` | `DataSource` | Registered local upload streams and opt-in AWS connector sources per workspace. |
| 8 | `ingestion_jobs` | `IngestionJob` | Import lifecycle (`Pending`, `Processing`, `Completed`, `Completed with errors`, `Failed`) and record counters. |
| 9 | `cloud_events` | `CloudEvent` | Canonical + OCSF `v1.1.0` normalized events with `UniqueConstraint("workspace_id", "event_fingerprint")` for idempotent deduplication and composite indexes on `(workspace_id, event_time)`, `(workspace_id, event_name)`, and `(workspace_id, principal_id)`. |
| 10 | `detection_rules` | `DetectionRuleModel` | Workspace-scoped rule state (`enabled`, `threshold_override`, `window_seconds_override`, `last_triggered_at`). |
| 11 | `rule_versions` | `RuleVersion` | Immutable revision history tracking YAML rule definition hashes and versions. |
| 12 | `findings` | `Finding` | Deterministic alerts with separate `severity`, `confidence`, `risk_score`, `risk_breakdown`, `status`, `assigned_to_user_id`, and `UniqueConstraint("workspace_id", "dedup_key")`. |
| 13 | `finding_evidence` | `FindingEvidence` | Join table linking `Finding` records to exact triggering `CloudEvent` rows (`CASCADE` delete). |
| 14 | `investigation_notes` | `InvestigationNote` | Analyst notes, triage hypotheses, and remediation steps attributed to `author_user_id`. |
| 15 | `identity_entities` | `IdentityEntity` | Normalized IAM users, roles, groups, accounts, and sensitive resources (`UniqueConstraint("workspace_id", "arn")`). |
| 16 | `iam_policies` | `IAMPolicyRecord` | Managed and inline IAM policies with bounded evaluator output (`is_high_risk`, `evaluation_summary`). |
| 17 | `graph_relationships` | `GraphRelationship` | Directed edges (`member_of`, `attached_policy`, `can_assume_role`, `grants_access`, `can_escalate`) powering Attack Graph paths. |
| 18 | `audit_events` & `system_settings` | `AuditEvent`, `SystemSetting` | Immutable workspace audit trail indexed by `(workspace_id, created_at)` plus workspace key/value preferences (`18` core domain models total; `19` physical tables including `login_attempts`). |

---

## Isolation, Idempotency & Query Discipline

1. **Strict Workspace Boundary**: Every workspace-scoped query filters by `workspace_id == ctx.workspace.id`. Cross-workspace access attempts are tested in `backend/tests/api/test_api_security_and_workflows.py` and rejected with `404`/`403`.
2. **Idempotent Imports**: Re-uploading the same CloudTrail export computes identical `event_fingerprint` digests and `Finding.dedup_key` values, incrementing `duplicate_records` without creating duplicate events or duplicate alerts.
3. **Eager Joins Over N+1 Loops**: Member listings, workspace listings, and rule version counts use SQL `JOIN` / `GROUP BY` aggregations rather than per-row queries.
4. **Reversible Migrations**: Verified via `alembic upgrade head && alembic downgrade base && alembic upgrade head`.
