# Testing & Quality Engineering Guide

CloudSentinel enforces automated unit, integration, API security, workspace-isolation, frontend component, and live full-stack workflow tests.

---

## 1. Backend Test Suite (`backend/tests/`)

Run all backend tests with line-coverage measurement:
```bash
cd backend
../.venv/bin/pytest --cov=app --cov-fail-under=80 --cov-report=term-missing -v
```

Test modules:
- `tests/unit/test_core_and_engines.py` — Argon2id hashing, production fail-closed settings validation, secret redaction, CloudTrail/OCSF normalization, missing-MFA `unknown` handling, bounded IAM policy evaluator (`Deny > Allow`, `NotAction`, `Condition` subset), composite risk scorer, and AWS read-only allowlist rejection (`DisallowedAWSOperationError`).
- `tests/integration/test_detection_catalogue.py` — Positive, negative, threshold-window, and duplicate-suppression tests across all 10 YAML detection rules (`CS-AUTH-001` through `CS-IAM-010`), plus false-positive check against `sample-data/normal/cloudtrail_baseline.json`.
- `tests/api/test_api_security_and_workflows.py` — Session login/logout, CSRF enforcement (`403` without `X-CSRF-Token`), login rate limiting (`429`), strict cross-workspace isolation (`Workspace A` vs `Workspace B`), RBAC `Viewer` write rejection (`403`), malformed JSONL partial error tracking, attack-path graph generation, and JSON/CSV report export.
- `tests/api/test_admin_and_lifecycle.py` — Initial bootstrap (`409` on repeat), member creation/role changes/self-demotion protection, retention policy & purge, rule enable/disable & manual scan, responder assignment, STS verification, and operational health endpoints.

---

## 2. Static Analysis & Dependency Audits

```bash
# Python lint, strict typing, SAST, and CVE audit
cd backend
../.venv/bin/ruff check app tests
../.venv/bin/mypy app
../.venv/bin/bandit -r app -ll -q
../.venv/bin/pip-audit

# TypeScript, ESLint, and npm CVE audit
cd ../frontend
npx tsc --noEmit
npm run lint
npm audit --audit-level=moderate
```

---

## 3. Frontend & End-to-End Verification (`frontend/`)

1. **Component & Security Helper Suite (`src/__tests__/ui-and-security.test.tsx`)**: Tests severity/status/risk badges, empty/error states, pagination boundaries, and CSRF cookie extraction.
2. **Live 12-Step Full-Stack Workflow (`src/__tests__/live-fullstack-workflow.test.tsx`)**: Drives the real React application against the live running Next.js (`:3000`) proxy and FastAPI (`:8000`) backend through sign-in, synthetic dataset ingestion, OCSF event inspection, finding triage, status updates, analyst notes, JSON/CSV report exports, Identity Centre, Attack Graph, and read-only `Viewer` RBAC enforcement.
3. **Playwright Browser Suite (`frontend/e2e/cloudsentinel-workflow.spec.ts`)**: Full Chromium browser test configured in `frontend/playwright.config.ts` and `.github/workflows/ci.yml`.

4. **Frozen Prototype Regression Suite (`legacy/prototype/`)**: 13 zero-dependency `unittest` checks
   pinning the original analytical invariants (explicit `Deny` never becomes an allow, missing MFA
   stays `unknown`, ten-minute sliding-window boundaries, idempotent detection re-runs).

```bash
python3 -m pytest legacy/prototype -q     # or: cd legacy/prototype && python3 -m unittest discover -v
```
