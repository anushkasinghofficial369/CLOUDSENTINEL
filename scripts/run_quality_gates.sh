#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

echo "==> [1/6] Backend Ruff Lint"
(cd "${ROOT_DIR}/backend" && "${ROOT_DIR}/.venv/bin/ruff" check app tests)

echo "==> [2/6] Backend Mypy Strict Type Check"
(cd "${ROOT_DIR}/backend" && "${ROOT_DIR}/.venv/bin/mypy" app)

echo "==> [3/6] Backend Bandit SAST & pip-audit"
(cd "${ROOT_DIR}/backend" && "${ROOT_DIR}/.venv/bin/bandit" -r app -ll -q && "${ROOT_DIR}/.venv/bin/pip-audit" -r requirements.lock)

echo "==> [4/6] Backend Pytest Suite (>=80% Coverage Gate)"
(cd "${ROOT_DIR}/backend" && "${ROOT_DIR}/.venv/bin/pytest" --cov=app --cov-fail-under=80 -v)

echo "==> [5/6] Frontend TypeScript, ESLint & npm audit"
(cd "${ROOT_DIR}/frontend" && npx tsc --noEmit && npm run lint && npm audit --audit-level=moderate)

echo "==> [6/6] Frontend Vitest & Next.js Production Build"
(cd "${ROOT_DIR}/frontend" && npm test && npm run build)

echo "==> All CloudSentinel quality and security gates passed."
