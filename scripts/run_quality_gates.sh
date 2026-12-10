#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

echo "==> [1/7] Backend Ruff Lint"
(cd "${ROOT_DIR}/backend" && "${ROOT_DIR}/.venv/bin/ruff" check app tests)

echo "==> [2/7] Backend Mypy Strict Type Check"
(cd "${ROOT_DIR}/backend" && "${ROOT_DIR}/.venv/bin/mypy" app)

echo "==> [3/7] Backend Bandit SAST & pip-audit"
(cd "${ROOT_DIR}/backend" && "${ROOT_DIR}/.venv/bin/bandit" -r app -ll -q && "${ROOT_DIR}/.venv/bin/pip-audit" -r requirements.lock)

echo "==> [4/7] Backend Pytest Suite (>=80% Coverage Gate)"
(cd "${ROOT_DIR}/backend" && "${ROOT_DIR}/.venv/bin/pytest" --cov=app --cov-fail-under=80 -v)

echo "==> [5/7] Frozen Prototype Regression Suite"
(cd "${ROOT_DIR}" && "${ROOT_DIR}/.venv/bin/python" -m pytest legacy/prototype -q)

echo "==> [6/7] Frontend TypeScript, ESLint & npm audit"
(cd "${ROOT_DIR}/frontend" && npx tsc --noEmit && npm run lint && npm audit --audit-level=moderate)

echo "==> [7/7] Frontend Vitest & Next.js Production Build"
(cd "${ROOT_DIR}/frontend" && npm test && npm run build)

echo "==> All CloudSentinel quality and security gates passed."
