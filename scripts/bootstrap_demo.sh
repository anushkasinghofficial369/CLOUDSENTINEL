#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
echo "==> Bootstrapping CloudSentinel local demo in ${ROOT_DIR}"

if [ ! -d "${ROOT_DIR}/.venv" ]; then
  python3 -m venv "${ROOT_DIR}/.venv"
fi

"${ROOT_DIR}/.venv/bin/pip" install --upgrade pip
"${ROOT_DIR}/.venv/bin/pip" install -r "${ROOT_DIR}/backend/requirements.lock"

pushd "${ROOT_DIR}/backend" >/dev/null
"${ROOT_DIR}/.venv/bin/alembic" upgrade head
"${ROOT_DIR}/.venv/bin/python" -m app.workers.cli seed-demo
popd >/dev/null

echo "==> Database migrated and synthetic demo seeded."
echo "    Start API: cd backend && ../.venv/bin/uvicorn app.main:app --host 0.0.0.0 --port 8000"
echo "    Start UI : cd frontend && npm ci && npm run dev -- --hostname 0.0.0.0 --port 3000"
