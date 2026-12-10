# Deployment & Local Operations Guide

## 1. Single-Command Docker Compose Deployment (Recommended)

`docker-compose.yml` runs **PostgreSQL 16** (bound to `127.0.0.1:5432` only, never exposed publicly), the non-root **FastAPI backend** (`127.0.0.1:8000` with automatic `alembic upgrade head` healthcheck), and the non-root **Next.js frontend** (`3000` proxying `/api/v1/*` internally to `http://backend:8000`).

```bash
cp .env.example .env
# Generate strong secrets before starting:
#   python3 -c "import secrets; print(secrets.token_urlsafe(48))"
docker compose up --build -d
```

To seed the non-production synthetic demonstration dataset inside Docker:
```bash
docker compose exec backend python -m app.workers.cli seed-demo
```

---

## 2. Local Native Development (Without Docker)

```bash
./scripts/bootstrap_demo.sh

# Terminal 1 — FastAPI API Server
cd backend
../.venv/bin/uvicorn app.main:app --host 0.0.0.0 --port 8000

# Terminal 2 — Next.js Web Console
cd frontend
npm ci
npm run dev -- --hostname 0.0.0.0 --port 3000
```

---

## 3. Production Hardening Checklist

When deploying to production (`CLOUDSENTINEL_ENVIRONMENT=production`):
1. Terminate TLS 1.2+/1.3 at an ingress load balancer or reverse proxy (Nginx / ALB / Caddy).
2. Set `CLOUDSENTINEL_COOKIE_SECURE=true` and provide a cryptographically random `CLOUDSENTINEL_SECRET_KEY` (`>= 32` chars). Startup fails closed if either requirement is unmet.
3. Point `CLOUDSENTINEL_DATABASE_URL` to managed or dedicated PostgreSQL 16+ with encrypted storage and automated backups (SQLite is rejected in `production` mode).
4. Keep `CLOUDSENTINEL_SEED_DEMO_ON_STARTUP=false` and initialize the first administrator via the one-time `/api/v1/auth/bootstrap` flow.
5. Configure `CLOUDSENTINEL_CORS_ORIGINS` strictly to your HTTPS console origin.
