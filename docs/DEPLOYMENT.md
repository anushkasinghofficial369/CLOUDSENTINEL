# Running and deployment safety

## Local use

```sh
python app.py
# http://localhost:8000
```

Python 3.11+, no external packages required. `PORT` selects the listener port and `CLOUDSENTINEL_DB` selects the SQLite file. Since the server binds `0.0.0.0` for the Arena preview, any environment routing to it can reach unauthenticated write endpoints. Use only the isolated preview/local environment and do not publish this build.

## Public deployment status
No production Docker image, PostgreSQL service, TLS, authentication, migration system, reverse proxy, secret management, deployment pipeline, or public domain provisioning is present. A public deployment must not be made from this version. Before deployment implement authentication/RBAC/CSRF, authorization and tenant tests, production database and migrations, TLS and network boundaries, rate limiting, structured safe logging, backups/retention, vulnerability scanning, and operational monitoring.
