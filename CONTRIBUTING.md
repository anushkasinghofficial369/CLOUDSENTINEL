# Contributing to CloudSentinel

Thank you for contributing to CloudSentinel. Because CloudSentinel is a defensive security platform, every change must meet strict explainability, security, and testing standards.

## Core Engineering Rules

1. **Synthetic Data Only**: Never commit real AWS account IDs, customer CloudTrail logs, access keys, session tokens, or proprietary rules.
2. **Deterministic Detections Only**: Detection rules under `detection-rules/` must be deterministic, versioned, and mapped to verifiable MITRE ATT&CK® Cloud Matrix techniques and OCSF `v1.1.0` classes. Every new or modified rule requires positive, negative, missing-field, and duplicate-idempotency test fixtures.
3. **Honest Analytical Claims**: Never present static IAM reachability as a confirmed exploitable attack path, and never conflate missing CloudTrail fields (such as omitted `MFAUsed`) with explicit negative evidence.
4. **Backend-Enforced Security**: Any new endpoint must enforce workspace scoping (`ctx.workspace.id`), RBAC (`require_permission(...)`), Pydantic schema validation, and audit logging on state mutations.

## Pre-Submission Verification Checklist

Run the full quality gate script from the repository root before opening a pull request:

```bash
./scripts/run_quality_gates.sh
```

This verifies:
- `ruff check app tests` (0 lint errors)
- `mypy app` (0 strict typing errors)
- `bandit -r app -ll -q` & `pip-audit` (0 SAST / dependency vulnerabilities)
- `pytest --cov=app --cov-fail-under=80` (all unit, integration, API, RBAC, and workspace-isolation tests passing with >=80% backend coverage)
- `npx tsc --noEmit`, `npm run lint`, `npm audit`, `npm test`, and `npm run build` in `frontend/`
- Frozen prototype regression checks: `python3 -m pytest legacy/prototype -q` (13 checks)
