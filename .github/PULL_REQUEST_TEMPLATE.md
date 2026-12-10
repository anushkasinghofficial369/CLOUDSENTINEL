## Summary

<!-- Concisely explain what defensive capability, bug fix, or detection rule this PR delivers and why. -->

## Affected Modules

- [ ] `backend/` — FastAPI routes, auth/RBAC/CSRF, normalization, IAM evaluator, attack graph, or risk scorer
- [ ] `detection-rules/` — Versioned YAML detection rules, MITRE ATT&CK v16.1 / OCSF v1.1.0 mappings, or test fixtures
- [ ] `frontend/` — Next.js 16 security console, React Flow attack graph, or Vitest/Playwright tests
- [ ] `infrastructure/` / `deploy/` / `.github/` — Docker, Terraform read-only IAM, or CI/DevSecOps gates
- [ ] `docs/` — Architecture, threat model, API contract, or operational runbooks

## Cybersecurity & Engineering Checklist

- [ ] **Synthetic Data Only**: Zero real AWS account IDs, ARNs, credentials, tokens, or customer logs included
- [ ] **Tenant & RBAC Safety**: Every new or modified backend query scopes by `workspace_id` and enforces `require_permission(...)`
- [ ] **Deterministic & Honest Claims**: Static IAM reachability is labeled accurately (`evaluated_allow` vs. `partial_conditions`), and missing telemetry fields normalize to `unknown` rather than false negative claims
- [ ] **AWS Read-Only Invariant**: Any Boto3 call remains strictly within `READ_ONLY_AWS_ALLOWLIST`
- [ ] **Quality & Security Gates Passed Locally**: `./scripts/run_quality_gates.sh` (`ruff`, `mypy`, `bandit`, `pip-audit`, `pytest >=80%`, `tsc`, `eslint`, `npm audit`, `vitest`, `next build`)

## Verification Evidence

<!-- Paste exact test commands run and their measured results. -->
