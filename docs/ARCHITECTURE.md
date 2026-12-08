# Architecture and decisions

## Delivered slice
A dependency-free Python 3.11 HTTP application serves a static analyst interface and JSON API. SQLite persists normalized events, findings and basic audit events. This choice intentionally reduces local setup friction for the implemented demonstrator; it is not the PostgreSQL modular-monolith architecture targeted by the broader product vision. Inputs are normalized on ingestion, sensitive evidence keys are recursively redacted, records are inserted idempotently, then deterministic analysis runs over stored records.

## Request lifecycle
1. Client submits JSON; service enforces Content-Length limit.
2. CloudTrail `Records` arrays, individual objects and API JSONL-derived arrays are accepted.
3. Each record validates minimum timestamp/event name fields; UTC timestamp and actor fields are mapped into the compact internal event row.
4. Sanitized source evidence persists with stable event key and fingerprint uniqueness.
5. Bounded rule evaluator inserts findings uniquely by rule and evidence.
6. Ingestion outcome and analyst status changes add audit rows.

## Decisions
- **SQLite and standard library (ADR-001):** local portable execution with no install friction. For multiuser or production use, replace with PostgreSQL, proper migrations and workspace-scoped repositories.
- **Static UI (ADR-002):** accessible native controls without dependency build chain. Rich component architecture and visualization are not in this implementation.
- **Deterministic internal rules (ADR-003):** concise rules produce reproducible evidence; no claims of Sigma compatibility or comprehensive AWS detection.
- **Synchronous import (ADR-004):** bounded payload supports simple local demos. Large imports require a durable background job queue.

## Identity and investigation extension
The `identity_analysis.py` module accepts an explicitly versioned synthetic AWS IAM inventory format, highlights statements with wildcard actions/resources, and creates partial identity→policy→resource relationship edges. The module intentionally does not represent full IAM authorization semantics. Findings can receive bounded analyst notes, statuses, and JSON/CSV evidence exports. Inventory is stored as a single replaceable local fixture; there is no tenant boundary.

## API surface
`GET /api/v1/health`, `/overview`, `/events`, `/findings`, `/audit`, `/identities`, `/attack-graph`, `/reports/{finding_id}[.csv]`; `POST /api/v1/ingestion`, `/identities/import`, `/findings/{id}/status`, `/findings/{id}/notes`. These routes have no authentication. Do not expose them outside a trusted local environment.
