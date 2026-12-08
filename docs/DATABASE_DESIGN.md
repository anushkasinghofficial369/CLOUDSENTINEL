# Local persistence model

SQLite tables are created idempotently at server startup; there are no versioned migrations yet.

- `events`: stable provider event ID, fingerprint unique constraint, normalized columns and sanitized evidence JSON text.
- `findings`: stable finding ID, rule/title/severity/status/principal/time and supporting event ID string; uniqueness on rule/evidence.
- `audit`: action, target and UTC creation time for ingestion, status and note/inventory changes.
- `inventory`: singleton JSON document plus SHA-256 digest and update timestamp. Import replaces the current inventory.
- `notes`: finding reference identifier, bounded note text and UTC creation time.

SQLite parameter binding is used for values. This is a local demo data model, not workspace-isolated or production database design. Foreign keys, retention policy, DB migrations, ownership attribution, event partitions, and tenant isolation are not implemented.
