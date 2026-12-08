# Threat model

## Scope and trust boundaries
The implemented service accepts analyst-uploaded JSON through a browser, parses it in the same process, and persists selected normalized fields and sanitized evidence in a local SQLite file. The browser and HTTP clients are outside the service boundary; the local file and database are trusted-host assets. This build is explicitly a single-user local demonstrator, not hardened for hostile network exposure.

## Assets
Imported event evidence, principal identifiers, analyst finding status, audit activity, and database integrity.

## Threats and controls in this build
- Malformed/untrusted JSON: JSON parser, object checks, required timestamp/name validation, payload/record limits, bounded error text; files are never executed.
- Duplicate event replay: stable event identifier or canonical content hash and unique constraints.
- Credential/secret leakage: recursive evidence redaction for sensitive key names; no cloud credentials are collected. Redaction is not a guarantee against every provider-specific secret field.
- Cross-site script injection in UI values: dynamic text is HTML-escaped before interpolation.
- Browser framing/sniffing: X-Frame-Options DENY and nosniff headers.
- Unauthorized access / CSRF / cross-workspace access: **not mitigated**; no authentication or workspace model exists. Keep local, do not expose to untrusted users.
- Resource exhaustion: 5 MiB request cap and 20,000 event cap; synchronous processing can still be CPU-intensive.

## Out of scope / required before production
Authentication, secure sessions, CSRF defense, RBAC, tenant boundaries, CORS policy, TLS termination, rate limits, secure deployment, schema migrations, retention/deletion, backup, dependency scanning, comprehensive secret detection, audit integrity guarantees, and incident response procedures. No AWS connection or remediation API is present.
