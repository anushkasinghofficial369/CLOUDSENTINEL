"""Audit logging, default Role provisioning, and Workspace RBAC helpers."""

from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.entities import AuditEvent, Role

ROLE_DEFINITIONS: dict[str, dict[str, Any]] = {
    "Administrator": {
        "description": "Manage workspace settings, members, data sources, AWS connections, and detection policies.",
        "permissions": [
            "workspace:read",
            "workspace:manage",
            "members:manage",
            "sources:read",
            "sources:write",
            "events:read",
            "findings:read",
            "findings:write",
            "rules:read",
            "rules:manage",
            "identities:read",
            "identities:write",
            "reports:export",
            "audit:read",
        ],
    },
    "Security Analyst": {
        "description": "Import telemetry, investigate events, triage findings, add notes, and export reports.",
        "permissions": [
            "workspace:read",
            "sources:read",
            "sources:write",
            "events:read",
            "findings:read",
            "findings:write",
            "rules:read",
            "identities:read",
            "identities:write",
            "reports:export",
            "audit:read",
        ],
    },
    "Viewer": {
        "description": "Read-only access to dashboards, events, findings, identities, attack graph, and reports.",
        "permissions": [
            "workspace:read",
            "sources:read",
            "events:read",
            "findings:read",
            "rules:read",
            "identities:read",
            "reports:export",
            "audit:read",
        ],
    },
}


def ensure_system_roles(db: Session) -> dict[str, Role]:
    existing = {r.name: r for r in db.scalars(select(Role))}
    changed = False
    for r_name, meta in ROLE_DEFINITIONS.items():
        if r_name not in existing:
            role = Role(
                name=r_name,
                description=meta["description"],
                permissions=meta["permissions"],
            )
            db.add(role)
            existing[r_name] = role
            changed = True
    if changed:
        db.commit()
    return existing


def record_audit_event(
    db: Session,
    *,
    workspace_id: str | None,
    actor_user_id: str | None,
    actor_email: str,
    action: str,
    target_type: str,
    target_id: str | None = "",
    ip_address: str | None = "",
    details: dict[str, Any] | None = None,
    commit: bool = True,
) -> AuditEvent:
    entry = AuditEvent(
        workspace_id=workspace_id,
        actor_user_id=actor_user_id,
        actor_email=(actor_email or "system")[:255],
        action=action[:96],
        target_type=target_type[:64],
        target_id=(target_id or "")[:180],
        ip_address=(ip_address or "")[:64],
        details=details or {},
    )
    db.add(entry)
    if commit:
        db.commit()
    else:
        db.flush()
    return entry
