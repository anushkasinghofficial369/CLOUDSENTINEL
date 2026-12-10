"""Development & Demo Environment Seeding Service.

STRICT PRODUCTION GUARDRAIL:
Never seeds demo accounts when environment == 'production'.
All seeded telemetry is explicitly marked synthetic.
"""

from __future__ import annotations

import json
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.security import hash_password
from app.models.entities import (
    CloudEvent,
    DataSource,
    User,
    Workspace,
    WorkspaceMembership,
    utcnow,
)
from app.repositories.audit import ensure_system_roles, record_audit_event
from app.services.attack_graph.builder import import_and_analyze_iam_inventory
from app.services.detection.engine import run_workspace_detections, sync_workspace_rules
from app.services.ingestion.pipeline import ingest_bytes_synchronously

DEMO_ACCOUNTS_METADATA: list[dict[str, str]] = [
    {
        "email": "admin@cloudsentinel.local",
        "full_name": "Elena Rostova (Security Admin)",
        "role": "Administrator",
        "dev_password_env": "CLOUDSENTINEL_DEV_ADMIN_PASSWORD",
        "dev_fallback_password": "Admin!CloudSentinel#2026",
    },
    {
        "email": "analyst@cloudsentinel.local",
        "full_name": "Rohan Verma (SOC Analyst)",
        "role": "Security Analyst",
        "dev_password_env": "CLOUDSENTINEL_DEV_ANALYST_PASSWORD",
        "dev_fallback_password": "Analyst!CloudSentinel#2026",
    },
    {
        "email": "viewer@cloudsentinel.local",
        "full_name": "Maya Lin (Audit Viewer)",
        "role": "Viewer",
        "dev_password_env": "CLOUDSENTINEL_DEV_VIEWER_PASSWORD",
        "dev_fallback_password": "Viewer!CloudSentinel#2026",
    },
]


def seed_development_demo(
    db: Session, *, load_sample_telemetry: bool = True
) -> dict[str, Any]:
    settings = get_settings()
    if settings.environment == "production":
        raise RuntimeError("Refusing to seed demo users or synthetic fixtures in production.")

    import os

    roles = ensure_system_roles(db)

    primary_ws = db.scalar(
        select(Workspace).where(Workspace.slug == "aws-prod-simulation")
    )
    if primary_ws is None:
        primary_ws = Workspace(
            slug="aws-prod-simulation",
            name="AWS Production Simulation (Synthetic)",
            description="Synthetic AWS account 111122223333 security operations workspace.",
            retention_days=90,
        )
        db.add(primary_ws)
        db.flush()

    secondary_ws = db.scalar(
        select(Workspace).where(Workspace.slug == "aws-sandbox-isolated")
    )
    if secondary_ws is None:
        secondary_ws = Workspace(
            slug="aws-sandbox-isolated",
            name="AWS Research Sandbox (Isolated Workspace)",
            description="Secondary tenant workspace demonstrating strict server-side workspace isolation.",
            retention_days=30,
        )
        db.add(secondary_ws)
        db.flush()

    created_users: list[str] = []
    admin_user: User | None = None

    for acct in DEMO_ACCOUNTS_METADATA:
        user = db.scalar(select(User).where(User.email == acct["email"]))
        pwd = os.getenv(acct["dev_password_env"], acct["dev_fallback_password"])
        if user is None:
            user = User(
                email=acct["email"],
                full_name=acct["full_name"],
                password_hash=hash_password(pwd),
                is_active=True,
            )
            db.add(user)
            db.flush()
            created_users.append(acct["email"])

        if acct["role"] == "Administrator":
            admin_user = user

        mem = db.scalar(
            select(WorkspaceMembership).where(
                WorkspaceMembership.user_id == user.id,
                WorkspaceMembership.workspace_id == primary_ws.id,
            )
        )
        if mem is None:
            db.add(
                WorkspaceMembership(
                    user_id=user.id,
                    workspace_id=primary_ws.id,
                    role_id=roles[acct["role"]].id,
                )
            )

    # Also grant Admin access to secondary workspace for multi-workspace switching
    if admin_user is not None:
        sec_mem = db.scalar(
            select(WorkspaceMembership).where(
                WorkspaceMembership.user_id == admin_user.id,
                WorkspaceMembership.workspace_id == secondary_ws.id,
            )
        )
        if sec_mem is None:
            db.add(
                WorkspaceMembership(
                    user_id=admin_user.id,
                    workspace_id=secondary_ws.id,
                    role_id=roles["Administrator"].id,
                )
            )

    db.commit()

    sync_workspace_rules(db, primary_ws.id)
    sync_workspace_rules(db, secondary_ws.id)
    db.commit()

    telemetry_loaded = False
    already_seeded = (
        db.scalar(
            select(func.count(CloudEvent.id)).where(
                CloudEvent.workspace_id == primary_ws.id
            )
        )
        or 0
    ) > 0
    # Idempotent restart behaviour: never re-run demo ingestion on every container boot.
    if load_sample_telemetry and not already_seeded:
        sample_dir = settings.sample_data_directory
        iam_path = sample_dir / "iam-inventory" / "aws_iam_posture.json"
        normal_path = sample_dir / "normal" / "cloudtrail_baseline.json"
        susp_path = sample_dir / "suspicious" / "cloudtrail_attack_scenario.json"
        ocsf_path = sample_dir / "ocsf" / "ocsf_v1_1_events.json"

        if iam_path.exists():
            inv_doc = json.loads(iam_path.read_text(encoding="utf-8"))
            import_and_analyze_iam_inventory(db, primary_ws.id, inv_doc)
            ds = db.scalar(
                select(DataSource).where(
                    DataSource.workspace_id == primary_ws.id,
                    DataSource.name == "Synthetic IAM Posture Snapshot",
                )
            )
            if ds is None:
                db.add(
                    DataSource(
                        workspace_id=primary_ws.id,
                        name="Synthetic IAM Posture Snapshot",
                        source_type="iam_fixture",
                        provider="aws",
                        status="active",
                        config_metadata={"synthetic": True, "schema": "cloudsentinel.iam/v2"},
                        last_collected_at=utcnow(),
                    )
                )
                db.commit()

        for path_item in (normal_path, susp_path, ocsf_path):
            if path_item.exists():
                ingest_bytes_synchronously(
                    db,
                    workspace_id=primary_ws.id,
                    user_id=admin_user.id if admin_user else None,
                    raw_bytes=path_item.read_bytes(),
                    filename=path_item.name,
                )

        run_workspace_detections(db, primary_ws.id)
        telemetry_loaded = True

        record_audit_event(
            db,
            workspace_id=primary_ws.id,
            actor_user_id=admin_user.id if admin_user else None,
            actor_email=admin_user.email if admin_user else "system",
            action="workspace.demo_seeded",
            target_type="workspace",
            target_id=primary_ws.id,
            details={"synthetic": True, "created_users": created_users},
        )

    return {
        "primary_workspace_id": primary_ws.id,
        "secondary_workspace_id": secondary_ws.id,
        "created_users": created_users,
        "telemetry_loaded": telemetry_loaded,
    }
