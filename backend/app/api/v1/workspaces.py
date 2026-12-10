"""Workspace administration, RBAC member management, retention execution, and settings."""

from __future__ import annotations

import re
from datetime import timedelta
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, get_client_ip, require_permission
from app.core.database import get_db
from app.core.security import hash_password
from app.models.entities import (
    CloudEvent,
    Role,
    SystemSetting,
    User,
    Workspace,
    WorkspaceMembership,
    utcnow,
)
from app.repositories.audit import ensure_system_roles, record_audit_event
from app.schemas.api import (
    MemberCreateRequest,
    MemberRoleUpdateRequest,
    WorkspaceCreateRequest,
    WorkspaceSettingsUpdateRequest,
)
from app.services.detection.engine import sync_workspace_rules

router = APIRouter(tags=["workspaces", "users"])


def _slugify(name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
    return (slug or "workspace")[:72]


@router.get("/workspaces")
def list_user_workspaces(
    ctx: AuthContext = Depends(require_permission("workspace:read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    rows = db.execute(
        select(WorkspaceMembership, Workspace, Role)
        .join(Workspace, Workspace.id == WorkspaceMembership.workspace_id)
        .join(Role, Role.id == WorkspaceMembership.role_id)
        .where(WorkspaceMembership.user_id == ctx.user.id)
        .order_by(WorkspaceMembership.created_at.asc())
    ).all()
    items = [
        {
            "id": ws.id,
            "slug": ws.slug,
            "name": ws.name,
            "description": ws.description,
            "retention_days": ws.retention_days,
            "role": role.name,
            "is_active": ws.id == ctx.workspace.id,
        }
        for _mem, ws, role in rows
    ]
    return {"items": items}


@router.post("/workspaces", status_code=status.HTTP_201_CREATED)
def create_workspace(
    payload: WorkspaceCreateRequest,
    request: Request,
    ctx: AuthContext = Depends(require_permission("workspace:manage")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    base_slug = _slugify(payload.name)
    slug = base_slug
    suffix = 1
    while db.scalar(select(Workspace).where(Workspace.slug == slug)) is not None:
        suffix += 1
        slug = f"{base_slug[:64]}-{suffix}"

    roles = ensure_system_roles(db)
    ws = Workspace(
        slug=slug,
        name=payload.name.strip(),
        description=payload.description.strip(),
        retention_days=payload.retention_days,
    )
    db.add(ws)
    db.flush()

    db.add(
        WorkspaceMembership(
            user_id=ctx.user.id,
            workspace_id=ws.id,
            role_id=roles["Administrator"].id,
        )
    )
    sync_workspace_rules(db, ws.id)
    record_audit_event(
        db,
        workspace_id=ws.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        action="workspace.created",
        target_type="workspace",
        target_id=ws.id,
        ip_address=get_client_ip(request),
        details={"name": ws.name, "slug": ws.slug},
    )
    return {
        "id": ws.id,
        "slug": ws.slug,
        "name": ws.name,
        "description": ws.description,
        "retention_days": ws.retention_days,
    }


@router.get("/workspaces/current/settings")
def get_workspace_settings(
    ctx: AuthContext = Depends(require_permission("workspace:read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    settings_rows = list(
        db.scalars(
            select(SystemSetting).where(SystemSetting.workspace_id == ctx.workspace.id)
        )
    )
    kv = {r.setting_key: r.setting_value for r in settings_rows}
    roles = list(db.scalars(select(Role).order_by(Role.name.asc())))
    return {
        "workspace": {
            "id": ctx.workspace.id,
            "slug": ctx.workspace.slug,
            "name": ctx.workspace.name,
            "description": ctx.workspace.description,
            "retention_days": ctx.workspace.retention_days,
        },
        "detection_preferences": kv.get(
            "detection_preferences",
            {
                "auto_run_on_ingest": True,
                "suppress_known_automation_roles": False,
                "default_window_seconds": 600,
            },
        ),
        "available_roles": [
            {
                "name": r.name,
                "description": r.description,
                "permissions": r.permissions,
            }
            for r in roles
        ],
    }


@router.patch("/workspaces/current/settings")
def update_workspace_settings(
    payload: WorkspaceSettingsUpdateRequest,
    request: Request,
    ctx: AuthContext = Depends(require_permission("workspace:manage")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if payload.name is not None:
        ctx.workspace.name = payload.name.strip()
    if payload.description is not None:
        ctx.workspace.description = payload.description.strip()
    if payload.retention_days is not None:
        ctx.workspace.retention_days = payload.retention_days

    if payload.detection_preferences is not None:
        row = db.scalar(
            select(SystemSetting).where(
                SystemSetting.workspace_id == ctx.workspace.id,
                SystemSetting.setting_key == "detection_preferences",
            )
        )
        if row is None:
            row = SystemSetting(
                workspace_id=ctx.workspace.id,
                setting_key="detection_preferences",
                setting_value=payload.detection_preferences,
                updated_by_user_id=ctx.user.id,
            )
            db.add(row)
        else:
            row.setting_value = payload.detection_preferences
            row.updated_by_user_id = ctx.user.id

    record_audit_event(
        db,
        workspace_id=ctx.workspace.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        action="workspace.settings_updated",
        target_type="workspace",
        target_id=ctx.workspace.id,
        ip_address=get_client_ip(request),
        details={"retention_days": ctx.workspace.retention_days},
    )
    return {
        "status": "updated",
        "workspace": {
            "id": ctx.workspace.id,
            "name": ctx.workspace.name,
            "description": ctx.workspace.description,
            "retention_days": ctx.workspace.retention_days,
        },
    }


@router.post("/workspaces/current/retention/purge")
def purge_expired_events(
    request: Request,
    ctx: AuthContext = Depends(require_permission("workspace:manage")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Enforce workspace event retention policy by deleting CloudEvents older than retention_days."""
    cutoff = utcnow() - timedelta(days=ctx.workspace.retention_days)
    result = db.execute(
        delete(CloudEvent).where(
            CloudEvent.workspace_id == ctx.workspace.id,
            CloudEvent.event_time < cutoff,
        )
    )
    purged_count = int(getattr(result, "rowcount", 0) or 0)
    record_audit_event(
        db,
        workspace_id=ctx.workspace.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        action="workspace.retention_purge_executed",
        target_type="cloud_events",
        target_id=ctx.workspace.id,
        ip_address=get_client_ip(request),
        details={
            "retention_days": ctx.workspace.retention_days,
            "cutoff_utc": cutoff.isoformat(),
            "deleted_events": purged_count,
        },
    )
    return {
        "status": "completed",
        "retention_days": ctx.workspace.retention_days,
        "cutoff_utc": cutoff.isoformat(),
        "deleted_events": purged_count,
    }


@router.get("/users")
def list_workspace_members(
    ctx: AuthContext = Depends(require_permission("workspace:read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    rows = db.execute(
        select(WorkspaceMembership, User, Role)
        .join(User, User.id == WorkspaceMembership.user_id)
        .join(Role, Role.id == WorkspaceMembership.role_id)
        .where(WorkspaceMembership.workspace_id == ctx.workspace.id)
        .order_by(WorkspaceMembership.created_at.asc())
    ).all()
    items = [
        {
            "user_id": user.id,
            "membership_id": mem.id,
            "email": user.email,
            "full_name": user.full_name,
            "role": role.name,
            "is_active": user.is_active,
            "joined_at": mem.created_at.isoformat(),
        }
        for mem, user, role in rows
    ]
    return {"items": items}


@router.post("/users", status_code=status.HTTP_201_CREATED)
def add_workspace_member(
    payload: MemberCreateRequest,
    request: Request,
    ctx: AuthContext = Depends(require_permission("members:manage")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    roles = ensure_system_roles(db)
    target_role = roles[payload.role_name]
    email_norm = payload.email.strip().lower()

    user = db.scalar(select(User).where(User.email == email_norm))
    if user is None:
        try:
            pwd_hash = hash_password(payload.password)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail={"code": "weak_password", "message": str(exc)},
            ) from exc
        user = User(
            email=email_norm,
            full_name=payload.full_name.strip(),
            password_hash=pwd_hash,
            is_active=True,
        )
        db.add(user)
        db.flush()

    existing_mem = db.scalar(
        select(WorkspaceMembership).where(
            WorkspaceMembership.user_id == user.id,
            WorkspaceMembership.workspace_id == ctx.workspace.id,
        )
    )
    if existing_mem is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "code": "already_member",
                "message": f"{email_norm} is already a member of this workspace.",
            },
        )

    mem = WorkspaceMembership(
        user_id=user.id,
        workspace_id=ctx.workspace.id,
        role_id=target_role.id,
    )
    db.add(mem)
    record_audit_event(
        db,
        workspace_id=ctx.workspace.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        action="member.added",
        target_type="user",
        target_id=user.id,
        ip_address=get_client_ip(request),
        details={"email": user.email, "role": target_role.name},
    )
    return {
        "user_id": user.id,
        "membership_id": mem.id,
        "email": user.email,
        "full_name": user.full_name,
        "role": target_role.name,
    }


@router.patch("/users/{target_user_id}/role")
def update_member_role(
    target_user_id: str,
    payload: MemberRoleUpdateRequest,
    request: Request,
    ctx: AuthContext = Depends(require_permission("members:manage")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    mem = db.scalar(
        select(WorkspaceMembership).where(
            WorkspaceMembership.user_id == target_user_id,
            WorkspaceMembership.workspace_id == ctx.workspace.id,
        )
    )
    if mem is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "member_not_found", "message": "Workspace member not found."},
        )
    roles = ensure_system_roles(db)
    new_role = roles[payload.role_name]

    if target_user_id == ctx.user.id and payload.role_name != "Administrator":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={
                "code": "cannot_demote_self",
                "message": "Administrators cannot demote their own active membership.",
            },
        )

    mem.role_id = new_role.id
    record_audit_event(
        db,
        workspace_id=ctx.workspace.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        action="member.role_updated",
        target_type="user",
        target_id=target_user_id,
        ip_address=get_client_ip(request),
        details={"new_role": new_role.name},
    )
    return {"user_id": target_user_id, "role": new_role.name}
