"""Authentication, session management, CSRF provisioning, and bootstrap endpoints."""

from __future__ import annotations

import re
from datetime import timedelta
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, get_auth_context, get_client_ip
from app.core.config import Settings, get_settings
from app.core.database import get_db
from app.core.security import (
    LoginRateLimiter,
    generate_csrf_token,
    generate_session_token,
    hash_password,
    verify_password,
)
from app.models.entities import (
    Role,
    User,
    UserSession,
    Workspace,
    WorkspaceMembership,
    utcnow,
)
from app.repositories.audit import ensure_system_roles, record_audit_event
from app.schemas.api import (
    LoginRequest,
    RegisterBootstrapRequest,
    SwitchWorkspaceRequest,
    UserSessionProfile,
)
from app.services.detection.engine import sync_workspace_rules

router = APIRouter(prefix="/auth", tags=["auth"])

login_limiter = LoginRateLimiter(max_attempts=8, window_seconds=300)


def _slugify(name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
    return (slug or "workspace")[:72]


def _set_auth_cookies(
    response: Response,
    *,
    raw_session_token: str,
    csrf_token: str,
    settings: Settings,
) -> None:
    max_age = settings.session_ttl_minutes * 60
    response.set_cookie(
        key=settings.session_cookie_name,
        value=raw_session_token,
        max_age=max_age,
        httponly=True,
        secure=settings.cookie_secure,
        samesite=settings.cookie_samesite,
        path="/",
    )
    response.set_cookie(
        key=settings.csrf_cookie_name,
        value=csrf_token,
        max_age=max_age,
        httponly=False,  # Readable by SPA client to populate X-CSRF-Token header
        secure=settings.cookie_secure,
        samesite=settings.cookie_samesite,
        path="/",
    )


def _build_session_profile(
    db: Session,
    user: User,
    active_workspace: Workspace,
    role: Role,
    csrf_token: str,
    settings: Settings,
) -> UserSessionProfile:
    memberships = list(
        db.scalars(
            select(WorkspaceMembership).where(WorkspaceMembership.user_id == user.id)
        )
    )
    ws_list: list[dict[str, Any]] = []
    for m in memberships:
        ws = db.scalar(select(Workspace).where(Workspace.id == m.workspace_id))
        r = db.scalar(select(Role).where(Role.id == m.role_id))
        if ws and r:
            ws_list.append(
                {
                    "id": ws.id,
                    "slug": ws.slug,
                    "name": ws.name,
                    "role": r.name,
                }
            )
    return UserSessionProfile(
        id=user.id,
        email=user.email,
        full_name=user.full_name,
        active_workspace={
            "id": active_workspace.id,
            "slug": active_workspace.slug,
            "name": active_workspace.name,
            "description": active_workspace.description,
            "retention_days": active_workspace.retention_days,
        },
        role=role.name,
        permissions=list(role.permissions or []),
        workspaces=ws_list,
        csrf_token=csrf_token,
        demo_environment=settings.environment != "production",
    )


@router.get("/bootstrap-status")
def bootstrap_status(
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    total_users = db.scalar(select(func.count(User.id))) or 0
    demo_hint: list[dict[str, str]] = []
    if settings.environment != "production":
        demo_hint = [
            {"role": "Administrator", "email": "admin@cloudsentinel.local"},
            {"role": "Security Analyst", "email": "analyst@cloudsentinel.local"},
            {"role": "Viewer", "email": "viewer@cloudsentinel.local"},
        ]
    return {
        "needs_bootstrap": total_users == 0,
        "environment": settings.environment,
        "demo_accounts": demo_hint,
    }


@router.post("/bootstrap", status_code=status.HTTP_201_CREATED)
def bootstrap_first_admin(
    payload: RegisterBootstrapRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> UserSessionProfile:
    """One-time initial administrator setup when no users exist in the database."""
    total_users = db.scalar(select(func.count(User.id))) or 0
    if total_users > 0:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "code": "already_bootstrapped",
                "message": "Initial administrator already exists. Use an Administrator account to invite users.",
            },
        )

    try:
        pwd_hash = hash_password(payload.password)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"code": "weak_password", "message": str(exc)},
        ) from exc

    roles = ensure_system_roles(db)
    admin_role = roles["Administrator"]

    ws = Workspace(
        slug=_slugify(payload.workspace_name),
        name=payload.workspace_name.strip(),
        description="Primary CloudSentinel workspace",
        retention_days=settings.event_retention_days,
    )
    db.add(ws)
    db.flush()

    user = User(
        email=payload.email.strip().lower(),
        full_name=payload.full_name.strip(),
        password_hash=pwd_hash,
        is_active=True,
    )
    db.add(user)
    db.flush()

    db.add(
        WorkspaceMembership(
            user_id=user.id,
            workspace_id=ws.id,
            role_id=admin_role.id,
        )
    )
    sync_workspace_rules(db, ws.id)

    raw_token, token_hash = generate_session_token()
    csrf_token = generate_csrf_token(token_hash, settings.secret_key)
    client_ip = get_client_ip(request)
    sess = UserSession(
        token_hash=token_hash,
        user_id=user.id,
        active_workspace_id=ws.id,
        ip_address=client_ip,
        user_agent=(request.headers.get("User-Agent") or "")[:255],
        expires_at=utcnow() + timedelta(minutes=settings.session_ttl_minutes),
    )
    db.add(sess)
    db.flush()
    record_audit_event(
        db,
        workspace_id=ws.id,
        actor_user_id=user.id,
        actor_email=user.email,
        action="auth.bootstrap_admin_created",
        target_type="user",
        target_id=user.id,
        ip_address=client_ip,
    )

    _set_auth_cookies(
        response,
        raw_session_token=raw_token,
        csrf_token=csrf_token,
        settings=settings,
    )
    return _build_session_profile(db, user, ws, admin_role, csrf_token, settings)


@router.post("/login")
def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> UserSessionProfile:
    client_ip = get_client_ip(request)
    email_norm = payload.email.strip().lower()
    limiter_key = f"{client_ip}:{email_norm}"

    allowed, retry_after = login_limiter.is_allowed(limiter_key)
    if not allowed:
        record_audit_event(
            db,
            workspace_id=None,
            actor_user_id=None,
            actor_email=email_norm,
            action="auth.login_rate_limited",
            target_type="session",
            ip_address=client_ip,
            details={"retry_after_seconds": retry_after},
        )
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            headers={"Retry-After": str(retry_after)},
            detail={
                "code": "rate_limited",
                "message": f"Too many failed sign-in attempts. Retry in {retry_after} seconds.",
            },
        )

    user = db.scalar(select(User).where(User.email == email_norm))
    if user is None or not user.is_active or not verify_password(payload.password, user.password_hash):
        login_limiter.record_failure(limiter_key)
        record_audit_event(
            db,
            workspace_id=None,
            actor_user_id=user.id if user else None,
            actor_email=email_norm,
            action="auth.login_failed",
            target_type="user",
            target_id=user.id if user else "",
            ip_address=client_ip,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "code": "invalid_credentials",
                "message": "Invalid email or password.",
            },
        )

    primary_ws_row = db.scalar(
        select(Workspace).where(Workspace.slug == "aws-prod-simulation")
    )
    membership = None
    if primary_ws_row is not None:
        membership = db.scalar(
            select(WorkspaceMembership).where(
                WorkspaceMembership.user_id == user.id,
                WorkspaceMembership.workspace_id == primary_ws_row.id,
            )
        )
    if membership is None:
        membership = db.scalar(
            select(WorkspaceMembership)
            .where(WorkspaceMembership.user_id == user.id)
            .order_by(WorkspaceMembership.created_at.asc())
        )
    if membership is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "code": "no_workspace_membership",
                "message": "Account has no assigned workspace.",
            },
        )

    ws = db.scalar(select(Workspace).where(Workspace.id == membership.workspace_id))
    role = db.scalar(select(Role).where(Role.id == membership.role_id))
    assert ws is not None and role is not None

    login_limiter.reset(limiter_key)
    raw_token, token_hash = generate_session_token()
    csrf_token = generate_csrf_token(token_hash, settings.secret_key)

    sess = UserSession(
        token_hash=token_hash,
        user_id=user.id,
        active_workspace_id=ws.id,
        ip_address=client_ip,
        user_agent=(request.headers.get("User-Agent") or "")[:255],
        expires_at=utcnow() + timedelta(minutes=settings.session_ttl_minutes),
    )
    db.add(sess)
    db.flush()
    record_audit_event(
        db,
        workspace_id=ws.id,
        actor_user_id=user.id,
        actor_email=user.email,
        action="auth.login_succeeded",
        target_type="session",
        target_id=sess.id,
        ip_address=client_ip,
    )

    _set_auth_cookies(
        response,
        raw_session_token=raw_token,
        csrf_token=csrf_token,
        settings=settings,
    )
    return _build_session_profile(db, user, ws, role, csrf_token, settings)


@router.post("/logout")
def logout(
    request: Request,
    response: Response,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> dict[str, str]:
    ctx.session.revoked_at = utcnow()
    record_audit_event(
        db,
        workspace_id=ctx.workspace.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        action="auth.logout",
        target_type="session",
        target_id=ctx.session.id,
        ip_address=get_client_ip(request),
    )
    response.delete_cookie(settings.session_cookie_name, path="/")
    response.delete_cookie(settings.csrf_cookie_name, path="/")
    return {"status": "signed_out"}


@router.get("/me")
def get_me(
    request: Request,
    response: Response,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> UserSessionProfile:
    cookie_csrf = request.cookies.get(settings.csrf_cookie_name)
    if not cookie_csrf:
        cookie_csrf = generate_csrf_token(ctx.session.token_hash, settings.secret_key)
        response.set_cookie(
            key=settings.csrf_cookie_name,
            value=cookie_csrf,
            max_age=settings.session_ttl_minutes * 60,
            httponly=False,
            secure=settings.cookie_secure,
            samesite=settings.cookie_samesite,
            path="/",
        )
    return _build_session_profile(
        db, ctx.user, ctx.workspace, ctx.role, cookie_csrf, settings
    )


@router.post("/switch-workspace")
def switch_workspace(
    payload: SwitchWorkspaceRequest,
    request: Request,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> UserSessionProfile:
    membership = db.scalar(
        select(WorkspaceMembership).where(
            WorkspaceMembership.user_id == ctx.user.id,
            WorkspaceMembership.workspace_id == payload.workspace_id,
        )
    )
    if membership is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "code": "workspace_access_denied",
                "message": "You are not a member of that workspace.",
            },
        )
    ws = db.scalar(select(Workspace).where(Workspace.id == payload.workspace_id))
    role = db.scalar(select(Role).where(Role.id == membership.role_id))
    assert ws is not None and role is not None

    ctx.session.active_workspace_id = ws.id
    record_audit_event(
        db,
        workspace_id=ws.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        action="auth.workspace_switched",
        target_type="workspace",
        target_id=ws.id,
        ip_address=get_client_ip(request),
    )
    csrf_tok = request.cookies.get(settings.csrf_cookie_name) or generate_csrf_token(
        ctx.session.token_hash, settings.secret_key
    )
    return _build_session_profile(db, ctx.user, ws, role, csrf_tok, settings)
