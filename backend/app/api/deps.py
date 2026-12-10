"""FastAPI dependencies for Cookie Session Authentication, CSRF protection, and RBAC."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.database import get_db
from app.core.security import hash_session_token, verify_csrf_token
from app.models.entities import (
    Role,
    User,
    UserSession,
    Workspace,
    WorkspaceMembership,
    utcnow,
)

STATE_CHANGING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


@dataclass(slots=True)
class AuthContext:
    user: User
    session: UserSession
    workspace: Workspace
    role: Role
    permissions: set[str]


def get_client_ip(request: Request) -> str:
    forwarded = request.headers.get("X-Forwarded-For")
    if forwarded:
        return forwarded.split(",")[0].strip()[:64]
    if request.client and request.client.host:
        return request.client.host[:64]
    return "unknown"


def get_auth_context(
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> AuthContext:
    raw_token = request.cookies.get(settings.session_cookie_name)
    if not raw_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "unauthenticated", "message": "Authentication required."},
        )

    token_hash = hash_session_token(raw_token)
    user_session = db.scalar(
        select(UserSession).where(UserSession.token_hash == token_hash)
    )
    now = utcnow()
    if user_session is None or user_session.revoked_at is not None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "invalid_session", "message": "Session is invalid or revoked."},
        )

    exp = user_session.expires_at
    if exp.tzinfo is None:
        exp = exp.replace(tzinfo=UTC)
    if exp <= now:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "session_expired", "message": "Session has expired. Please sign in again."},
        )

    # Enforce double-submit HMAC CSRF verification on all cookie-authenticated mutating requests
    if request.method in STATE_CHANGING_METHODS:
        header_csrf = request.headers.get(settings.csrf_header_name)
        cookie_csrf = request.cookies.get(settings.csrf_cookie_name)
        if not verify_csrf_token(
            header_csrf, cookie_csrf, token_hash, settings.secret_key
        ):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={
                    "code": "csrf_validation_failed",
                    "message": "Missing or invalid CSRF token header.",
                },
            )

    user = db.scalar(select(User).where(User.id == user_session.user_id))
    if user is None or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "user_inactive", "message": "User account is inactive."},
        )

    # Optional X-Workspace-ID header overrides active session workspace ONLY if user is a member
    requested_ws_id = request.headers.get("X-Workspace-ID") or user_session.active_workspace_id
    membership = db.scalar(
        select(WorkspaceMembership).where(
            WorkspaceMembership.user_id == user.id,
            WorkspaceMembership.workspace_id == requested_ws_id,
        )
    )
    if membership is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "code": "workspace_access_denied",
                "message": "You do not have membership in the requested workspace.",
            },
        )

    workspace = db.scalar(select(Workspace).where(Workspace.id == requested_ws_id))
    role = db.scalar(select(Role).where(Role.id == membership.role_id))
    if workspace is None or role is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"code": "workspace_not_found", "message": "Workspace unavailable."},
        )

    return AuthContext(
        user=user,
        session=user_session,
        workspace=workspace,
        role=role,
        permissions=set(role.permissions or []),
    )


def require_permission(permission: str) -> Callable[[AuthContext], AuthContext]:
    def _checker(ctx: AuthContext = Depends(get_auth_context)) -> AuthContext:
        if permission not in ctx.permissions:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={
                    "code": "insufficient_permissions",
                    "message": f"Role '{ctx.role.name}' lacks required permission '{permission}'.",
                },
            )
        return ctx

    return _checker
