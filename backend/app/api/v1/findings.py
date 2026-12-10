"""Findings, Detection Catalogue, Investigation Centre, and JSON/CSV Report Exports."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy import asc, desc, func, or_, select
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, get_client_ip, require_permission
from app.core.database import get_db
from app.models.entities import (
    DetectionRuleModel,
    Finding,
    InvestigationNote,
    RuleVersion,
    User,
    WorkspaceMembership,
    utcnow,
)
from app.repositories.audit import record_audit_event
from app.schemas.api import (
    FindingAssignRequest,
    FindingStatusUpdateRequest,
    NoteCreateRequest,
    RuleToggleUpdateRequest,
)
from app.services.detection.engine import run_workspace_detections, sync_workspace_rules
from app.services.investigation.service import (
    build_finding_investigation_bundle,
    render_investigation_csv,
)

router = APIRouter(tags=["findings", "detections", "investigations", "reports"])

FINDING_SORT_FIELDS = {
    "risk_score": Finding.risk_score,
    "first_observed_at": Finding.first_observed_at,
    "last_observed_at": Finding.last_observed_at,
    "severity": Finding.severity,
    "status": Finding.status,
    "rule_id": Finding.rule_id,
}


def _serialize_finding_row(f: Finding, assignee_email: str | None = None) -> dict[str, Any]:
    return {
        "id": f.id,
        "rule_id": f.rule_id,
        "rule_name": f.rule_name,
        "rule_version": f.rule_version,
        "title": f.title,
        "severity": f.severity,
        "confidence": f.confidence,
        "risk_score": f.risk_score,
        "status": f.status,
        "first_observed_at": f.first_observed_at.isoformat(),
        "last_observed_at": f.last_observed_at.isoformat(),
        "associated_principal": f.associated_principal,
        "associated_arn": f.associated_arn,
        "source_ip": f.source_ip,
        "related_resources": f.related_resources,
        "mitre_techniques": f.mitre_techniques,
        "assigned_to_user_id": f.assigned_to_user_id,
        "assigned_to_email": assignee_email,
    }


@router.get("/findings")
def list_findings(
    severity: str | None = Query(default=None),
    status_filter: str | None = Query(default=None, alias="status"),
    rule_id: str | None = Query(default=None),
    search: str | None = Query(default=None, max_length=120),
    sort_by: str = Query(default="risk_score"),
    sort_order: str = Query(default="desc", pattern="^(asc|desc)$"),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    ctx: AuthContext = Depends(require_permission("findings:read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if sort_by not in FINDING_SORT_FIELDS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={
                "code": "invalid_sort_field",
                "message": f"Allowed sort fields: {sorted(FINDING_SORT_FIELDS)}",
            },
        )

    filters = [Finding.workspace_id == ctx.workspace.id]
    if severity:
        filters.append(Finding.severity == severity)
    if status_filter:
        filters.append(Finding.status == status_filter)
    if rule_id:
        filters.append(Finding.rule_id == rule_id)
    if search:
        term = f"%{search.strip()}%"
        filters.append(
            or_(
                Finding.title.ilike(term),
                Finding.associated_principal.ilike(term),
                Finding.rule_id.ilike(term),
                Finding.source_ip.ilike(term),
            )
        )

    total = db.scalar(select(func.count(Finding.id)).where(*filters)) or 0
    col = FINDING_SORT_FIELDS[sort_by]
    order_clause = desc(col) if sort_order == "desc" else asc(col)

    rows = list(
        db.scalars(
            select(Finding)
            .where(*filters)
            .order_by(order_clause)
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
    )
    assignee_ids = {f.assigned_to_user_id for f in rows if f.assigned_to_user_id}
    emails_by_id: dict[str, str] = {}
    if assignee_ids:
        for u in db.scalars(select(User).where(User.id.in_(assignee_ids))):
            emails_by_id[u.id] = u.email

    return {
        "items": [
            _serialize_finding_row(f, emails_by_id.get(f.assigned_to_user_id or ""))
            for f in rows
        ],
        "meta": {
            "total": total,
            "page": page,
            "page_size": page_size,
            "total_pages": max(1, (total + page_size - 1) // page_size),
        },
    }


@router.get("/findings/{finding_id}")
def get_finding_detail(
    finding_id: str,
    ctx: AuthContext = Depends(require_permission("findings:read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    bundle = build_finding_investigation_bundle(db, ctx.workspace.id, finding_id)
    if bundle is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "finding_not_found", "message": "Finding not found in workspace."},
        )
    return bundle


@router.get("/investigations/{finding_id}")
def get_investigation_workspace(
    finding_id: str,
    ctx: AuthContext = Depends(require_permission("findings:read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    bundle = build_finding_investigation_bundle(db, ctx.workspace.id, finding_id)
    if bundle is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "finding_not_found", "message": "Finding not found in workspace."},
        )
    return bundle


@router.patch("/findings/{finding_id}/status")
def update_finding_status(
    finding_id: str,
    payload: FindingStatusUpdateRequest,
    request: Request,
    ctx: AuthContext = Depends(require_permission("findings:write")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    finding = db.scalar(
        select(Finding).where(
            Finding.workspace_id == ctx.workspace.id,
            Finding.id == finding_id,
        )
    )
    if finding is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "finding_not_found", "message": "Finding not found."},
        )

    previous_status = finding.status
    finding.status = payload.status
    if payload.resolution_summary:
        finding.resolution_summary = payload.resolution_summary.strip()
    if payload.status in ("Resolved", "False Positive"):
        finding.resolved_at = utcnow()
    else:
        finding.resolved_at = None

    db.add(
        InvestigationNote(
            workspace_id=ctx.workspace.id,
            finding_id=finding.id,
            author_user_id=ctx.user.id,
            note_type="status_transition",
            body=(
                f"Status changed from '{previous_status}' to '{payload.status}'"
                + (f": {payload.resolution_summary.strip()}" if payload.resolution_summary else ".")
            ),
        )
    )
    record_audit_event(
        db,
        workspace_id=ctx.workspace.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        action="finding.status_updated",
        target_type="finding",
        target_id=finding.id,
        ip_address=get_client_ip(request),
        details={"previous_status": previous_status, "new_status": payload.status},
    )
    return {
        "id": finding.id,
        "status": finding.status,
        "resolution_summary": finding.resolution_summary,
        "resolved_at": finding.resolved_at.isoformat() if finding.resolved_at else None,
    }


@router.patch("/findings/{finding_id}/assign")
def assign_finding(
    finding_id: str,
    payload: FindingAssignRequest,
    request: Request,
    ctx: AuthContext = Depends(require_permission("findings:write")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    finding = db.scalar(
        select(Finding).where(
            Finding.workspace_id == ctx.workspace.id,
            Finding.id == finding_id,
        )
    )
    if finding is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "finding_not_found", "message": "Finding not found."},
        )

    assignee_email = None
    if payload.assigned_to_user_id:
        mem = db.scalar(
            select(WorkspaceMembership).where(
                WorkspaceMembership.workspace_id == ctx.workspace.id,
                WorkspaceMembership.user_id == payload.assigned_to_user_id,
            )
        )
        if mem is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail={
                    "code": "invalid_assignee",
                    "message": "Target assignee is not a member of this workspace.",
                },
            )
        u = db.scalar(select(User).where(User.id == payload.assigned_to_user_id))
        assignee_email = u.email if u else None

    finding.assigned_to_user_id = payload.assigned_to_user_id
    record_audit_event(
        db,
        workspace_id=ctx.workspace.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        action="finding.assigned",
        target_type="finding",
        target_id=finding.id,
        ip_address=get_client_ip(request),
        details={"assigned_to_user_id": payload.assigned_to_user_id, "email": assignee_email},
    )
    return {
        "id": finding.id,
        "assigned_to_user_id": finding.assigned_to_user_id,
        "assigned_to_email": assignee_email,
    }


@router.post("/findings/{finding_id}/notes", status_code=status.HTTP_201_CREATED)
def create_investigation_note(
    finding_id: str,
    payload: NoteCreateRequest,
    request: Request,
    ctx: AuthContext = Depends(require_permission("findings:write")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    finding = db.scalar(
        select(Finding).where(
            Finding.workspace_id == ctx.workspace.id,
            Finding.id == finding_id,
        )
    )
    if finding is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "finding_not_found", "message": "Finding not found."},
        )

    note = InvestigationNote(
        workspace_id=ctx.workspace.id,
        finding_id=finding.id,
        author_user_id=ctx.user.id,
        note_type=payload.note_type,
        body=payload.body.strip(),
    )
    db.add(note)
    db.flush()

    record_audit_event(
        db,
        workspace_id=ctx.workspace.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        action="finding.note_added",
        target_type="finding",
        target_id=finding.id,
        ip_address=get_client_ip(request),
        details={"note_id": note.id, "note_type": note.note_type},
    )
    return {
        "id": note.id,
        "finding_id": finding.id,
        "note_type": note.note_type,
        "body": note.body,
        "author_email": ctx.user.email,
        "author_name": ctx.user.full_name,
        "created_at": note.created_at.isoformat(),
    }


@router.get("/detections")
def list_detection_rules(
    ctx: AuthContext = Depends(require_permission("rules:read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    rules = sync_workspace_rules(db, ctx.workspace.id)
    db.commit()

    trigger_counts = dict(
        db.execute(
            select(Finding.rule_id, func.count(Finding.id))
            .where(Finding.workspace_id == ctx.workspace.id)
            .group_by(Finding.rule_id)
        ).all()
    )
    version_counts = dict(
        db.execute(
            select(RuleVersion.detection_rule_pk, func.count(RuleVersion.id))
            .where(RuleVersion.detection_rule_pk.in_([r.id for r in rules]))
            .group_by(RuleVersion.detection_rule_pk)
        ).all()
    ) if rules else {}

    items = []
    for r in sorted(rules, key=lambda x: x.rule_id):
        versions_count = version_counts.get(r.id, 1)
        items.append(
            {
                "id": r.id,
                "rule_id": r.rule_id,
                "name": r.name,
                "description": r.description,
                "severity": r.severity,
                "enabled": r.enabled,
                "version": r.version,
                "versions_recorded": int(versions_count),
                "rule_type": r.rule_type,
                "threshold_override": r.threshold_override,
                "window_seconds_override": r.window_seconds_override,
                "mitre_mappings": r.mitre_mappings,
                "references": r.references,
                "recommended_steps": r.recommended_steps,
                "false_positive_notes": r.definition_json.get("false_positive_notes", []),
                "required_fields": r.definition_json.get("required_fields", []),
                "default_correlation": r.definition_json.get("detection", {}).get("correlation"),
                "findings_count": int(trigger_counts.get(r.rule_id, 0)),
                "last_triggered_at": r.last_triggered_at.isoformat()
                if r.last_triggered_at
                else None,
            }
        )
    return {"items": items}


@router.patch("/detections/{rule_id}")
def update_detection_rule(
    rule_id: str,
    payload: RuleToggleUpdateRequest,
    request: Request,
    ctx: AuthContext = Depends(require_permission("rules:manage")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    sync_workspace_rules(db, ctx.workspace.id)
    rule = db.scalar(
        select(DetectionRuleModel).where(
            DetectionRuleModel.workspace_id == ctx.workspace.id,
            DetectionRuleModel.rule_id == rule_id,
        )
    )
    if rule is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "rule_not_found", "message": f"Rule {rule_id} not found."},
        )

    rule.enabled = payload.enabled
    if payload.threshold_override is not None:
        rule.threshold_override = payload.threshold_override
    if payload.window_seconds_override is not None:
        rule.window_seconds_override = payload.window_seconds_override

    record_audit_event(
        db,
        workspace_id=ctx.workspace.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        action="detection_rule.updated",
        target_type="detection_rule",
        target_id=rule.rule_id,
        ip_address=get_client_ip(request),
        details={
            "enabled": rule.enabled,
            "threshold_override": rule.threshold_override,
            "window_seconds_override": rule.window_seconds_override,
        },
    )
    return {
        "rule_id": rule.rule_id,
        "enabled": rule.enabled,
        "threshold_override": rule.threshold_override,
        "window_seconds_override": rule.window_seconds_override,
    }


@router.post("/detections/run")
def trigger_detection_scan(
    request: Request,
    ctx: AuthContext = Depends(require_permission("findings:write")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    created = run_workspace_detections(db, ctx.workspace.id)
    record_audit_event(
        db,
        workspace_id=ctx.workspace.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        action="detection_engine.manual_scan",
        target_type="workspace",
        target_id=ctx.workspace.id,
        ip_address=get_client_ip(request),
        details={"findings_created": created},
    )
    return {"status": "completed", "findings_created": created}


@router.get("/reports/findings/{finding_id}")
def export_finding_report(
    finding_id: str,
    request: Request,
    format: str = Query(default="json", pattern="^(json|csv)$"),
    ctx: AuthContext = Depends(require_permission("reports:export")),
    db: Session = Depends(get_db),
) -> Response:
    bundle = build_finding_investigation_bundle(db, ctx.workspace.id, finding_id)
    if bundle is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "finding_not_found", "message": "Finding not found."},
        )

    record_audit_event(
        db,
        workspace_id=ctx.workspace.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        action="report.exported",
        target_type="finding",
        target_id=finding_id,
        ip_address=get_client_ip(request),
        details={"format": format},
    )

    if format == "csv":
        csv_body = render_investigation_csv(bundle)
        return Response(
            content=csv_body,
            media_type="text/csv; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="cloudsentinel-report-{finding_id[:8]}.csv"'
            },
        )

    import json

    return Response(
        content=json.dumps(bundle, indent=2),
        media_type="application/json",
        headers={
            "Content-Disposition": f'attachment; filename="cloudsentinel-report-{finding_id[:8]}.json"'
        },
    )
