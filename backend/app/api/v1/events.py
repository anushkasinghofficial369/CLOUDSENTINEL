"""Overview analytics and Events Explorer API endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import asc, desc, func, or_, select
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, require_permission
from app.core.database import get_db
from app.models.entities import (
    CloudEvent,
    DetectionRuleModel,
    Finding,
    IdentityEntity,
    IngestionJob,
)

router = APIRouter(tags=["overview", "events"])

EVENT_SORT_FIELDS = {
    "event_time": CloudEvent.event_time,
    "event_name": CloudEvent.event_name,
    "principal_id": CloudEvent.principal_id,
    "source_ip": CloudEvent.source_ip,
    "region": CloudEvent.region,
    "outcome": CloudEvent.outcome,
    "event_source": CloudEvent.event_source,
}


def _serialize_event_summary(ev: CloudEvent) -> dict[str, Any]:
    return {
        "id": ev.id,
        "provider_event_id": ev.provider_event_id,
        "event_time": ev.event_time.isoformat(),
        "event_source": ev.event_source,
        "event_name": ev.event_name,
        "event_category": ev.event_category,
        "outcome": ev.outcome,
        "error_code": ev.error_code,
        "principal_id": ev.principal_id,
        "identity_arn": ev.identity_arn,
        "identity_type": ev.identity_type,
        "source_ip": ev.source_ip,
        "region": ev.region,
        "account_id": ev.account_id,
        "mfa_authenticated": ev.mfa_authenticated,
        "ocsf_class_uid": ev.ocsf_class_uid,
        "ocsf_class_name": ev.ocsf_class_name,
    }


@router.get("/overview")
def get_security_overview(
    ctx: AuthContext = Depends(require_permission("events:read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    ws_id = ctx.workspace.id

    total_events = (
        db.scalar(select(func.count(CloudEvent.id)).where(CloudEvent.workspace_id == ws_id))
        or 0
    )
    open_statuses = ("New", "Acknowledged", "Investigating")
    new_findings = (
        db.scalar(
            select(func.count(Finding.id)).where(
                Finding.workspace_id == ws_id,
                Finding.status == "New",
            )
        )
        or 0
    )
    open_findings = (
        db.scalar(
            select(func.count(Finding.id)).where(
                Finding.workspace_id == ws_id,
                Finding.status.in_(open_statuses),
            )
        )
        or 0
    )
    crit_high_findings = (
        db.scalar(
            select(func.count(Finding.id)).where(
                Finding.workspace_id == ws_id,
                Finding.status.in_(open_statuses),
                Finding.severity.in_(("Critical", "High")),
            )
        )
        or 0
    )

    sev_rows = db.execute(
        select(Finding.severity, func.count(Finding.id))
        .where(Finding.workspace_id == ws_id, Finding.status.in_(open_statuses))
        .group_by(Finding.severity)
    ).all()
    severity_counts = {sev: int(cnt) for sev, cnt in sev_rows}

    all_open_scores = list(
        db.scalars(
            select(Finding.risk_score).where(
                Finding.workspace_id == ws_id,
                Finding.status.in_(open_statuses),
            )
        )
    )
    risk_buckets = {"Critical (80-100)": 0, "High (60-79)": 0, "Medium (35-59)": 0, "Low (0-34)": 0}
    for sc in all_open_scores:
        if sc >= 80:
            risk_buckets["Critical (80-100)"] += 1
        elif sc >= 60:
            risk_buckets["High (60-79)"] += 1
        elif sc >= 35:
            risk_buckets["Medium (35-59)"] += 1
        else:
            risk_buckets["Low (0-34)"] += 1

    recent_events = list(
        db.scalars(
            select(CloudEvent)
            .where(CloudEvent.workspace_id == ws_id)
            .order_by(CloudEvent.event_time.desc())
            .limit(8)
        )
    )

    top_identities = list(
        db.scalars(
            select(IdentityEntity)
            .where(
                IdentityEntity.workspace_id == ws_id,
                IdentityEntity.entity_type.in_(("user", "role")),
            )
            .order_by(IdentityEntity.risk_score.desc())
            .limit(6)
        )
    )

    recent_jobs = list(
        db.scalars(
            select(IngestionJob)
            .where(IngestionJob.workspace_id == ws_id)
            .order_by(IngestionJob.created_at.desc())
            .limit(5)
        )
    )

    rule_counts = db.execute(
        select(Finding.rule_id, Finding.rule_name, func.count(Finding.id))
        .where(Finding.workspace_id == ws_id)
        .group_by(Finding.rule_id, Finding.rule_name)
        .order_by(func.count(Finding.id).desc())
    ).all()

    enabled_rules_count = (
        db.scalar(
            select(func.count(DetectionRuleModel.id)).where(
                DetectionRuleModel.workspace_id == ws_id,
                DetectionRuleModel.enabled.is_(True),
            )
        )
        or 0
    )

    return {
        "metrics": {
            "total_events": total_events,
            "new_findings": new_findings,
            "open_findings": open_findings,
            "critical_and_high_findings": crit_high_findings,
            "enabled_rules": enabled_rules_count,
        },
        "severity_distribution": [
            {"severity": s, "count": severity_counts.get(s, 0)}
            for s in ("Critical", "High", "Medium", "Low")
        ],
        "risk_distribution": [
            {"bucket": k, "count": v} for k, v in risk_buckets.items()
        ],
        "recent_activity": [_serialize_event_summary(e) for e in recent_events],
        "top_risky_identities": [
            {
                "id": i.id,
                "name": i.name,
                "arn": i.arn,
                "entity_type": i.entity_type,
                "privilege_level": i.privilege_level,
                "risk_score": i.risk_score,
            }
            for i in top_identities
        ],
        "recent_ingestion_jobs": [
            {
                "id": j.id,
                "source_name": j.source_name,
                "status": j.status,
                "processed_records": j.processed_records,
                "duplicate_records": j.duplicate_records,
                "failed_records": j.failed_records,
                "findings_generated": j.findings_generated,
                "created_at": j.created_at.isoformat(),
            }
            for j in recent_jobs
        ],
        "rule_activity": [
            {"rule_id": r_id, "rule_name": r_name, "triggers": int(cnt)}
            for r_id, r_name, cnt in rule_counts
        ],
    }


@router.get("/events")
def list_events(
    search: str | None = Query(default=None, max_length=120),
    outcome: str | None = Query(default=None, max_length=32),
    region: str | None = Query(default=None, max_length=48),
    event_source: str | None = Query(default=None, max_length=128),
    principal: str | None = Query(default=None, max_length=180),
    sort_by: str = Query(default="event_time"),
    sort_order: str = Query(default="desc", pattern="^(asc|desc)$"),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=200),
    ctx: AuthContext = Depends(require_permission("events:read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if sort_by not in EVENT_SORT_FIELDS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={
                "code": "invalid_sort_field",
                "message": f"Allowed sort fields: {sorted(EVENT_SORT_FIELDS)}",
            },
        )

    filters = [CloudEvent.workspace_id == ctx.workspace.id]
    if outcome:
        filters.append(CloudEvent.outcome == outcome)
    if region:
        filters.append(CloudEvent.region == region)
    if event_source:
        filters.append(CloudEvent.event_source == event_source)
    if principal:
        filters.append(CloudEvent.principal_id.ilike(f"%{principal}%"))
    if search:
        term = f"%{search.strip()}%"
        filters.append(
            or_(
                CloudEvent.event_name.ilike(term),
                CloudEvent.principal_id.ilike(term),
                CloudEvent.source_ip.ilike(term),
                CloudEvent.event_source.ilike(term),
                CloudEvent.identity_arn.ilike(term),
            )
        )

    total = db.scalar(select(func.count(CloudEvent.id)).where(*filters)) or 0
    col = EVENT_SORT_FIELDS[sort_by]
    order_clause = desc(col) if sort_order == "desc" else asc(col)

    rows = list(
        db.scalars(
            select(CloudEvent)
            .where(*filters)
            .order_by(order_clause)
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
    )

    distinct_regions = [
        r
        for r in db.scalars(
            select(CloudEvent.region)
            .where(CloudEvent.workspace_id == ctx.workspace.id, CloudEvent.region != "")
            .distinct()
        )
    ]
    distinct_sources = [
        s
        for s in db.scalars(
            select(CloudEvent.event_source)
            .where(CloudEvent.workspace_id == ctx.workspace.id)
            .distinct()
        )
    ]

    return {
        "items": [_serialize_event_summary(e) for e in rows],
        "facets": {
            "regions": sorted(distinct_regions),
            "event_sources": sorted(distinct_sources),
        },
        "meta": {
            "total": total,
            "page": page,
            "page_size": page_size,
            "total_pages": max(1, (total + page_size - 1) // page_size),
        },
    }


@router.get("/events/{event_id}")
def get_event_detail(
    event_id: str,
    ctx: AuthContext = Depends(require_permission("events:read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    ev = db.scalar(
        select(CloudEvent).where(
            CloudEvent.workspace_id == ctx.workspace.id,
            CloudEvent.id == event_id,
        )
    )
    if ev is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "event_not_found", "message": "Event not found in workspace."},
        )
    return {
        **_serialize_event_summary(ev),
        "user_agent": ev.user_agent,
        "identity_name": ev.identity_name,
        "access_key_id_masked": ev.access_key_id_masked,
        "read_only": ev.read_only,
        "management_event": ev.management_event,
        "request_parameters": ev.request_parameters,
        "response_elements": ev.response_elements,
        "affected_resources": ev.affected_resources,
        "ocsf_payload": ev.ocsf_payload,
        "sanitized_raw": ev.sanitized_raw,
        "normalization_version": ev.normalization_version,
        "source_metadata": ev.source_metadata,
        "created_at": ev.created_at.isoformat(),
    }
