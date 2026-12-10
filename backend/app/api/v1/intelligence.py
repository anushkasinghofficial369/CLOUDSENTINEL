"""Identity Intelligence, Attack-Path Graph, Opt-in AWS Connector, Audit, and Health endpoints."""

from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Depends, File, HTTPException, Query, Request, Response, UploadFile, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, get_client_ip, require_permission
from app.core.config import Settings, get_settings
from app.core.database import check_db_health, get_db
from app.models.entities import (
    AuditEvent,
    CloudEvent,
    Finding,
    IAMPolicyRecord,
    IdentityEntity,
    IngestionJob,
    utcnow,
)
from app.repositories.audit import record_audit_event
from app.schemas.api import AWSCollectRequest, AWSVerifyRequest
from app.services.attack_graph.builder import (
    GRAPH_LIMITATIONS,
    InventoryValidationError,
    build_workspace_attack_graph,
    import_and_analyze_iam_inventory,
)
from app.services.aws.connector import (
    LEAST_PRIVILEGE_POLICY_TEMPLATE,
    READ_ONLY_AWS_ALLOWLIST,
    REQUIRED_IAM_PERMISSIONS,
    AWSConnectorError,
    collect_aws_readonly_snapshot,
    verify_aws_identity,
)
from app.services.detection.engine import run_workspace_detections
from app.services.ingestion.pipeline import (
    get_or_create_data_source,
    ingest_bytes_synchronously,
)

router = APIRouter(tags=["identities", "attack-graph", "aws", "audit", "health"])


@router.get("/identities")
def list_identities_and_policies(
    entity_type: str | None = Query(default=None),
    search: str | None = Query(default=None, max_length=120),
    ctx: AuthContext = Depends(require_permission("identities:read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    filters = [IdentityEntity.workspace_id == ctx.workspace.id]
    if entity_type:
        filters.append(IdentityEntity.entity_type == entity_type)

    entities = list(
        db.scalars(
            select(IdentityEntity)
            .where(*filters)
            .order_by(IdentityEntity.risk_score.desc())
        )
    )
    if search:
        q = search.lower().strip()
        entities = [
            e for e in entities if q in e.name.lower() or q in e.arn.lower()
        ]

    policies = list(
        db.scalars(
            select(IAMPolicyRecord)
            .where(IAMPolicyRecord.workspace_id == ctx.workspace.id)
            .order_by(IAMPolicyRecord.is_high_risk.desc(), IAMPolicyRecord.name.asc())
        )
    )

    return {
        "loaded": len(entities) > 0 or len(policies) > 0,
        "entities": [
            {
                "id": e.id,
                "entity_type": e.entity_type,
                "name": e.name,
                "arn": e.arn,
                "account_id": e.account_id,
                "privilege_level": e.privilege_level,
                "risk_score": e.risk_score,
                "risk_factors": e.risk_factors,
                "trust_policy": e.trust_policy,
                "attached_policies": e.attached_policies,
                "group_memberships": e.group_memberships,
                "permission_boundary_arn": e.permission_boundary_arn,
                "last_used_at": e.last_used_at.isoformat() if e.last_used_at else None,
                "metadata": e.metadata_json,
            }
            for e in entities
        ],
        "policies": [
            {
                "id": p.id,
                "name": p.name,
                "arn": p.arn,
                "policy_type": p.policy_type,
                "default_version_id": p.default_version_id,
                "is_high_risk": p.is_high_risk,
                "evaluation_summary": p.evaluation_summary,
                "document": p.document_json,
            }
            for p in policies
        ],
        "limitations": GRAPH_LIMITATIONS,
    }


@router.post("/identities/import", status_code=status.HTTP_201_CREATED)
async def import_iam_inventory_endpoint(
    request: Request,
    file: UploadFile | None = File(default=None),
    ctx: AuthContext = Depends(require_permission("identities:write")),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    if file is not None:
        raw_bytes = await file.read(settings.max_upload_bytes + 1)
        await file.close()
    else:
        raw_bytes = await request.body()

    if len(raw_bytes) > settings.max_upload_bytes:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail={"code": "upload_too_large", "message": "Inventory exceeds size limit."},
        )
    try:
        doc = json.loads(raw_bytes.decode("utf-8"))
        summary = import_and_analyze_iam_inventory(db, ctx.workspace.id, doc)
    except (UnicodeDecodeError, json.JSONDecodeError, InventoryValidationError) as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"code": "invalid_iam_inventory", "message": str(exc)},
        ) from exc

    get_or_create_data_source(
        db,
        workspace_id=ctx.workspace.id,
        name="IAM Inventory Snapshot",
        source_type="iam_fixture",
        metadata={"entities": summary["entities_count"], "policies": summary["policies_count"]},
    )
    generated = run_workspace_detections(db, ctx.workspace.id)
    summary["detection_findings_generated"] = generated

    record_audit_event(
        db,
        workspace_id=ctx.workspace.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        action="identity.inventory_imported",
        target_type="iam_inventory",
        target_id=ctx.workspace.id,
        ip_address=get_client_ip(request),
        details={
            "entities": summary["entities_count"],
            "policies": summary["policies_count"],
            "attack_paths": summary["attack_paths_count"],
        },
    )
    return summary


@router.get("/attack-graph")
def get_attack_graph(
    identity: str | None = Query(default=None, max_length=180),
    resource: str | None = Query(default=None, max_length=180),
    ctx: AuthContext = Depends(require_permission("identities:read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    return build_workspace_attack_graph(
        db,
        workspace_id=ctx.workspace.id,
        identity_filter=identity,
        resource_filter=resource,
    )


@router.get("/attack-graph/export")
def export_attack_graph_json(
    request: Request,
    ctx: AuthContext = Depends(require_permission("reports:export")),
    db: Session = Depends(get_db),
) -> Response:
    graph = build_workspace_attack_graph(db, workspace_id=ctx.workspace.id)
    record_audit_event(
        db,
        workspace_id=ctx.workspace.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        action="attack_graph.exported",
        target_type="attack_graph",
        target_id=ctx.workspace.id,
        ip_address=get_client_ip(request),
        details={"nodes": len(graph["nodes"]), "paths": len(graph["attack_paths"])},
    )
    return Response(
        content=json.dumps(graph, indent=2),
        media_type="application/json",
        headers={
            "Content-Disposition": 'attachment; filename="cloudsentinel-attack-graph.json"'
        },
    )


@router.get("/aws/specification")
def get_aws_connector_specification(
    ctx: AuthContext = Depends(require_permission("sources:read")),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    return {
        "opt_in_enabled_by_server": settings.aws_connector_enabled,
        "credential_storage_policy": (
            "CloudSentinel NEVER accepts or stores AWS access keys or secret keys in the database. "
            "Collection uses standard Boto3 credential providers (AWS CLI named profile or IAM role)."
        ),
        "allowlisted_operations": {
            svc: sorted(ops) for svc, ops in READ_ONLY_AWS_ALLOWLIST.items()
        },
        "required_iam_permissions": REQUIRED_IAM_PERMISSIONS,
        "least_privilege_policy_json": LEAST_PRIVILEGE_POLICY_TEMPLATE,
        "what_will_be_read": [
            "STS caller identity (account ID and role/user ARN) for pre-collection verification.",
            "CloudTrail LookupEvents management-event history (bounded up to 90 days; data events excluded unless exported).",
            "IAM users, roles, groups, role trust policies, and attached policy documents.",
            "IAM Access Analyzer findings where analyzers are configured in the selected region.",
        ],
    }


@router.post("/aws/verify")
def verify_aws_connection_endpoint(
    payload: AWSVerifyRequest,
    request: Request,
    ctx: AuthContext = Depends(require_permission("workspace:manage")),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    if not settings.aws_connector_enabled:
        return {
            "connected": False,
            "opt_in_disabled": True,
            "message": (
                "Live AWS Connector is disabled by default (CLOUDSENTINEL_AWS_CONNECTOR_ENABLED=false). "
                "Local synthetic workflows operate fully without AWS credentials."
            ),
            "required_permissions": REQUIRED_IAM_PERMISSIONS,
        }

    res = verify_aws_identity(
        profile_name=payload.profile_name,
        region_name=payload.region_name,
        role_arn=payload.role_arn,
        external_id=payload.external_id,
    )
    record_audit_event(
        db,
        workspace_id=ctx.workspace.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        action="aws.identity_verified",
        target_type="aws_account",
        target_id=res.account_id or "unconnected",
        ip_address=get_client_ip(request),
        details={
            "connected": res.connected,
            "region": res.region,
            "profile": res.profile_name,
            "error_code": res.error_code,
        },
    )
    return {
        "connected": res.connected,
        "opt_in_disabled": False,
        "account_id": res.account_id,
        "caller_arn": res.caller_arn,
        "user_id": res.user_id,
        "region": res.region,
        "profile_name": res.profile_name,
        "error_code": res.error_code,
        "error_message": res.error_message,
        "required_permissions": REQUIRED_IAM_PERMISSIONS,
    }


@router.post("/aws/collect")
def collect_aws_readonly_endpoint(
    payload: AWSCollectRequest,
    request: Request,
    ctx: AuthContext = Depends(require_permission("workspace:manage")),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    if not settings.aws_connector_enabled:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={
                "code": "aws_connector_disabled",
                "message": "Enable CLOUDSENTINEL_AWS_CONNECTOR_ENABLED=true to permit live AWS read-only collection.",
            },
        )
    if not payload.explicit_user_confirmation:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={
                "code": "confirmation_required",
                "message": "Explicit user initiation and permission acknowledgement is required before AWS collection.",
            },
        )

    try:
        snapshot = collect_aws_readonly_snapshot(
            profile_name=payload.profile_name,
            region_name=payload.region_name,
            role_arn=payload.role_arn,
            external_id=payload.external_id,
            lookback_hours=payload.lookback_hours,
            max_events=payload.max_events,
            collect_cloudtrail=payload.collect_cloudtrail,
            collect_iam=payload.collect_iam,
            collect_access_analyzer=payload.collect_access_analyzer,
        )
    except AWSConnectorError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail={"code": "aws_collection_failed", "message": str(exc)},
        ) from exc

    events_imported = 0
    if snapshot["cloudtrail_records"]:
        ct_bytes = json.dumps({"Records": snapshot["cloudtrail_records"]}).encode("utf-8")
        job = ingest_bytes_synchronously(
            db,
            workspace_id=ctx.workspace.id,
            user_id=ctx.user.id,
            raw_bytes=ct_bytes,
            filename=f"aws_lookup_{snapshot['account_id']}_{snapshot['region']}.json",
        )
        events_imported = job.processed_records

    if snapshot["iam_inventory"]:
        import_and_analyze_iam_inventory(db, ctx.workspace.id, snapshot["iam_inventory"])

    get_or_create_data_source(
        db,
        workspace_id=ctx.workspace.id,
        name=f"AWS Account {snapshot['account_id']} ({snapshot['region']})",
        source_type="aws_connector",
        metadata={
            "account_id": snapshot["account_id"],
            "caller_arn": snapshot["caller_arn"],
            "region": snapshot["region"],
            "partial_collection": snapshot["partial_collection"],
            "collected_at": snapshot["collected_at"],
        },
    )

    record_audit_event(
        db,
        workspace_id=ctx.workspace.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        action="aws.readonly_collection_completed",
        target_type="aws_account",
        target_id=snapshot["account_id"],
        ip_address=get_client_ip(request),
        details={
            "region": snapshot["region"],
            "events_imported": events_imported,
            "partial_collection": snapshot["partial_collection"],
            "partial_errors": snapshot["partial_errors"],
        },
    )

    return {
        "account_id": snapshot["account_id"],
        "caller_arn": snapshot["caller_arn"],
        "region": snapshot["region"],
        "collected_at": snapshot["collected_at"],
        "events_imported": events_imported,
        "iam_imported": snapshot["iam_inventory"] is not None,
        "access_analyzer_findings_count": len(snapshot["access_analyzer_findings"]),
        "partial_collection": snapshot["partial_collection"],
        "partial_errors": snapshot["partial_errors"],
        "warnings": snapshot["warnings"],
    }


@router.get("/audit")
def list_audit_events(
    action_filter: str | None = Query(default=None, alias="action"),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=30, ge=1, le=200),
    ctx: AuthContext = Depends(require_permission("audit:read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    filters = [AuditEvent.workspace_id == ctx.workspace.id]
    if action_filter:
        filters.append(AuditEvent.action.ilike(f"%{action_filter}%"))

    total = db.scalar(select(func.count(AuditEvent.id)).where(*filters)) or 0
    rows = list(
        db.scalars(
            select(AuditEvent)
            .where(*filters)
            .order_by(AuditEvent.created_at.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
    )
    return {
        "items": [
            {
                "id": r.id,
                "actor_email": r.actor_email,
                "action": r.action,
                "target_type": r.target_type,
                "target_id": r.target_id,
                "ip_address": r.ip_address,
                "details": r.details,
                "created_at": r.created_at.isoformat(),
            }
            for r in rows
        ],
        "meta": {
            "total": total,
            "page": page,
            "page_size": page_size,
            "total_pages": max(1, (total + page_size - 1) // page_size),
        },
    }


@router.get("/health")
@router.get("/health/live")
def health_liveness(settings: Settings = Depends(get_settings)) -> dict[str, Any]:
    return {
        "status": "ok",
        "service": settings.app_name,
        "version": settings.app_version,
        "environment": settings.environment,
        "timestamp_utc": utcnow().isoformat(),
    }


@router.get("/health/ready")
def health_readiness(response: Response) -> dict[str, Any]:
    ok, dialect_or_err = check_db_health()
    if not ok:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
        return {"status": "degraded", "database_ready": False, "detail": dialect_or_err}
    return {"status": "ready", "database_ready": True, "database_dialect": dialect_or_err}


@router.get("/health/metrics")
def operational_metrics(
    ctx: AuthContext = Depends(require_permission("workspace:read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    ws_id = ctx.workspace.id
    return {
        "workspace_id": ws_id,
        "events_persisted": db.scalar(
            select(func.count(CloudEvent.id)).where(CloudEvent.workspace_id == ws_id)
        )
        or 0,
        "findings_total": db.scalar(
            select(func.count(Finding.id)).where(Finding.workspace_id == ws_id)
        )
        or 0,
        "ingestion_jobs_total": db.scalar(
            select(func.count(IngestionJob.id)).where(IngestionJob.workspace_id == ws_id)
        )
        or 0,
        "identities_indexed": db.scalar(
            select(func.count(IdentityEntity.id)).where(IdentityEntity.workspace_id == ws_id)
        )
        or 0,
    }
