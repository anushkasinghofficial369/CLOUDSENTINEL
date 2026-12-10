"""Data Ingestion API: multipart upload, JSON import, bundled synthetic datasets, and background jobs."""

from __future__ import annotations

import json
from typing import Any

from fastapi import (
    APIRouter,
    BackgroundTasks,
    Depends,
    File,
    HTTPException,
    Query,
    Request,
    UploadFile,
    status,
)
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, get_client_ip, require_permission
from app.core.config import Settings, get_settings
from app.core.database import get_db, get_session_factory
from app.models.entities import DataSource, IngestionJob, utcnow
from app.repositories.audit import record_audit_event
from app.schemas.api import IngestionJobOut, SampleDatasetImportRequest
from app.services.attack_graph.builder import import_and_analyze_iam_inventory
from app.services.detection.engine import run_workspace_detections
from app.services.ingestion.pipeline import (
    IngestionPayloadError,
    create_ingestion_job,
    execute_ingestion_job,
    get_or_create_data_source,
    ingest_bytes_synchronously,
    parse_raw_upload_bytes,
    sanitize_filename,
)

router = APIRouter(prefix="/ingestion", tags=["ingestion"])


def _run_background_ingestion(job_id: str, raw_records: list[Any]) -> None:
    session_factory = get_session_factory()
    with session_factory() as bg_db:
        job = bg_db.scalar(select(IngestionJob).where(IngestionJob.id == job_id))
        if job is not None:
            execute_ingestion_job(bg_db, job, raw_records)


def _job_to_out(job: IngestionJob) -> IngestionJobOut:
    return IngestionJobOut(
        id=job.id,
        source_name=job.source_name,
        source_format=job.source_format,
        status=job.status,
        total_records=job.total_records,
        processed_records=job.processed_records,
        duplicate_records=job.duplicate_records,
        failed_records=job.failed_records,
        findings_generated=job.findings_generated,
        error_details=job.error_details,
        started_at=job.started_at,
        completed_at=job.completed_at,
        created_at=job.created_at,
    )


@router.get("/sources")
def list_data_sources(
    ctx: AuthContext = Depends(require_permission("sources:read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    sources = list(
        db.scalars(
            select(DataSource)
            .where(DataSource.workspace_id == ctx.workspace.id)
            .order_by(DataSource.updated_at.desc())
        )
    )
    return {
        "items": [
            {
                "id": s.id,
                "name": s.name,
                "source_type": s.source_type,
                "provider": s.provider,
                "status": s.status,
                "config_metadata": s.config_metadata,
                "last_collected_at": s.last_collected_at.isoformat()
                if s.last_collected_at
                else None,
                "created_at": s.created_at.isoformat(),
            }
            for s in sources
        ]
    }


@router.get("/jobs")
def list_ingestion_jobs(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    ctx: AuthContext = Depends(require_permission("sources:read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    total = (
        db.scalar(
            select(func.count(IngestionJob.id)).where(
                IngestionJob.workspace_id == ctx.workspace.id
            )
        )
        or 0
    )
    jobs = list(
        db.scalars(
            select(IngestionJob)
            .where(IngestionJob.workspace_id == ctx.workspace.id)
            .order_by(IngestionJob.created_at.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
    )
    return {
        "items": [_job_to_out(j).model_dump(mode="json") for j in jobs],
        "meta": {
            "total": total,
            "page": page,
            "page_size": page_size,
            "total_pages": max(1, (total + page_size - 1) // page_size),
        },
    }


@router.get("/jobs/{job_id}")
def get_ingestion_job(
    job_id: str,
    ctx: AuthContext = Depends(require_permission("sources:read")),
    db: Session = Depends(get_db),
) -> IngestionJobOut:
    job = db.scalar(
        select(IngestionJob).where(
            IngestionJob.workspace_id == ctx.workspace.id,
            IngestionJob.id == job_id,
        )
    )
    if job is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "job_not_found", "message": "Ingestion job not found."},
        )
    return _job_to_out(job)


@router.post("/upload", status_code=status.HTTP_201_CREATED)
async def upload_event_file(
    request: Request,
    background_tasks: BackgroundTasks,
    file: UploadFile = File(...),
    async_mode: bool = Query(default=False),
    ctx: AuthContext = Depends(require_permission("sources:write")),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> IngestionJobOut:
    """Validate and import CloudTrail JSON, CloudTrail JSONL, or OCSF v1.1 JSON files."""
    # Read up to max_upload_bytes + 1 so oversized streams are rejected without exhausting memory
    raw_bytes = await file.read(settings.max_upload_bytes + 1)
    await file.close()
    safe_name = sanitize_filename(file.filename or "upload.json")

    try:
        fmt, raw_records = parse_raw_upload_bytes(
            raw_bytes,
            filename=safe_name,
            max_bytes=settings.max_upload_bytes,
            max_records=settings.max_records_per_import,
        )
    except IngestionPayloadError as exc:
        code_status = (
            status.HTTP_413_CONTENT_TOO_LARGE
            if "exceeds" in str(exc).lower()
            else status.HTTP_400_BAD_REQUEST
        )
        raise HTTPException(
            status_code=code_status,
            detail={"code": "invalid_upload", "message": str(exc)},
        ) from exc

    ds = get_or_create_data_source(
        db,
        workspace_id=ctx.workspace.id,
        name=f"Upload: {safe_name}",
        source_type="ocsf_file" if "ocsf" in fmt else "cloudtrail_file",
        metadata={"format": fmt, "size_bytes": len(raw_bytes)},
    )
    job = create_ingestion_job(
        db,
        workspace_id=ctx.workspace.id,
        user_id=ctx.user.id,
        source_name=safe_name,
        source_format=fmt,
        total_records=len(raw_records),
        data_source_id=ds.id,
    )

    if async_mode or len(raw_records) > 2500:
        background_tasks.add_task(_run_background_ingestion, job.id, raw_records)
        record_audit_event(
            db,
            workspace_id=ctx.workspace.id,
            actor_user_id=ctx.user.id,
            actor_email=ctx.user.email,
            action="ingestion.job_queued",
            target_type="ingestion_job",
            target_id=job.id,
            ip_address=get_client_ip(request),
            details={"filename": safe_name, "records": len(raw_records)},
        )
        return _job_to_out(job)

    finished_job = execute_ingestion_job(db, job, raw_records)
    record_audit_event(
        db,
        workspace_id=ctx.workspace.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        action="ingestion.completed",
        target_type="ingestion_job",
        target_id=finished_job.id,
        ip_address=get_client_ip(request),
        details={
            "filename": safe_name,
            "status": finished_job.status,
            "processed": finished_job.processed_records,
            "duplicates": finished_job.duplicate_records,
            "failed": finished_job.failed_records,
            "findings_generated": finished_job.findings_generated,
        },
    )
    return _job_to_out(finished_job)


@router.post("/raw", status_code=status.HTTP_201_CREATED)
async def ingest_raw_json_body(
    request: Request,
    source_name: str = Query(default="api_json_submission.json"),
    ctx: AuthContext = Depends(require_permission("sources:write")),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> IngestionJobOut:
    raw_bytes = await request.body()
    try:
        job = ingest_bytes_synchronously(
            db,
            workspace_id=ctx.workspace.id,
            user_id=ctx.user.id,
            raw_bytes=raw_bytes,
            filename=source_name,
        )
    except IngestionPayloadError as exc:
        code_status = (
            status.HTTP_413_CONTENT_TOO_LARGE
            if "exceeds" in str(exc).lower()
            else status.HTTP_400_BAD_REQUEST
        )
        raise HTTPException(
            status_code=code_status,
            detail={"code": "invalid_payload", "message": str(exc)},
        ) from exc

    record_audit_event(
        db,
        workspace_id=ctx.workspace.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        action="ingestion.raw_imported",
        target_type="ingestion_job",
        target_id=job.id,
        ip_address=get_client_ip(request),
        details={"processed": job.processed_records, "findings": job.findings_generated},
    )
    return _job_to_out(job)


@router.post("/sample-dataset", status_code=status.HTTP_201_CREATED)
def import_bundled_sample_dataset(
    payload: SampleDatasetImportRequest,
    request: Request,
    ctx: AuthContext = Depends(require_permission("sources:write")),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    """Import one of the clearly labeled synthetic demonstration datasets into the active workspace."""
    sdir = settings.sample_data_directory
    summary: dict[str, Any] = {"dataset": payload.dataset, "synthetic": True, "jobs": []}

    if payload.dataset in ("iam_inventory", "full_demo_scenario"):
        iam_file = sdir / "iam-inventory" / "aws_iam_posture.json"
        inv_doc = json.loads(iam_file.read_text(encoding="utf-8"))
        inv_res = import_and_analyze_iam_inventory(db, ctx.workspace.id, inv_doc)
        get_or_create_data_source(
            db,
            workspace_id=ctx.workspace.id,
            name="Synthetic IAM Posture Snapshot",
            source_type="iam_fixture",
            metadata={"synthetic": True, "updated_at": utcnow().isoformat()},
        )
        summary["iam_summary"] = inv_res

    files_to_load = []
    if payload.dataset == "normal_cloudtrail":
        files_to_load.append(sdir / "normal" / "cloudtrail_baseline.json")
    elif payload.dataset == "suspicious_cloudtrail":
        files_to_load.append(sdir / "suspicious" / "cloudtrail_attack_scenario.json")
    elif payload.dataset == "ocsf_sample":
        files_to_load.append(sdir / "ocsf" / "ocsf_v1_1_events.json")
    elif payload.dataset == "full_demo_scenario":
        files_to_load.extend(
            [
                sdir / "normal" / "cloudtrail_baseline.json",
                sdir / "suspicious" / "cloudtrail_attack_scenario.json",
                sdir / "ocsf" / "ocsf_v1_1_events.json",
            ]
        )

    for fp in files_to_load:
        job = ingest_bytes_synchronously(
            db,
            workspace_id=ctx.workspace.id,
            user_id=ctx.user.id,
            raw_bytes=fp.read_bytes(),
            filename=fp.name,
        )
        summary["jobs"].append(_job_to_out(job).model_dump(mode="json"))

    if payload.dataset in ("iam_inventory", "full_demo_scenario"):
        extra_findings = run_workspace_detections(db, ctx.workspace.id)
        summary["post_inventory_findings_generated"] = extra_findings

    record_audit_event(
        db,
        workspace_id=ctx.workspace.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        action="ingestion.synthetic_sample_loaded",
        target_type="workspace",
        target_id=ctx.workspace.id,
        ip_address=get_client_ip(request),
        details={"dataset": payload.dataset},
    )
    return summary
