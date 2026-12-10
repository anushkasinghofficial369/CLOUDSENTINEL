"""Data Ingestion Engine supporting CloudTrail JSON, CloudTrail JSONL, and OCSF JSON."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.entities import CloudEvent, DataSource, IngestionJob, utcnow
from app.services.detection.engine import run_workspace_detections
from app.services.normalization.normalizer import NormalizationError, normalize_event


class IngestionPayloadError(ValueError):
    """Raised when an upload violates file-content, size, or structural safety checks."""


def sanitize_filename(raw_name: str) -> str:
    """Prevent path traversal and control-character injection in source names."""
    base = Path(raw_name or "uploaded-events.json").name
    cleaned = "".join(ch for ch in base if ch.isalnum() or ch in ("-", "_", "."))
    return (cleaned or "uploaded-events.json")[:140]


def parse_raw_upload_bytes(
    raw_bytes: bytes,
    filename: str = "upload.json",
    max_bytes: int | None = None,
    max_records: int | None = None,
) -> tuple[str, list[Any]]:
    """Inspect and safely parse bytes into a list of raw event records without trusting extensions."""
    settings = get_settings()
    limit_bytes = max_bytes or settings.max_upload_bytes
    limit_records = max_records or settings.max_records_per_import

    if len(raw_bytes) == 0:
        raise IngestionPayloadError("Uploaded payload is empty.")
    if len(raw_bytes) > limit_bytes:
        raise IngestionPayloadError(
            f"Upload size ({len(raw_bytes)} bytes) exceeds maximum allowed ({limit_bytes} bytes)."
        )
    if b"\x00" in raw_bytes[:4096]:
        raise IngestionPayloadError("Binary file rejected: expected UTF-8 JSON or JSONL text.")

    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise IngestionPayloadError("File encoding must be valid UTF-8.") from exc

    stripped = text.strip()
    if not stripped:
        raise IngestionPayloadError("Uploaded file contains only whitespace.")

    # Try standard JSON first (handles CloudTrail {"Records": [...]}, single object, or JSON array)
    try:
        parsed = json.loads(stripped)
        if isinstance(parsed, dict):
            if "Records" in parsed:
                if not isinstance(parsed["Records"], list):
                    raise IngestionPayloadError("CloudTrail 'Records' field must be a JSON array.")
                records = parsed["Records"]
                fmt = "cloudtrail_records_json"
            else:
                records = [parsed]
                fmt = "ocsf_json" if "class_uid" in parsed else "cloudtrail_single_json"
        elif isinstance(parsed, list):
            records = parsed
            fmt = (
                "ocsf_json_array"
                if (records and isinstance(records[0], dict) and "class_uid" in records[0])
                else "json_array"
            )
        else:
            raise IngestionPayloadError(
                "Unsupported JSON root type; expected object or array of event objects."
            )
    except json.JSONDecodeError as root_err:
        # Attempt line-delimited JSONL if multi-line or .jsonl
        lines = [ln.strip() for ln in stripped.splitlines() if ln.strip()]
        if len(lines) == 1 and not filename.lower().endswith(".jsonl"):
            raise IngestionPayloadError(f"Malformed JSON document: {root_err.msg}") from root_err

        records = []
        valid_lines = 0
        for line_no, line in enumerate(lines, start=1):
            try:
                item = json.loads(line)
                records.append(item)
                if isinstance(item, dict):
                    valid_lines += 1
            except json.JSONDecodeError as line_err:
                records.append(
                    {
                        "_malformed_jsonl": True,
                        "line": line_no,
                        "reason": line_err.msg,
                    }
                )
        if valid_lines == 0 and len(lines) > 0 and not filename.lower().endswith(".jsonl"):
            raise IngestionPayloadError(
                "Unsupported data format: neither valid JSON nor JSONL."
            ) from root_err
        fmt = "jsonl"

    if len(records) > limit_records:
        raise IngestionPayloadError(
            f"Record count ({len(records)}) exceeds limit of {limit_records} records per job."
        )

    return fmt, records


def get_or_create_data_source(
    db: Session,
    workspace_id: str,
    name: str,
    source_type: str,
    metadata: dict[str, Any] | None = None,
) -> DataSource:
    ds = db.scalar(
        select(DataSource).where(
            DataSource.workspace_id == workspace_id,
            DataSource.name == name,
        )
    )
    if ds is None:
        ds = DataSource(
            workspace_id=workspace_id,
            name=name[:120],
            source_type=source_type,
            provider="aws",
            status="active",
            config_metadata=metadata or {},
            last_collected_at=utcnow(),
        )
        db.add(ds)
        db.flush()
    else:
        ds.last_collected_at = utcnow()
        if metadata:
            ds.config_metadata = {**ds.config_metadata, **metadata}
    return ds


def create_ingestion_job(
    db: Session,
    *,
    workspace_id: str,
    user_id: str | None,
    source_name: str,
    source_format: str,
    total_records: int,
    data_source_id: str | None = None,
) -> IngestionJob:
    safe_name = sanitize_filename(source_name)
    job = IngestionJob(
        workspace_id=workspace_id,
        data_source_id=data_source_id,
        initiated_by_user_id=user_id,
        source_name=safe_name,
        source_format=source_format,
        status="Pending",
        total_records=total_records,
    )
    db.add(job)
    db.commit()
    db.refresh(job)
    return job


def execute_ingestion_job(
    db: Session,
    job: IngestionJob,
    raw_records: list[Any],
) -> IngestionJob:
    """Process records through validation -> normalization -> idempotent storage -> detection."""
    job.status = "Processing"
    job.started_at = utcnow()
    db.commit()

    try:
        existing_fps = set(
            db.scalars(
                select(CloudEvent.event_fingerprint).where(
                    CloudEvent.workspace_id == job.workspace_id
                )
            )
        )
        existing_pids = set(
            db.scalars(
                select(CloudEvent.provider_event_id).where(
                    CloudEvent.workspace_id == job.workspace_id
                )
            )
        )

        processed = 0
        duplicates = 0
        failed = 0
        errors: list[dict[str, Any]] = []

        for idx, raw_rec in enumerate(raw_records):
            try:
                norm = normalize_event(raw_rec, source_name=job.source_name)
            except (NormalizationError, ValueError, TypeError) as exc:
                failed += 1
                if len(errors) < 50:
                    errors.append({"record_index": idx, "error": str(exc)[:240]})
                continue

            if (
                norm.event_fingerprint in existing_fps
                or norm.provider_event_id in existing_pids
            ):
                duplicates += 1
                continue

            existing_fps.add(norm.event_fingerprint)
            existing_pids.add(norm.provider_event_id)

            db.add(
                CloudEvent(
                    workspace_id=job.workspace_id,
                    ingestion_job_id=job.id,
                    provider_event_id=norm.provider_event_id,
                    event_fingerprint=norm.event_fingerprint,
                    provider=norm.provider,
                    account_id=norm.account_id,
                    region=norm.region,
                    event_time=norm.event_time,
                    event_source=norm.event_source,
                    event_name=norm.event_name,
                    event_category=norm.event_category,
                    outcome=norm.outcome,
                    error_code=norm.error_code,
                    source_ip=norm.source_ip,
                    user_agent=norm.user_agent,
                    identity_type=norm.identity_type,
                    principal_id=norm.principal_id,
                    identity_arn=norm.identity_arn,
                    identity_name=norm.identity_name,
                    access_key_id_masked=norm.access_key_id_masked,
                    mfa_authenticated=norm.mfa_authenticated,
                    read_only=norm.read_only,
                    management_event=norm.management_event,
                    request_parameters=norm.request_parameters,
                    response_elements=norm.response_elements,
                    affected_resources=norm.affected_resources,
                    ocsf_class_uid=norm.ocsf_class_uid,
                    ocsf_class_name=norm.ocsf_class_name,
                    ocsf_payload=norm.ocsf_payload,
                    sanitized_raw=norm.sanitized_raw,
                    normalization_version=norm.normalization_version,
                    source_metadata=norm.source_metadata,
                )
            )
            processed += 1

        db.commit()

        new_findings = run_workspace_detections(db, job.workspace_id)

        job.processed_records = processed
        job.duplicate_records = duplicates
        job.failed_records = failed
        job.findings_generated = new_findings
        job.error_details = errors
        job.completed_at = utcnow()
        if processed == 0 and duplicates == 0 and failed > 0:
            job.status = "Failed"
        elif failed > 0:
            job.status = "Completed with errors"
        else:
            job.status = "Completed"
        db.commit()
        db.refresh(job)
        return job
    except Exception as exc:
        db.rollback()
        job.status = "Failed"
        job.completed_at = utcnow()
        job.error_details = [{"record_index": -1, "error": f"Pipeline failure: {str(exc)[:200]}"}]
        db.add(job)
        db.commit()
        raise


def ingest_bytes_synchronously(
    db: Session,
    *,
    workspace_id: str,
    user_id: str | None,
    raw_bytes: bytes,
    filename: str,
) -> IngestionJob:
    source_format, raw_records = parse_raw_upload_bytes(raw_bytes, filename=filename)
    safe_name = sanitize_filename(filename)
    ds = get_or_create_data_source(
        db,
        workspace_id=workspace_id,
        name=f"Upload: {safe_name}",
        source_type="ocsf_file" if "ocsf" in source_format else "cloudtrail_file",
        metadata={"format": source_format},
    )
    job = create_ingestion_job(
        db,
        workspace_id=workspace_id,
        user_id=user_id,
        source_name=safe_name,
        source_format=source_format,
        total_records=len(raw_records),
        data_source_id=ds.id,
    )
    return execute_ingestion_job(db, job, raw_records)
