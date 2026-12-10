"""Pydantic v2 request and response schemas for /api/v1."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field


class LoginRequest(BaseModel):
    email: str = Field(min_length=3, max_length=255)
    password: str = Field(min_length=1, max_length=256)


class RegisterBootstrapRequest(BaseModel):
    email: str = Field(min_length=5, max_length=255)
    full_name: str = Field(min_length=2, max_length=120)
    password: str = Field(min_length=10, max_length=256)
    workspace_name: str = Field(min_length=2, max_length=120, default="Primary AWS Security")


class SwitchWorkspaceRequest(BaseModel):
    workspace_id: str = Field(min_length=8, max_length=64)


class WorkspaceCreateRequest(BaseModel):
    name: str = Field(min_length=2, max_length=140)
    description: str = Field(default="", max_length=500)
    retention_days: int = Field(default=90, ge=7, le=3650)


class WorkspaceSettingsUpdateRequest(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=140)
    description: str | None = Field(default=None, max_length=500)
    retention_days: int | None = Field(default=None, ge=7, le=3650)
    detection_preferences: dict[str, Any] | None = None


class MemberCreateRequest(BaseModel):
    email: str = Field(min_length=5, max_length=255)
    full_name: str = Field(min_length=2, max_length=120)
    password: str = Field(min_length=10, max_length=256)
    role_name: Literal["Administrator", "Security Analyst", "Viewer"]


class MemberRoleUpdateRequest(BaseModel):
    role_name: Literal["Administrator", "Security Analyst", "Viewer"]


class FindingStatusUpdateRequest(BaseModel):
    status: Literal["New", "Acknowledged", "Investigating", "Resolved", "False Positive"]
    resolution_summary: str = Field(default="", max_length=2000)


class FindingAssignRequest(BaseModel):
    assigned_to_user_id: str | None = Field(default=None, max_length=64)


class NoteCreateRequest(BaseModel):
    body: str = Field(min_length=1, max_length=4000)
    note_type: Literal["analyst_note", "triage_hypothesis", "remediation_step"] = "analyst_note"


class RuleToggleUpdateRequest(BaseModel):
    enabled: bool
    threshold_override: int | None = Field(default=None, ge=2, le=100)
    window_seconds_override: int | None = Field(default=None, ge=60, le=86400)


class SampleDatasetImportRequest(BaseModel):
    dataset: Literal[
        "normal_cloudtrail",
        "suspicious_cloudtrail",
        "ocsf_sample",
        "iam_inventory",
        "full_demo_scenario",
    ]


class AWSVerifyRequest(BaseModel):
    profile_name: str | None = Field(default=None, max_length=80)
    region_name: str = Field(default="us-east-1", min_length=4, max_length=32)
    role_arn: str | None = Field(default=None, max_length=255)
    external_id: str | None = Field(default=None, max_length=128)


class AWSCollectRequest(BaseModel):
    profile_name: str | None = Field(default=None, max_length=80)
    region_name: str = Field(default="us-east-1", min_length=4, max_length=32)
    role_arn: str | None = Field(default=None, max_length=255)
    external_id: str | None = Field(default=None, max_length=128)
    lookback_hours: int = Field(default=24, ge=1, le=2160)
    max_events: int = Field(default=200, ge=1, le=1000)
    collect_cloudtrail: bool = True
    collect_iam: bool = True
    collect_access_analyzer: bool = True
    explicit_user_confirmation: bool


class PaginatedMeta(BaseModel):
    total: int
    page: int
    page_size: int
    total_pages: int


class UserSessionProfile(BaseModel):
    id: str
    email: str
    full_name: str
    active_workspace: dict[str, Any]
    role: str
    permissions: list[str]
    workspaces: list[dict[str, Any]]
    csrf_token: str
    demo_environment: bool = False


class IngestionJobOut(BaseModel):
    id: str
    source_name: str
    source_format: str
    status: str
    total_records: int
    processed_records: int
    duplicate_records: int
    failed_records: int
    findings_generated: int
    error_details: list[dict[str, Any]]
    started_at: datetime | None
    completed_at: datetime | None
    created_at: datetime
