"""Normalized SQLAlchemy 2.x ORM models for CloudSentinel."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base


def utcnow() -> datetime:
    return datetime.now(UTC)


def new_uuid() -> str:
    return str(uuid.uuid4())


class User(Base):
    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    email: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    full_name: Mapped[str] = mapped_column(String(120), nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )

    memberships: Mapped[list[WorkspaceMembership]] = relationship(
        "WorkspaceMembership", back_populates="user", cascade="all, delete-orphan"
    )
    sessions: Mapped[list[UserSession]] = relationship(
        "UserSession", back_populates="user", cascade="all, delete-orphan"
    )


class Workspace(Base):
    __tablename__ = "workspaces"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    slug: Mapped[str] = mapped_column(String(80), unique=True, nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(140), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    retention_days: Mapped[int] = mapped_column(Integer, default=90, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )

    memberships: Mapped[list[WorkspaceMembership]] = relationship(
        "WorkspaceMembership", back_populates="workspace", cascade="all, delete-orphan"
    )


class Role(Base):
    __tablename__ = "roles"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    name: Mapped[str] = mapped_column(String(40), unique=True, nullable=False, index=True)
    description: Mapped[str] = mapped_column(String(255), nullable=False)
    permissions: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )


class WorkspaceMembership(Base):
    __tablename__ = "workspace_memberships"
    __table_args__ = (
        UniqueConstraint("user_id", "workspace_id", name="uq_user_workspace"),
        Index("ix_membership_workspace_role", "workspace_id", "role_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    workspace_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    role_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("roles.id", ondelete="RESTRICT"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )

    user: Mapped[User] = relationship("User", back_populates="memberships")
    workspace: Mapped[Workspace] = relationship("Workspace", back_populates="memberships")
    role: Mapped[Role] = relationship("Role")


class UserSession(Base):
    __tablename__ = "user_sessions"
    __table_args__ = (Index("ix_session_expires", "expires_at"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    active_workspace_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    ip_address: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    user_agent: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    user: Mapped[User] = relationship("User", back_populates="sessions")
    active_workspace: Mapped[Workspace] = relationship("Workspace")


class DataSource(Base):
    __tablename__ = "data_sources"
    __table_args__ = (
        UniqueConstraint("workspace_id", "name", name="uq_workspace_source_name"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    workspace_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    source_type: Mapped[str] = mapped_column(
        String(40), nullable=False
    )  # cloudtrail_file | ocsf_file | aws_connector | iam_fixture
    provider: Mapped[str] = mapped_column(String(32), default="aws", nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="active", nullable=False)
    config_metadata: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    last_collected_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )


class IngestionJob(Base):
    __tablename__ = "ingestion_jobs"
    __table_args__ = (Index("ix_ingestion_workspace_created", "workspace_id", "created_at"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    workspace_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    data_source_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("data_sources.id", ondelete="SET NULL"), nullable=True
    )
    initiated_by_user_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    source_name: Mapped[str] = mapped_column(String(180), nullable=False)
    source_format: Mapped[str] = mapped_column(String(40), nullable=False)
    status: Mapped[str] = mapped_column(
        String(40), nullable=False
    )  # Pending | Processing | Completed | Completed with errors | Failed
    total_records: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    processed_records: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    duplicate_records: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    failed_records: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    findings_generated: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    error_details: Mapped[list[dict[str, Any]]] = mapped_column(
        JSON, default=list, nullable=False
    )
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )


class CloudEvent(Base):
    __tablename__ = "cloud_events"
    __table_args__ = (
        UniqueConstraint(
            "workspace_id", "event_fingerprint", name="uq_workspace_event_fingerprint"
        ),
        UniqueConstraint(
            "workspace_id", "provider_event_id", name="uq_workspace_provider_event_id"
        ),
        Index("ix_events_workspace_time", "workspace_id", "event_time"),
        Index("ix_events_workspace_name", "workspace_id", "event_name"),
        Index("ix_events_workspace_principal", "workspace_id", "principal_id"),
        Index("ix_events_workspace_ip", "workspace_id", "source_ip"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    workspace_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    ingestion_job_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("ingestion_jobs.id", ondelete="SET NULL"), nullable=True
    )
    provider_event_id: Mapped[str] = mapped_column(String(128), nullable=False)
    event_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    provider: Mapped[str] = mapped_column(String(32), default="aws", nullable=False)
    account_id: Mapped[str] = mapped_column(String(32), default="", nullable=False)
    region: Mapped[str] = mapped_column(String(48), default="", nullable=False)
    event_time: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    event_source: Mapped[str] = mapped_column(String(128), nullable=False)
    event_name: Mapped[str] = mapped_column(String(128), nullable=False)
    event_category: Mapped[str] = mapped_column(String(64), default="management", nullable=False)
    outcome: Mapped[str] = mapped_column(String(32), nullable=False)  # success | failure | unknown
    error_code: Mapped[str] = mapped_column(String(128), default="", nullable=False)
    source_ip: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    user_agent: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    identity_type: Mapped[str] = mapped_column(String(64), default="unknown", nullable=False)
    principal_id: Mapped[str] = mapped_column(String(180), default="unknown", nullable=False)
    identity_arn: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    identity_name: Mapped[str] = mapped_column(String(128), default="", nullable=False)
    access_key_id_masked: Mapped[str] = mapped_column(String(32), default="", nullable=False)
    mfa_authenticated: Mapped[str] = mapped_column(
        String(16), default="unknown", nullable=False
    )  # true | false | unknown
    read_only: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    management_event: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    request_parameters: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    response_elements: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    affected_resources: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    ocsf_class_uid: Mapped[int] = mapped_column(Integer, default=3004, nullable=False)
    ocsf_class_name: Mapped[str] = mapped_column(
        String(80), default="API Activity", nullable=False
    )
    ocsf_payload: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    sanitized_raw: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    normalization_version: Mapped[str] = mapped_column(
        String(24), default="1.1.0-ocsf-1.1.0", nullable=False
    )
    source_metadata: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )


class DetectionRuleModel(Base):
    __tablename__ = "detection_rules"
    __table_args__ = (
        UniqueConstraint("workspace_id", "rule_id", name="uq_workspace_rule_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    workspace_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False, index=True
    )
    rule_id: Mapped[str] = mapped_column(String(48), nullable=False)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(String(24), nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    version: Mapped[str] = mapped_column(String(24), nullable=False)
    rule_type: Mapped[str] = mapped_column(String(32), default="event", nullable=False)
    threshold_override: Mapped[int | None] = mapped_column(Integer, nullable=True)
    window_seconds_override: Mapped[int | None] = mapped_column(Integer, nullable=True)
    mitre_mappings: Mapped[list[dict[str, str]]] = mapped_column(
        JSON, default=list, nullable=False
    )
    references: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    recommended_steps: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    definition_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    last_triggered_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )


class RuleVersion(Base):
    __tablename__ = "rule_versions"
    __table_args__ = (
        UniqueConstraint(
            "detection_rule_pk", "version", "definition_hash", name="uq_rule_version_hash"
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    detection_rule_pk: Mapped[str] = mapped_column(
        String(36), ForeignKey("detection_rules.id", ondelete="CASCADE"), nullable=False
    )
    version: Mapped[str] = mapped_column(String(24), nullable=False)
    definition_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    definition_snapshot: Mapped[dict[str, Any]] = mapped_column(
        JSON, default=dict, nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )


class Finding(Base):
    __tablename__ = "findings"
    __table_args__ = (
        UniqueConstraint("workspace_id", "dedup_key", name="uq_workspace_finding_dedup"),
        Index("ix_findings_workspace_status", "workspace_id", "status"),
        Index("ix_findings_workspace_severity", "workspace_id", "severity"),
        Index("ix_findings_workspace_risk", "workspace_id", "risk_score"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    workspace_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    dedup_key: Mapped[str] = mapped_column(String(64), nullable=False)
    rule_id: Mapped[str] = mapped_column(String(48), nullable=False, index=True)
    rule_name: Mapped[str] = mapped_column(String(160), nullable=False)
    rule_version: Mapped[str] = mapped_column(String(24), default="1.0.0", nullable=False)
    title: Mapped[str] = mapped_column(String(220), nullable=False)
    severity: Mapped[str] = mapped_column(
        String(24), nullable=False
    )  # Critical | High | Medium | Low | Informational
    confidence: Mapped[float] = mapped_column(Float, default=0.75, nullable=False)
    confidence_rationale: Mapped[str] = mapped_column(Text, default="", nullable=False)
    risk_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    risk_breakdown: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    status: Mapped[str] = mapped_column(
        String(32), default="New", nullable=False
    )  # New | Acknowledged | Investigating | Resolved | False Positive
    first_observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    associated_principal: Mapped[str] = mapped_column(String(180), default="", nullable=False)
    associated_arn: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    source_ip: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    related_resources: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    explanation: Mapped[str] = mapped_column(Text, nullable=False)
    evidence_summary: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    recommended_steps: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    mitre_techniques: Mapped[list[dict[str, str]]] = mapped_column(
        JSON, default=list, nullable=False
    )
    assigned_to_user_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    resolution_summary: Mapped[str] = mapped_column(Text, default="", nullable=False)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )

    evidence_links: Mapped[list[FindingEvidence]] = relationship(
        "FindingEvidence", back_populates="finding", cascade="all, delete-orphan"
    )
    notes: Mapped[list[InvestigationNote]] = relationship(
        "InvestigationNote", back_populates="finding", cascade="all, delete-orphan"
    )
    assigned_to: Mapped[User | None] = relationship("User")


class FindingEvidence(Base):
    __tablename__ = "finding_evidence"
    __table_args__ = (
        UniqueConstraint("finding_id", "cloud_event_id", name="uq_finding_event_evidence"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    finding_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True
    )
    cloud_event_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("cloud_events.id", ondelete="CASCADE"), nullable=True, index=True
    )
    evidence_type: Mapped[str] = mapped_column(String(32), default="cloud_event", nullable=False)
    matched_fields: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )

    finding: Mapped[Finding] = relationship("Finding", back_populates="evidence_links")
    cloud_event: Mapped[CloudEvent | None] = relationship("CloudEvent")


class IdentityEntity(Base):
    __tablename__ = "identity_entities"
    __table_args__ = (
        UniqueConstraint("workspace_id", "arn", name="uq_workspace_identity_arn"),
        Index("ix_identity_workspace_type", "workspace_id", "entity_type"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    workspace_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    entity_type: Mapped[str] = mapped_column(
        String(32), nullable=False
    )  # user | role | group | resource | account
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    arn: Mapped[str] = mapped_column(String(255), nullable=False)
    account_id: Mapped[str] = mapped_column(String(32), default="", nullable=False)
    privilege_level: Mapped[str] = mapped_column(
        String(32), default="low", nullable=False
    )  # critical | high | medium | low
    risk_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    risk_factors: Mapped[list[dict[str, Any]]] = mapped_column(
        JSON, default=list, nullable=False
    )
    trust_policy: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    attached_policies: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    inline_policies: Mapped[list[dict[str, Any]]] = mapped_column(
        JSON, default=list, nullable=False
    )
    group_memberships: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    permission_boundary_arn: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    metadata_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )


class IAMPolicyRecord(Base):
    __tablename__ = "iam_policies"
    __table_args__ = (
        UniqueConstraint("workspace_id", "arn", name="uq_workspace_policy_arn"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    workspace_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    arn: Mapped[str] = mapped_column(String(255), nullable=False)
    policy_type: Mapped[str] = mapped_column(String(32), default="managed", nullable=False)
    default_version_id: Mapped[str] = mapped_column(String(24), default="v1", nullable=False)
    document_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    is_high_risk: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    evaluation_summary: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )


class GraphRelationship(Base):
    __tablename__ = "graph_relationships"
    __table_args__ = (
        UniqueConstraint(
            "workspace_id",
            "source_arn",
            "target_arn",
            "edge_type",
            name="uq_workspace_graph_edge",
        ),
        Index("ix_graph_workspace_source", "workspace_id", "source_arn"),
        Index("ix_graph_workspace_target", "workspace_id", "target_arn"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    workspace_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    source_arn: Mapped[str] = mapped_column(String(255), nullable=False)
    target_arn: Mapped[str] = mapped_column(String(255), nullable=False)
    edge_type: Mapped[str] = mapped_column(String(48), nullable=False)
    certainty: Mapped[str] = mapped_column(
        String(32), nullable=False
    )  # confirmed_config | evaluated_allow | partial | uncertain | blocked_by_deny
    is_direct: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    actions: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    conditions_summary: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    reasoning: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )


class InvestigationNote(Base):
    __tablename__ = "investigation_notes"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    workspace_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False, index=True
    )
    finding_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True
    )
    author_user_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    note_type: Mapped[str] = mapped_column(String(32), default="analyst_note", nullable=False)
    body: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )

    finding: Mapped[Finding] = relationship("Finding", back_populates="notes")
    author: Mapped[User | None] = relationship("User")


class AuditEvent(Base):
    __tablename__ = "audit_events"
    __table_args__ = (Index("ix_audit_workspace_created", "workspace_id", "created_at"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    workspace_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=True
    )
    actor_user_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    actor_email: Mapped[str] = mapped_column(String(255), default="system", nullable=False)
    action: Mapped[str] = mapped_column(String(96), nullable=False, index=True)
    target_type: Mapped[str] = mapped_column(String(64), nullable=False)
    target_id: Mapped[str] = mapped_column(String(180), default="", nullable=False)
    ip_address: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    details: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )


class SystemSetting(Base):
    __tablename__ = "system_settings"
    __table_args__ = (
        UniqueConstraint("workspace_id", "setting_key", name="uq_workspace_setting_key"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    workspace_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False, index=True
    )
    setting_key: Mapped[str] = mapped_column(String(80), nullable=False)
    setting_value: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    updated_by_user_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )
