"""Deterministic, explainable YAML-driven CloudSentinel Detection Engine."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field, ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.entities import (
    CloudEvent,
    DetectionRuleModel,
    Finding,
    FindingEvidence,
    GraphRelationship,
    IAMPolicyRecord,
    IdentityEntity,
    RuleVersion,
    utcnow,
)
from app.services.identity.evaluator import evaluate_policy_document
from app.services.risk.scorer import evaluate_finding_risk

VALID_SEVERITIES = {"Critical", "High", "Medium", "Low", "Informational"}
VALID_RULE_TYPES = {
    "single_event",
    "correlation",
    "custom_role_assumption",
    "iam_policy_analysis",
}


class MitreMappingSchema(BaseModel):
    technique_id: str
    technique_name: str
    tactic: str
    url: str = ""


class RuleYamlSchema(BaseModel):
    rule_id: str = Field(min_length=3, max_length=48)
    name: str = Field(min_length=3, max_length=160)
    version: str = Field(min_length=1, max_length=24)
    severity: str
    rule_type: str
    enabled: bool = True
    description: str
    required_fields: list[str] = Field(default_factory=list)
    detection: dict[str, Any]
    confidence_base: float = Field(default=0.75, ge=0.1, le=1.0)
    mitre_mappings: list[MitreMappingSchema] = Field(default_factory=list)
    references: list[str] = Field(default_factory=list)
    recommended_steps: list[str] = Field(default_factory=list)
    false_positive_notes: list[str] = Field(default_factory=list)


class RuleCatalogueFileSchema(BaseModel):
    schema_version: str
    rules: list[RuleYamlSchema]


class RuleValidationError(ValueError):
    """Raised when a YAML detection rule violates the internal schema."""


def load_yaml_rules_from_disk(rules_dir: Path | None = None) -> list[RuleYamlSchema]:
    directory = rules_dir or get_settings().rules_directory
    loaded: dict[str, RuleYamlSchema] = {}
    yaml_files = sorted(directory.glob("aws-cloudtrail/*.yaml")) + sorted(
        directory.glob("aws-cloudtrail/*.yml")
    )
    if not yaml_files:
        raise RuleValidationError(f"No detection rule YAML files found under {directory}")

    for yf in yaml_files:
        raw_doc = yaml.safe_load(yf.read_text(encoding="utf-8"))
        if not isinstance(raw_doc, dict) or raw_doc.get("schema_version") != "cloudsentinel.detection.rules/v1":
            raise RuleValidationError(
                f"Invalid schema_version in {yf.name}; expected 'cloudsentinel.detection.rules/v1'."
            )
        try:
            catalogue = RuleCatalogueFileSchema.model_validate(raw_doc)
        except ValidationError as exc:
            raise RuleValidationError(f"Rule validation error in {yf.name}: {exc}") from exc

        for r in catalogue.rules:
            if r.severity not in VALID_SEVERITIES:
                raise RuleValidationError(f"Rule {r.rule_id} has invalid severity {r.severity!r}")
            if r.rule_type not in VALID_RULE_TYPES:
                raise RuleValidationError(f"Rule {r.rule_id} has invalid rule_type {r.rule_type!r}")
            if r.rule_id in loaded:
                raise RuleValidationError(f"Duplicate rule_id {r.rule_id} across rule files.")
            loaded[r.rule_id] = r

    return list(loaded.values())


def sync_workspace_rules(
    db: Session, workspace_id: str, rules_dir: Path | None = None
) -> list[DetectionRuleModel]:
    """Ensure all YAML detection rules and version snapshots exist for `workspace_id`."""
    yaml_rules = load_yaml_rules_from_disk(rules_dir)
    existing_by_id = {
        r.rule_id: r
        for r in db.scalars(
            select(DetectionRuleModel).where(DetectionRuleModel.workspace_id == workspace_id)
        )
    }

    synced: list[DetectionRuleModel] = []
    for yr in yaml_rules:
        def_dict = yr.model_dump()
        def_hash = hashlib.sha256(
            json.dumps(def_dict, sort_keys=True).encode("utf-8")
        ).hexdigest()

        if yr.rule_id in existing_by_id:
            row = existing_by_id[yr.rule_id]
            row.name = yr.name
            row.description = yr.description.strip()
            row.severity = yr.severity
            row.version = yr.version
            row.rule_type = yr.rule_type
            row.mitre_mappings = [m.model_dump() for m in yr.mitre_mappings]
            row.references = yr.references
            row.recommended_steps = yr.recommended_steps
            row.definition_json = def_dict
        else:
            row = DetectionRuleModel(
                workspace_id=workspace_id,
                rule_id=yr.rule_id,
                name=yr.name,
                description=yr.description.strip(),
                severity=yr.severity,
                enabled=yr.enabled,
                version=yr.version,
                rule_type=yr.rule_type,
                mitre_mappings=[m.model_dump() for m in yr.mitre_mappings],
                references=yr.references,
                recommended_steps=yr.recommended_steps,
                definition_json=def_dict,
            )
            db.add(row)
            db.flush()

        existing_ver = db.scalar(
            select(RuleVersion).where(
                RuleVersion.detection_rule_pk == row.id,
                RuleVersion.version == yr.version,
                RuleVersion.definition_hash == def_hash,
            )
        )
        if existing_ver is None:
            db.add(
                RuleVersion(
                    detection_rule_pk=row.id,
                    version=yr.version,
                    definition_hash=def_hash,
                    definition_snapshot=def_dict,
                )
            )
        synced.append(row)

    db.flush()
    return synced


@dataclass(slots=True)
class IdentityContextCache:
    by_arn: dict[str, IdentityEntity]
    by_name: dict[str, IdentityEntity]
    sensitive_resource_arns: set[str]
    high_risk_edge_counts: dict[str, int]


def _load_identity_context(db: Session, workspace_id: str) -> IdentityContextCache:
    entities = list(
        db.scalars(select(IdentityEntity).where(IdentityEntity.workspace_id == workspace_id))
    )
    edges = list(
        db.scalars(select(GraphRelationship).where(GraphRelationship.workspace_id == workspace_id))
    )
    by_arn: dict[str, IdentityEntity] = {}
    by_name: dict[str, IdentityEntity] = {}
    sensitive_arns: set[str] = set()
    for ent in entities:
        by_arn[ent.arn] = ent
        by_name[ent.name] = ent
        if ent.entity_type == "resource":
            sensitive_arns.add(ent.arn)

    hr_counts: dict[str, int] = {}
    for edge in edges:
        if edge.edge_type in ("can_assume_role", "policy_grants_resource"):
            hr_counts[edge.source_arn] = hr_counts.get(edge.source_arn, 0) + 1

    return IdentityContextCache(
        by_arn=by_arn,
        by_name=by_name,
        sensitive_resource_arns=sensitive_arns,
        high_risk_edge_counts=hr_counts,
    )


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _parse_embedded_policy_doc(req_params: dict[str, Any]) -> dict[str, Any] | None:
    for key in ("policyDocument", "assumeRolePolicyDocument", "bucketPolicy", "Policy"):
        raw = req_params.get(key)
        if isinstance(raw, dict):
            return raw
        if isinstance(raw, str) and raw.strip().startswith("{"):
            try:
                parsed = json.loads(raw)
                if isinstance(parsed, dict):
                    return parsed
            except json.JSONDecodeError:
                continue
    return None


def _upsert_finding(
    db: Session,
    *,
    workspace_id: str,
    rule_row: DetectionRuleModel,
    dedup_seed: str,
    title: str,
    severity_override: str | None,
    confidence: float,
    confidence_rationale: str,
    first_seen: datetime,
    last_seen: datetime,
    principal: str,
    arn: str,
    source_ip: str,
    related_resources: list[str],
    explanation: str,
    evidence_summary: dict[str, Any],
    matched_events: list[CloudEvent],
    id_ctx: IdentityContextCache,
    has_root_or_wildcard: bool = False,
    breadth_override: float | None = None,
) -> bool:
    dedup_key = hashlib.sha256(f"{rule_row.rule_id}:{dedup_seed}".encode()).hexdigest()
    existing = db.scalar(
        select(Finding).where(
            Finding.workspace_id == workspace_id,
            Finding.dedup_key == dedup_key,
        )
    )
    if existing is not None:
        return False

    severity = severity_override or rule_row.severity
    matched_ent = id_ctx.by_arn.get(arn) or id_ctx.by_name.get(principal)
    priv_level = matched_ent.privilege_level if matched_ent else (
        "critical" if principal.lower() == "root" else "medium"
    )
    breadth = (
        breadth_override
        if breadth_override is not None
        else (0.9 if priv_level == "critical" else (0.65 if priv_level == "high" else 0.25))
    )
    sens_count = sum(
        1
        for r in related_resources
        if r in id_ctx.sensitive_resource_arns
        or any(tok in r.lower() for tok in ("sensitive", "prod", "secret", "archive", "kms"))
    )
    rel_count = id_ctx.high_risk_edge_counts.get(arn, 0)

    risk_eval = evaluate_finding_risk(
        severity=severity,
        confidence=confidence,
        identity_privilege_level=priv_level,
        permission_breadth_score=breadth,
        sensitive_resource_count=sens_count,
        high_risk_relationship_count=rel_count,
        evidence_event_count=max(1, len(matched_events)),
        has_root_or_wildcard=has_root_or_wildcard,
    )

    finding = Finding(
        workspace_id=workspace_id,
        dedup_key=dedup_key,
        rule_id=rule_row.rule_id,
        rule_name=rule_row.name,
        rule_version=rule_row.version,
        title=title[:220],
        severity=severity,
        confidence=round(confidence, 2),
        confidence_rationale=confidence_rationale,
        risk_score=risk_eval.risk_score,
        risk_breakdown=risk_eval.to_dict(),
        status="New",
        first_observed_at=_ensure_utc(first_seen),
        last_observed_at=_ensure_utc(last_seen),
        associated_principal=principal[:180],
        associated_arn=arn[:255],
        source_ip=source_ip[:64],
        related_resources=related_resources[:25],
        explanation=explanation,
        evidence_summary=evidence_summary,
        recommended_steps=rule_row.recommended_steps,
        mitre_techniques=rule_row.mitre_mappings,
    )
    db.add(finding)
    db.flush()

    for ev in matched_events:
        db.add(
            FindingEvidence(
                finding_id=finding.id,
                cloud_event_id=ev.id,
                evidence_type="cloud_event",
                matched_fields={
                    "provider_event_id": ev.provider_event_id,
                    "event_name": ev.event_name,
                    "event_time": _ensure_utc(ev.event_time).isoformat(),
                    "principal_id": ev.principal_id,
                    "source_ip": ev.source_ip,
                    "outcome": ev.outcome,
                },
            )
        )

    rule_row.last_triggered_at = max(
        _ensure_utc(last_seen),
        _ensure_utc(rule_row.last_triggered_at) if rule_row.last_triggered_at else _ensure_utc(last_seen),
    )
    return True


def run_workspace_detections(db: Session, workspace_id: str) -> int:
    """Execute all enabled detection rules deterministically against normalized workspace data."""
    rules = sync_workspace_rules(db, workspace_id)
    enabled_rules = {r.rule_id: r for r in rules if r.enabled}
    if not enabled_rules:
        return 0

    events = list(
        db.scalars(
            select(CloudEvent)
            .where(CloudEvent.workspace_id == workspace_id)
            .order_by(CloudEvent.event_time.asc())
        )
    )
    id_ctx = _load_identity_context(db, workspace_id)
    created_count = 0

    # Pre-index privilege/trust modification timestamps per role/user for contextual correlation
    recent_priv_mod_times: list[datetime] = [
        _ensure_utc(ev.event_time)
        for ev in events
        if ev.outcome == "success"
        and ev.event_name
        in {
            "AttachRolePolicy",
            "PutRolePolicy",
            "UpdateAssumeRolePolicy",
            "AttachUserPolicy",
            "PutUserPolicy",
            "CreatePolicyVersion",
        }
    ]

    # 1. Rule CS-AUTH-001: Correlation of repeated failed ConsoleLogins
    if "CS-AUTH-001" in enabled_rules:
        r_auth1 = enabled_rules["CS-AUTH-001"]
        det_cfg = r_auth1.definition_json.get("detection", {}).get("correlation", {})
        threshold = r_auth1.threshold_override or int(det_cfg.get("threshold", 5))
        window_secs = r_auth1.window_seconds_override or int(det_cfg.get("window_seconds", 600))
        conf_base = float(r_auth1.definition_json.get("confidence_base", 0.78))

        buckets: dict[str, list[CloudEvent]] = {}
        for ev in events:
            if ev.event_name == "ConsoleLogin" and ev.outcome == "failure":
                if ev.principal_id and ev.principal_id != "unknown":
                    buckets.setdefault(f"principal:{ev.principal_id}", []).append(ev)
                if ev.source_ip:
                    buckets.setdefault(f"ip:{ev.source_ip}", []).append(ev)

        for group_key, bucket_events in buckets.items():
            if len(bucket_events) < threshold:
                continue
            for idx, anchor in enumerate(bucket_events):
                start_ts = _ensure_utc(anchor.event_time)
                window_matches = [
                    candidate
                    for candidate in bucket_events[idx:]
                    if 0 <= (_ensure_utc(candidate.event_time) - start_ts).total_seconds() <= window_secs
                ]
                if len(window_matches) >= threshold:
                    ev_ids_sorted = sorted(e.provider_event_id for e in window_matches)
                    actor_label = (
                        window_matches[0].principal_id
                        if group_key.startswith("principal:")
                        else window_matches[0].principal_id or f"ip:{window_matches[0].source_ip}"
                    )
                    explanation = (
                        f"Observed {len(window_matches)} failed ConsoleLogin events grouped by "
                        f"'{group_key}' within {window_secs} seconds (threshold={threshold}), "
                        f"spanning {_ensure_utc(window_matches[0].event_time).isoformat()} to "
                        f"{_ensure_utc(window_matches[-1].event_time).isoformat()}."
                    )
                    if _upsert_finding(
                        db,
                        workspace_id=workspace_id,
                        rule_row=r_auth1,
                        dedup_seed=f"{group_key}:{','.join(ev_ids_sorted)}",
                        title=f"Repeated failed console authentication ({group_key})",
                        severity_override=None,
                        confidence=conf_base,
                        confidence_rationale="Deterministic sliding-window failure correlation over CloudTrail sign-in telemetry.",
                        first_seen=window_matches[0].event_time,
                        last_seen=window_matches[-1].event_time,
                        principal=actor_label,
                        arn=window_matches[0].identity_arn,
                        source_ip=window_matches[0].source_ip,
                        related_resources=[],
                        explanation=explanation,
                        evidence_summary={
                            "correlation_dimension": group_key,
                            "failure_count": len(window_matches),
                            "threshold": threshold,
                            "window_seconds": window_secs,
                            "event_ids": ev_ids_sorted,
                        },
                        matched_events=window_matches,
                        id_ctx=id_ctx,
                    ):
                        created_count += 1
                    break

    # Single-event & contextual event rules
    for ev in events:
        if ev.event_time.tzinfo is None:
            ev.event_time = ev.event_time.replace(tzinfo=UTC)
        # Rule 2: CS-AUTH-002 — Console login without MFA (explicit false only)
        if (
            "CS-AUTH-002" in enabled_rules
            and ev.event_name == "ConsoleLogin"
            and ev.outcome == "success"
            and ev.mfa_authenticated == "false"
        ):
            r = enabled_rules["CS-AUTH-002"]
            if _upsert_finding(
                db,
                workspace_id=workspace_id,
                rule_row=r,
                dedup_seed=ev.provider_event_id,
                title=f"Successful console login without MFA: {ev.principal_id}",
                severity_override=None,
                confidence=float(r.definition_json.get("confidence_base", 0.88)),
                confidence_rationale="CloudTrail explicitly recorded mfaAuthenticated=false/No on a successful interactive ConsoleLogin.",
                first_seen=ev.event_time,
                last_seen=ev.event_time,
                principal=ev.principal_id,
                arn=ev.identity_arn,
                source_ip=ev.source_ip,
                related_resources=ev.affected_resources,
                explanation=(
                    f"Principal '{ev.principal_id}' completed interactive ConsoleLogin from {ev.source_ip or 'unknown IP'} "
                    f"with explicit CloudTrail evidence that MFA was not used."
                ),
                evidence_summary={
                    "mfa_authenticated": ev.mfa_authenticated,
                    "source_ip": ev.source_ip,
                    "user_agent": ev.user_agent,
                },
                matched_events=[ev],
                id_ctx=id_ctx,
            ):
                created_count += 1

        # Rule 3: CS-ROOT-001 — Root account activity
        if "CS-ROOT-001" in enabled_rules and (
            ev.identity_type == "Root" or ev.principal_id.lower() == "root"
        ):
            if ev.event_category != "AwsServiceEvent" and ev.event_name != "AwsServiceEvent":
                r = enabled_rules["CS-ROOT-001"]
                is_read_only = bool(ev.read_only)
                sev = "High" if is_read_only else "Critical"
                if _upsert_finding(
                    db,
                    workspace_id=workspace_id,
                    rule_row=r,
                    dedup_seed=ev.provider_event_id,
                    title=f"AWS Root account activity: {ev.event_name}",
                    severity_override=sev,
                    confidence=0.94,
                    confidence_rationale="CloudTrail userIdentity.type explicitly identified the AWS account Root principal.",
                    first_seen=ev.event_time,
                    last_seen=ev.event_time,
                    principal="root",
                    arn=ev.identity_arn or f"arn:aws:iam::{ev.account_id}:root",
                    source_ip=ev.source_ip,
                    related_resources=ev.affected_resources,
                    explanation=(
                        f"AWS Root user invoked '{ev.event_name}' ({ev.outcome}) in {ev.region or 'global'} "
                        f"from {ev.source_ip or 'unspecified IP'} (mfa={ev.mfa_authenticated})."
                    ),
                    evidence_summary={
                        "event_name": ev.event_name,
                        "read_only": ev.read_only,
                        "mfa_authenticated": ev.mfa_authenticated,
                        "outcome": ev.outcome,
                    },
                    matched_events=[ev],
                    id_ctx=id_ctx,
                    has_root_or_wildcard=True,
                    breadth_override=1.0,
                ):
                    created_count += 1

        # Rule 4: CS-IAM-001 — IAM Access Key Creation
        if (
            "CS-IAM-001" in enabled_rules
            and ev.event_name == "CreateAccessKey"
            and ev.outcome == "success"
        ):
            r = enabled_rules["CS-IAM-001"]
            target_user = str(
                ev.request_parameters.get("userName")
                or ev.response_elements.get("accessKey", {}).get("userName")
                or ev.principal_id
            )
            cross_identity = target_user.lower() != ev.principal_id.lower()
            sev = "Critical" if cross_identity and target_user.lower() in ("admin", "root") else "High"
            if _upsert_finding(
                db,
                workspace_id=workspace_id,
                rule_row=r,
                dedup_seed=ev.provider_event_id,
                title=f"IAM access key created for '{target_user}' by '{ev.principal_id}'",
                severity_override=sev,
                confidence=0.86 if cross_identity else 0.78,
                confidence_rationale=(
                    "Cross-principal CreateAccessKey call observed."
                    if cross_identity
                    else "Self-service CreateAccessKey call observed."
                ),
                first_seen=ev.event_time,
                last_seen=ev.event_time,
                principal=ev.principal_id,
                arn=ev.identity_arn,
                source_ip=ev.source_ip,
                related_resources=ev.affected_resources or [f"iam:user/{target_user}"],
                explanation=(
                    f"Initiating identity '{ev.principal_id}' created a long-lived IAM programmatic access key "
                    f"for user '{target_user}' ({'cross-user key creation' if cross_identity else 'same user'})."
                ),
                evidence_summary={
                    "initiating_principal": ev.principal_id,
                    "target_user": target_user,
                    "cross_identity_creation": cross_identity,
                },
                matched_events=[ev],
                id_ctx=id_ctx,
            ):
                created_count += 1

        # Rule 5: CS-IAM-002 — Privilege-Changing IAM Operations
        if (
            "CS-IAM-002" in enabled_rules
            and ev.outcome == "success"
            and ev.event_name
            in {
                "AttachUserPolicy",
                "AttachRolePolicy",
                "AttachGroupPolicy",
                "PutUserPolicy",
                "PutRolePolicy",
                "PutGroupPolicy",
                "CreatePolicyVersion",
                "SetDefaultPolicyVersion",
            }
        ):
            r = enabled_rules["CS-IAM-002"]
            policy_arn = str(ev.request_parameters.get("policyArn") or "")
            is_admin_managed = any(
                marker in policy_arn
                for marker in ("AdministratorAccess", "PowerUserAccess", "IAMFullAccess")
            )
            sev = "Critical" if is_admin_managed else "High"
            if _upsert_finding(
                db,
                workspace_id=workspace_id,
                rule_row=r,
                dedup_seed=ev.provider_event_id,
                title=f"IAM privilege modification ({ev.event_name}) by {ev.principal_id}",
                severity_override=sev,
                confidence=0.88 if is_admin_managed else 0.80,
                confidence_rationale="Direct IAM policy attachment or inline/version mutation recorded in CloudTrail.",
                first_seen=ev.event_time,
                last_seen=ev.event_time,
                principal=ev.principal_id,
                arn=ev.identity_arn,
                source_ip=ev.source_ip,
                related_resources=ev.affected_resources,
                explanation=(
                    f"Principal '{ev.principal_id}' executed '{ev.event_name}' "
                    f"affecting {ev.affected_resources or 'target IAM principal/policy'}."
                ),
                evidence_summary={
                    "operation": ev.event_name,
                    "request_parameters": ev.request_parameters,
                    "admin_managed_policy": is_admin_managed,
                },
                matched_events=[ev],
                id_ctx=id_ctx,
                has_root_or_wildcard=is_admin_managed,
                breadth_override=0.95 if is_admin_managed else None,
            ):
                created_count += 1

            # Also check Rule 10 (CS-IAM-010) on inline policy documents inside CloudTrail mutations
            if "CS-IAM-010" in enabled_rules:
                embedded_doc = _parse_embedded_policy_doc(ev.request_parameters)
                if embedded_doc:
                    pol_eval = evaluate_policy_document(embedded_doc)
                    if pol_eval.is_high_risk:
                        r10 = enabled_rules["CS-IAM-010"]
                        if _upsert_finding(
                            db,
                            workspace_id=workspace_id,
                            rule_row=r10,
                            dedup_seed=f"event-policy:{ev.provider_event_id}",
                            title=f"High-risk wildcard policy injected via {ev.event_name}",
                            severity_override="Critical" if pol_eval.has_full_admin_allow else "High",
                            confidence=0.89,
                            confidence_rationale="Bounded IAM policy evaluator confirmed wildcard/admin Allow without overriding Deny.",
                            first_seen=ev.event_time,
                            last_seen=ev.event_time,
                            principal=ev.principal_id,
                            arn=ev.identity_arn,
                            source_ip=ev.source_ip,
                            related_resources=ev.affected_resources,
                            explanation=(
                                f"Policy document submitted in {ev.event_name} grants broad permissions "
                                f"(admin={pol_eval.has_full_admin_allow}, priv_esc={pol_eval.priv_esc_capabilities})."
                            ),
                            evidence_summary=pol_eval.to_summary_dict(),
                            matched_events=[ev],
                            id_ctx=id_ctx,
                            has_root_or_wildcard=True,
                            breadth_override=pol_eval.effective_breadth_score,
                        ):
                            created_count += 1

        # Rule 6: CS-CT-001 — CloudTrail Logging Impairment
        if (
            "CS-CT-001" in enabled_rules
            and ev.outcome == "success"
            and ev.event_name in {"StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors"}
        ):
            r = enabled_rules["CS-CT-001"]
            destructive = ev.event_name in {"StopLogging", "DeleteTrail"}
            disables_multi_region = ev.request_parameters.get("isMultiRegionTrail") is False
            sev = "Critical" if (destructive or disables_multi_region) else "Medium"
            if _upsert_finding(
                db,
                workspace_id=workspace_id,
                rule_row=r,
                dedup_seed=ev.provider_event_id,
                title=(
                    f"CloudTrail logging disabled/deleted ({ev.event_name})"
                    if destructive
                    else f"CloudTrail configuration modified ({ev.event_name}); review required"
                ),
                severity_override=sev,
                confidence=0.92 if destructive else 0.72,
                confidence_rationale=(
                    "Explicit audit-logging termination API succeeded."
                    if destructive
                    else "Trail configuration changed; inspect parameters to distinguish routine maintenance from defense evasion."
                ),
                first_seen=ev.event_time,
                last_seen=ev.event_time,
                principal=ev.principal_id,
                arn=ev.identity_arn,
                source_ip=ev.source_ip,
                related_resources=ev.affected_resources,
                explanation=(
                    f"Principal '{ev.principal_id}' invoked '{ev.event_name}' on CloudTrail resource "
                    f"{ev.affected_resources or ['unspecified trail']}. "
                    + (
                        "Audit telemetry collection was stopped or deleted."
                        if destructive
                        else "Configuration update requires analyst verification of logging continuity."
                    )
                ),
                evidence_summary={
                    "operation": ev.event_name,
                    "destructive": destructive,
                    "request_parameters": ev.request_parameters,
                },
                matched_events=[ev],
                id_ctx=id_ctx,
                has_root_or_wildcard=destructive,
            ):
                created_count += 1

        # Rule 7: CS-IAM-003 — Dangerous Trust-Policy Modification
        if (
            "CS-IAM-003" in enabled_rules
            and ev.outcome == "success"
            and ev.event_name == "UpdateAssumeRolePolicy"
        ):
            r = enabled_rules["CS-IAM-003"]
            trust_doc = _parse_embedded_policy_doc(ev.request_parameters)
            raw_str = json.dumps(trust_doc or ev.request_parameters)
            has_wildcard_principal = '"*"' in raw_str
            sev = "Critical" if has_wildcard_principal else "High"
            if _upsert_finding(
                db,
                workspace_id=workspace_id,
                rule_row=r,
                dedup_seed=ev.provider_event_id,
                title=f"IAM role trust policy modified by {ev.principal_id}",
                severity_override=sev,
                confidence=0.87 if has_wildcard_principal else 0.79,
                confidence_rationale="UpdateAssumeRolePolicy modified role assumption trust relationships; condition context requires review.",
                first_seen=ev.event_time,
                last_seen=ev.event_time,
                principal=ev.principal_id,
                arn=ev.identity_arn,
                source_ip=ev.source_ip,
                related_resources=ev.affected_resources,
                explanation=(
                    f"Principal '{ev.principal_id}' updated the trust policy for role "
                    f"'{ev.request_parameters.get('roleName', 'unknown')}' "
                    f"(wildcard_principal_detected={has_wildcard_principal})."
                ),
                evidence_summary={
                    "role_name": ev.request_parameters.get("roleName"),
                    "wildcard_principal_detected": has_wildcard_principal,
                    "request_parameters": ev.request_parameters,
                },
                matched_events=[ev],
                id_ctx=id_ctx,
                has_root_or_wildcard=has_wildcard_principal,
            ):
                created_count += 1

        # Rule 8: CS-S3-001 — Storage Bucket Public-Access or Policy Changes
        if (
            "CS-S3-001" in enabled_rules
            and ev.outcome == "success"
            and ev.event_name
            in {
                "DeleteBucketPublicAccessBlock",
                "DeletePublicAccessBlock",
                "PutBucketPublicAccessBlock",
                "PutPublicAccessBlock",
                "PutBucketPolicy",
                "PutBucketAcl",
            }
        ):
            r = enabled_rules["CS-S3-001"]
            pab_cfg = ev.request_parameters.get("PublicAccessBlockConfiguration", {})
            weakens_block = ev.event_name in {
                "DeleteBucketPublicAccessBlock",
                "DeletePublicAccessBlock",
            } or (
                isinstance(pab_cfg, dict)
                and any(v is False or str(v).lower() == "false" for v in pab_cfg.values())
            )
            bucket_pol = _parse_embedded_policy_doc(ev.request_parameters)
            public_pol = bool(bucket_pol and '"*"' in json.dumps(bucket_pol.get("Statement", [])))
            sev = "High" if (weakens_block or public_pol) else "Medium"
            if _upsert_finding(
                db,
                workspace_id=workspace_id,
                rule_row=r,
                dedup_seed=ev.provider_event_id,
                title=f"S3 bucket exposure control or policy modified ({ev.event_name})",
                severity_override=sev,
                confidence=0.84 if (weakens_block or public_pol) else 0.68,
                confidence_rationale=(
                    "Event evidence shows public-access guardrails were weakened or wildcard policy applied."
                    if (weakens_block or public_pol)
                    else "S3 access configuration changed; verify bucket policy and account-level Block Public Access."
                ),
                first_seen=ev.event_time,
                last_seen=ev.event_time,
                principal=ev.principal_id,
                arn=ev.identity_arn,
                source_ip=ev.source_ip,
                related_resources=ev.affected_resources,
                explanation=(
                    f"Principal '{ev.principal_id}' executed '{ev.event_name}' on "
                    f"{ev.affected_resources or ['S3 bucket']}. "
                    f"(weakens_public_block={weakens_block}, wildcard_principal_in_policy={public_pol})."
                ),
                evidence_summary={
                    "operation": ev.event_name,
                    "weakens_public_block": weakens_block,
                    "wildcard_principal_in_policy": public_pol,
                    "request_parameters": ev.request_parameters,
                },
                matched_events=[ev],
                id_ctx=id_ctx,
            ):
                created_count += 1

        # Rule 9: CS-STS-001 — Suspicious Role Assumption
        if (
            "CS-STS-001" in enabled_rules
            and ev.outcome == "success"
            and ev.event_name in {"AssumeRole", "AssumeRoleWithSAML", "AssumeRoleWithWebIdentity"}
        ):
            r = enabled_rules["CS-STS-001"]
            role_arn = str(ev.request_parameters.get("roleArn") or "")
            patterns = r.definition_json.get("detection", {}).get("suspicious_role_patterns", [])
            matches_sensitive_name = any(pat.lower() in role_arn.lower() for pat in patterns)
            cross_account = (
                role_arn.startswith("arn:aws:iam::")
                and bool(ev.account_id)
                and f":{ev.account_id}:" not in role_arn
            )
            ev_ts = _ensure_utc(ev.event_time)
            follows_priv_change = any(
                0 <= (ev_ts - mod_ts).total_seconds() <= 1800 for mod_ts in recent_priv_mod_times
            )

            if matches_sensitive_name or cross_account or follows_priv_change:
                reasons: list[str] = []
                if follows_priv_change:
                    reasons.append("occurred within 30 minutes of an IAM policy/trust modification")
                if cross_account:
                    reasons.append("cross-account role assumption")
                if matches_sensitive_name:
                    reasons.append("target role matches privileged/sensitive naming baseline")

                sev = "High" if (follows_priv_change or cross_account) else "Medium"
                if _upsert_finding(
                    db,
                    workspace_id=workspace_id,
                    rule_row=r,
                    dedup_seed=ev.provider_event_id,
                    title=f"Suspicious role assumption into {role_arn.split('/')[-1] or role_arn}",
                    severity_override=sev,
                    confidence=0.83 if follows_priv_change else 0.72,
                    confidence_rationale="Contextual STS AssumeRole correlation matched documented risk indicators.",
                    first_seen=ev.event_time,
                    last_seen=ev.event_time,
                    principal=ev.principal_id,
                    arn=ev.identity_arn,
                    source_ip=ev.source_ip,
                    related_resources=[role_arn] if role_arn else ev.affected_resources,
                    explanation=(
                        f"Principal '{ev.principal_id}' assumed role '{role_arn}' from {ev.source_ip or 'unknown IP'}: "
                        f"{'; '.join(reasons)}."
                    ),
                    evidence_summary={
                        "target_role_arn": role_arn,
                        "cross_account": cross_account,
                        "follows_privilege_change": follows_priv_change,
                        "reasons": reasons,
                    },
                    matched_events=[ev],
                    id_ctx=id_ctx,
                ):
                    created_count += 1

    # Rule 10: CS-IAM-010 — Evaluate imported IAM inventory policies
    if "CS-IAM-010" in enabled_rules:
        r10 = enabled_rules["CS-IAM-010"]
        high_risk_policies = list(
            db.scalars(
                select(IAMPolicyRecord).where(
                    IAMPolicyRecord.workspace_id == workspace_id,
                    IAMPolicyRecord.is_high_risk.is_(True),
                )
            )
        )
        now_ts = utcnow()
        for pol in high_risk_policies:
            eval_sum = pol.evaluation_summary
            is_admin = bool(eval_sum.get("has_full_admin_allow"))
            if _upsert_finding(
                db,
                workspace_id=workspace_id,
                rule_row=r10,
                dedup_seed=f"inventory-policy:{pol.arn}:{pol.default_version_id}",
                title=f"High-risk IAM policy in inventory: {pol.name}",
                severity_override="Critical" if is_admin else "High",
                confidence=0.88 if eval_sum.get("certainty") == "evaluated_allow" else 0.76,
                confidence_rationale=(
                    f"Static IAM policy analysis ({eval_sum.get('certainty')}) detected excessive permissions."
                ),
                first_seen=now_ts,
                last_seen=now_ts,
                principal=pol.name,
                arn=pol.arn,
                source_ip="",
                related_resources=[pol.arn],
                explanation=(
                    f"IAM {pol.policy_type} policy '{pol.name}' ({pol.arn}) grants excessive permissions: "
                    f"full_admin={is_admin}, priv_esc_capabilities={eval_sum.get('priv_esc_capabilities', [])}."
                ),
                evidence_summary=eval_sum,
                matched_events=[],
                id_ctx=id_ctx,
                has_root_or_wildcard=is_admin,
                breadth_override=float(eval_sum.get("effective_breadth_score", 0.8)),
            ):
                created_count += 1

    db.commit()
    return created_count
