"""Security Investigation Centre service and JSON/CSV report generator."""

from __future__ import annotations

import csv
import io
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.models.entities import (
    CloudEvent,
    Finding,
    FindingEvidence,
    IdentityEntity,
    InvestigationNote,
    User,
)
from app.services.attack_graph.builder import build_workspace_attack_graph

INVESTIGATION_LIMITATIONS = [
    "This report reflects only telemetry and IAM configuration snapshots imported into the active CloudSentinel workspace.",
    "Detections identify suspicious patterns and policy breadth—they are not standalone proof of unauthorized compromise.",
    "Attack-path relationships represent static configuration reachability and may be constrained at runtime by AWS Organizations SCPs, session policies, or network controls.",
]


def build_finding_investigation_bundle(
    db: Session, workspace_id: str, finding_id: str
) -> dict[str, Any] | None:
    """Assemble triggering events, surrounding principal timeline, identity profile, attack paths, and notes."""
    finding = db.scalar(
        select(Finding).where(
            Finding.workspace_id == workspace_id,
            Finding.id == finding_id,
        )
    )
    if finding is None:
        return None

    evidence_rows = list(
        db.scalars(
            select(FindingEvidence).where(FindingEvidence.finding_id == finding.id)
        )
    )
    trigger_event_ids = [
        ev.cloud_event_id for ev in evidence_rows if ev.cloud_event_id is not None
    ]
    trigger_events: list[CloudEvent] = []
    if trigger_event_ids:
        trigger_events = list(
            db.scalars(
                select(CloudEvent)
                .where(
                    CloudEvent.workspace_id == workspace_id,
                    CloudEvent.id.in_(trigger_event_ids),
                )
                .order_by(CloudEvent.event_time.asc())
            )
        )

    # Correlated timeline around first/last observation for the same principal or source IP
    window_start = finding.first_observed_at - timedelta(hours=2)
    window_end = finding.last_observed_at + timedelta(hours=2)

    timeline_filters = []
    if finding.associated_principal:
        timeline_filters.append(CloudEvent.principal_id == finding.associated_principal)
    if finding.associated_arn:
        timeline_filters.append(CloudEvent.identity_arn == finding.associated_arn)
    if finding.source_ip:
        timeline_filters.append(CloudEvent.source_ip == finding.source_ip)

    timeline_events: list[CloudEvent] = []
    if timeline_filters:
        timeline_events = list(
            db.scalars(
                select(CloudEvent)
                .where(
                    CloudEvent.workspace_id == workspace_id,
                    CloudEvent.event_time >= window_start,
                    CloudEvent.event_time <= window_end,
                    or_(*timeline_filters),
                )
                .order_by(CloudEvent.event_time.asc())
                .limit(100)
            )
        )

    # Related identity profile
    identity_obj = None
    if finding.associated_arn:
        identity_obj = db.scalar(
            select(IdentityEntity).where(
                IdentityEntity.workspace_id == workspace_id,
                IdentityEntity.arn == finding.associated_arn,
            )
        )
    if identity_obj is None and finding.associated_principal:
        identity_obj = db.scalar(
            select(IdentityEntity).where(
                IdentityEntity.workspace_id == workspace_id,
                IdentityEntity.name == finding.associated_principal,
            )
        )

    identity_context = None
    if identity_obj is not None:
        identity_context = {
            "id": identity_obj.id,
            "name": identity_obj.name,
            "arn": identity_obj.arn,
            "entity_type": identity_obj.entity_type,
            "privilege_level": identity_obj.privilege_level,
            "risk_score": identity_obj.risk_score,
            "risk_factors": identity_obj.risk_factors,
            "attached_policies": identity_obj.attached_policies,
            "group_memberships": identity_obj.group_memberships,
            "permission_boundary_arn": identity_obj.permission_boundary_arn,
            "last_used_at": identity_obj.last_used_at.isoformat()
            if identity_obj.last_used_at
            else None,
        }

    # Attack-path context filtered to the principal or related resource
    filter_key = finding.associated_principal or finding.associated_arn
    graph_ctx = build_workspace_attack_graph(
        db,
        workspace_id=workspace_id,
        identity_filter=filter_key if filter_key else None,
    )

    notes_rows = list(
        db.scalars(
            select(InvestigationNote)
            .where(
                InvestigationNote.workspace_id == workspace_id,
                InvestigationNote.finding_id == finding.id,
            )
            .order_by(InvestigationNote.created_at.asc())
        )
    )
    author_ids = {n.author_user_id for n in notes_rows if n.author_user_id}
    if finding.assigned_to_user_id:
        author_ids.add(finding.assigned_to_user_id)
    users_by_id: dict[str, User] = {}
    if author_ids:
        for u in db.scalars(select(User).where(User.id.in_(author_ids))):
            users_by_id[u.id] = u

    assignee = users_by_id.get(finding.assigned_to_user_id or "")

    def _serialize_event(ev: CloudEvent, is_trigger: bool) -> dict[str, Any]:
        return {
            "id": ev.id,
            "provider_event_id": ev.provider_event_id,
            "event_time": ev.event_time.isoformat(),
            "event_source": ev.event_source,
            "event_name": ev.event_name,
            "outcome": ev.outcome,
            "error_code": ev.error_code,
            "principal_id": ev.principal_id,
            "identity_arn": ev.identity_arn,
            "identity_type": ev.identity_type,
            "source_ip": ev.source_ip,
            "region": ev.region,
            "account_id": ev.account_id,
            "mfa_authenticated": ev.mfa_authenticated,
            "affected_resources": ev.affected_resources,
            "request_parameters": ev.request_parameters,
            "ocsf_class_name": ev.ocsf_class_name,
            "ocsf_class_uid": ev.ocsf_class_uid,
            "is_triggering_evidence": is_trigger,
        }

    trigger_id_set = {e.id for e in trigger_events}
    serialized_triggers = [_serialize_event(e, True) for e in trigger_events]
    serialized_timeline = [
        _serialize_event(e, e.id in trigger_id_set) for e in timeline_events
    ]

    return {
        "report_schema": "cloudsentinel.investigation.report/v1",
        "generated_at": datetime.now(UTC).isoformat(),
        "finding": {
            "id": finding.id,
            "rule_id": finding.rule_id,
            "rule_name": finding.rule_name,
            "rule_version": finding.rule_version,
            "title": finding.title,
            "severity": finding.severity,
            "confidence": finding.confidence,
            "confidence_rationale": finding.confidence_rationale,
            "risk_score": finding.risk_score,
            "risk_breakdown": finding.risk_breakdown,
            "status": finding.status,
            "first_observed_at": finding.first_observed_at.isoformat(),
            "last_observed_at": finding.last_observed_at.isoformat(),
            "associated_principal": finding.associated_principal,
            "associated_arn": finding.associated_arn,
            "source_ip": finding.source_ip,
            "related_resources": finding.related_resources,
            "explanation": finding.explanation,
            "evidence_summary": finding.evidence_summary,
            "recommended_steps": finding.recommended_steps,
            "mitre_techniques": finding.mitre_techniques,
            "assigned_to": (
                {
                    "id": assignee.id,
                    "email": assignee.email,
                    "full_name": assignee.full_name,
                }
                if assignee
                else None
            ),
            "resolution_summary": finding.resolution_summary,
            "resolved_at": finding.resolved_at.isoformat() if finding.resolved_at else None,
        },
        "triggering_events": serialized_triggers,
        "timeline": serialized_timeline,
        "identity_context": identity_context,
        "attack_paths": graph_ctx.get("attack_paths", []),
        "notes": [
            {
                "id": n.id,
                "note_type": n.note_type,
                "body": n.body,
                "author_email": (
                    users_by_id[n.author_user_id].email
                    if n.author_user_id and n.author_user_id in users_by_id
                    else "system"
                ),
                "author_name": (
                    users_by_id[n.author_user_id].full_name
                    if n.author_user_id and n.author_user_id in users_by_id
                    else "System"
                ),
                "created_at": n.created_at.isoformat(),
            }
            for n in notes_rows
        ],
        "limitations": INVESTIGATION_LIMITATIONS,
    }


def render_investigation_csv(bundle: dict[str, Any]) -> str:
    """Render structured CSV investigation report safe against spreadsheet formula injection."""

    def _csv_safe(val: Any) -> str:
        s = str(val if val is not None else "")
        if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
            return f"'{s}"
        return s

    out = io.StringIO()
    writer = csv.writer(out)
    f = bundle["finding"]

    writer.writerow(["SECTION", "FIELD", "VALUE"])
    writer.writerow(["Incident Summary", "Finding ID", _csv_safe(f["id"])])
    writer.writerow(["Incident Summary", "Title", _csv_safe(f["title"])])
    writer.writerow(["Incident Summary", "Rule", _csv_safe(f"{f['rule_id']} ({f['rule_name']} v{f['rule_version']})")])
    writer.writerow(["Incident Summary", "Severity", _csv_safe(f["severity"])])
    writer.writerow(["Incident Summary", "Confidence", _csv_safe(f["confidence"])])
    writer.writerow(["Incident Summary", "Composite Risk Score", _csv_safe(f["risk_score"])])
    writer.writerow(["Incident Summary", "Status", _csv_safe(f["status"])])
    writer.writerow(["Incident Summary", "Associated Principal", _csv_safe(f["associated_principal"])])
    writer.writerow(["Incident Summary", "Associated ARN", _csv_safe(f["associated_arn"])])
    writer.writerow(["Incident Summary", "Source IP", _csv_safe(f["source_ip"])])
    writer.writerow(["Incident Summary", "First Observed (UTC)", _csv_safe(f["first_observed_at"])])
    writer.writerow(["Incident Summary", "Last Observed (UTC)", _csv_safe(f["last_observed_at"])])
    writer.writerow(["Incident Summary", "Explanation", _csv_safe(f["explanation"])])
    writer.writerow(
        [
            "ATT&CK Mappings",
            "Techniques",
            _csv_safe(
                "; ".join(
                    f"{m.get('technique_id')} {m.get('technique_name')} ({m.get('tactic')})"
                    for m in f.get("mitre_techniques", [])
                )
            ),
        ]
    )
    writer.writerow(
        [
            "Suggested Next Steps",
            "Playbook",
            _csv_safe(" | ".join(f.get("recommended_steps", []))),
        ]
    )
    writer.writerow([])

    writer.writerow(
        [
            "SUPPORTING_EVENTS",
            "Event Time (UTC)",
            "Provider Event ID",
            "Event Name",
            "Principal",
            "Source IP",
            "Region",
            "Outcome",
            "Triggering Evidence",
        ]
    )
    events_for_csv = bundle["timeline"] or bundle["triggering_events"]
    for ev in events_for_csv:
        writer.writerow(
            [
                "Event",
                _csv_safe(ev["event_time"]),
                _csv_safe(ev["provider_event_id"]),
                _csv_safe(ev["event_name"]),
                _csv_safe(ev["principal_id"]),
                _csv_safe(ev["source_ip"]),
                _csv_safe(ev["region"]),
                _csv_safe(ev["outcome"]),
                _csv_safe(ev["is_triggering_evidence"]),
            ]
        )
    writer.writerow([])

    writer.writerow(["ANALYST_NOTES", "Timestamp (UTC)", "Author", "Type", "Note"])
    for n in bundle["notes"]:
        writer.writerow(
            [
                "Note",
                _csv_safe(n["created_at"]),
                _csv_safe(n["author_email"]),
                _csv_safe(n["note_type"]),
                _csv_safe(n["body"]),
            ]
        )
    writer.writerow([])

    writer.writerow(["LIMITATIONS", "Disclosure"])
    for lim in bundle["limitations"]:
        writer.writerow(["Limitation", _csv_safe(lim)])

    return out.getvalue()
