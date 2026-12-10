"""Identity-centric Attack-Path Graph Engine and IAM Inventory Importer."""

from __future__ import annotations

from collections import deque
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.core.security import redact_sensitive_data
from app.models.entities import (
    GraphRelationship,
    IAMPolicyRecord,
    IdentityEntity,
    utcnow,
)
from app.services.identity.evaluator import (
    action_matches_pattern,
    evaluate_policy_access_to_resource,
    evaluate_policy_document,
    evaluate_trust_policy,
    parse_optional_timestamp,
)

SUPPORTED_INVENTORY_SCHEMAS = {"cloudsentinel.iam/v1", "cloudsentinel.iam/v2"}

GRAPH_LIMITATIONS = [
    "An attack path represents a potential access relationship under documented static configuration assumptions, NOT proof of active compromise or guaranteed exploitability.",
    "Runtime IAM condition keys (e.g., aws:SourceIp, aws:MultiFactorAuthPresent), AWS Organizations SCPs, VPC Endpoint Policies, and STS session policies cannot be verified from static IAM snapshots alone and are labeled 'partial' or 'uncertain'.",
    "Explicit Deny statements within analyzed managed/inline policies override Allow statements; permission boundaries are checked when attached in the inventory.",
]


class InventoryValidationError(ValueError):
    """Raised when an IAM inventory document fails schema validation."""


def _extract_account_from_arn(arn: str) -> str:
    parts = arn.split(":")
    if len(parts) >= 5 and parts[4].isdigit():
        return parts[4]
    return ""


def import_and_analyze_iam_inventory(
    db: Session,
    workspace_id: str,
    raw_doc: dict[str, Any],
) -> dict[str, Any]:
    """Validate IAM inventory, persist normalized entities/policies/edges, and return summary."""
    if not isinstance(raw_doc, dict):
        raise InventoryValidationError("IAM inventory must be a JSON object.")

    schema_ver = raw_doc.get("schemaVersion")
    if schema_ver not in SUPPORTED_INVENTORY_SCHEMAS:
        raise InventoryValidationError(
            f"Unsupported schemaVersion {schema_ver!r}. Expected one of {sorted(SUPPORTED_INVENTORY_SCHEMAS)}."
        )

    doc = redact_sensitive_data(raw_doc)
    entities_raw = doc.get("entities", [])
    policies_raw = doc.get("policies", [])
    resources_raw = doc.get("sensitiveResources", [])
    account_id_default = str(doc.get("accountId") or "")

    if not all(isinstance(x, list) for x in (entities_raw, policies_raw, resources_raw)):
        raise InventoryValidationError(
            "'entities', 'policies', and 'sensitiveResources' must be arrays."
        )

    seen_entity_arns: set[str] = set()
    for ent in entities_raw:
        if not isinstance(ent, dict) or ent.get("type") not in (
            "user",
            "role",
            "group",
            "account",
        ):
            raise InventoryValidationError(
                "Every entity must be an object with type in {user, role, group, account}."
            )
        arn = ent.get("arn")
        if not arn or not isinstance(arn, str):
            raise InventoryValidationError("Every identity entity requires a non-empty string 'arn'.")
        if arn in seen_entity_arns:
            raise InventoryValidationError(f"Duplicate identity entity ARN: {arn}")
        seen_entity_arns.add(arn)

    # Clear previous snapshot for this workspace to rebuild clean deterministic graph
    db.execute(delete(GraphRelationship).where(GraphRelationship.workspace_id == workspace_id))
    db.execute(delete(IAMPolicyRecord).where(IAMPolicyRecord.workspace_id == workspace_id))
    db.execute(delete(IdentityEntity).where(IdentityEntity.workspace_id == workspace_id))
    db.flush()

    policy_map: dict[str, tuple[IAMPolicyRecord, Any]] = {}
    high_risk_policy_arns: set[str] = set()
    identity_findings: list[dict[str, Any]] = []

    for pol in policies_raw:
        if not isinstance(pol, dict) or not isinstance(pol.get("arn"), str) or not pol["arn"]:
            raise InventoryValidationError("Each policy requires a non-empty string 'arn'.")
        p_arn = pol["arn"]
        p_name = str(pol.get("name") or p_arn.split("/")[-1])
        p_doc = pol.get("document") if isinstance(pol.get("document"), dict) else {}
        eval_res = evaluate_policy_document(p_doc)
        if eval_res.is_high_risk:
            high_risk_policy_arns.add(p_arn)
            identity_findings.append(
                {
                    "category": "high_risk_policy",
                    "severity": "Critical" if eval_res.has_full_admin_allow else "High",
                    "target_arn": p_arn,
                    "target_name": p_name,
                    "title": (
                        f"Administrative wildcard policy: {p_name}"
                        if eval_res.has_full_admin_allow
                        else f"High-risk IAM policy permissions: {p_name}"
                    ),
                    "explanation": (
                        f"Policy {p_arn} grants broad permissions "
                        f"(admin_allow={eval_res.has_full_admin_allow}, "
                        f"priv_esc={eval_res.priv_esc_capabilities}, "
                        f"certainty={eval_res.certainty})."
                    ),
                    "certainty": eval_res.certainty,
                }
            )

        pol_row = IAMPolicyRecord(
            workspace_id=workspace_id,
            name=p_name[:160],
            arn=p_arn[:255],
            policy_type=str(pol.get("policyType") or "managed")[:32],
            default_version_id=str(pol.get("defaultVersionId") or "v1")[:24],
            document_json=p_doc,
            is_high_risk=eval_res.is_high_risk,
            evaluation_summary=eval_res.to_summary_dict(),
        )
        db.add(pol_row)
        policy_map[p_arn] = (pol_row, eval_res)

    sensitive_resources: list[IdentityEntity] = []
    for res in resources_raw:
        if not isinstance(res, dict) or not isinstance(res.get("arn"), str) or not res["arn"]:
            continue
        r_arn = res["arn"]
        r_name = str(res.get("name") or r_arn.split(":")[-1])
        sensitivity = str(res.get("sensitivity") or "critical").lower()
        res_entity = IdentityEntity(
            workspace_id=workspace_id,
            entity_type="resource",
            name=r_name[:160],
            arn=r_arn[:255],
            account_id=_extract_account_from_arn(r_arn) or account_id_default,
            privilege_level=sensitivity if sensitivity in ("critical", "high", "medium", "low") else "high",
            risk_score=85.0 if sensitivity == "critical" else 65.0,
            risk_factors=[
                {
                    "factor": "sensitive_asset",
                    "detail": f"Designated sensitive {res.get('type', 'cloud_resource')}.",
                }
            ],
            metadata_json={
                "resource_type": str(res.get("type") or "aws_resource"),
                "classification": str(res.get("classification") or "Confidential"),
            },
        )
        db.add(res_entity)
        sensitive_resources.append(res_entity)

    # First pass over entities to establish group memberships
    user_to_groups: dict[str, list[str]] = {}
    group_policies: dict[str, list[str]] = {}
    for ent in entities_raw:
        if ent["type"] == "group":
            g_arn = ent["arn"]
            group_policies[g_arn] = [str(p) for p in ent.get("policies", []) if isinstance(p, str)]
            for member_arn in ent.get("members", []):
                if isinstance(member_arn, str):
                    user_to_groups.setdefault(member_arn, []).append(g_arn)

    entity_rows: dict[str, IdentityEntity] = {}
    edges_to_insert: dict[tuple[str, str, str], GraphRelationship] = {}

    def _add_edge(
        src: str,
        dst: str,
        edge_type: str,
        certainty: str,
        reasoning: str,
        is_direct: bool = True,
        actions: list[str] | None = None,
        conditions: list[str] | None = None,
    ) -> None:
        key = (src, dst, edge_type)
        if key not in edges_to_insert:
            edges_to_insert[key] = GraphRelationship(
                workspace_id=workspace_id,
                source_arn=src[:255],
                target_arn=dst[:255],
                edge_type=edge_type[:48],
                certainty=certainty[:32],
                is_direct=is_direct,
                actions=actions or [],
                conditions_summary=conditions or [],
                reasoning=reasoning,
            )

    now_utc = utcnow()
    stale_cutoff = now_utc - timedelta(days=90)

    for ent in entities_raw:
        e_type = str(ent["type"])
        e_arn = str(ent["arn"])
        e_name = str(ent.get("name") or e_arn.split("/")[-1].split(":")[-1])
        acct = str(ent.get("accountId") or _extract_account_from_arn(e_arn) or account_id_default)
        attached = [str(p) for p in ent.get("policies", []) if isinstance(p, str)]
        inline_list = [
            p for p in ent.get("inlinePolicies", []) if isinstance(p, dict)
        ]
        groups = list(
            set(
                user_to_groups.get(e_arn, [])
                + [str(g) for g in ent.get("groups", []) if isinstance(g, str)]
            )
        )
        boundary_arn = str(ent.get("permissionsBoundary") or "")
        last_used = parse_optional_timestamp(ent.get("lastUsedAt"))

        risk_factors: list[dict[str, Any]] = []
        base_score = 10.0

        # Evaluate inline policies too
        for inl in inline_list:
            inl_name = str(inl.get("name") or "InlinePolicy")
            inl_arn = f"{e_arn}/inline/{inl_name}"
            inl_doc = inl.get("document") if isinstance(inl.get("document"), dict) else {}
            inl_eval = evaluate_policy_document(inl_doc)
            pol_rec = IAMPolicyRecord(
                workspace_id=workspace_id,
                name=inl_name[:160],
                arn=inl_arn[:255],
                policy_type="inline",
                default_version_id="inline",
                document_json=inl_doc,
                is_high_risk=inl_eval.is_high_risk,
                evaluation_summary=inl_eval.to_summary_dict(),
            )
            db.add(pol_rec)
            policy_map[inl_arn] = (pol_rec, inl_eval)
            attached.append(inl_arn)
            if inl_eval.is_high_risk:
                high_risk_policy_arns.add(inl_arn)

        # Effective policies directly or via group
        effective_policy_arns = set(attached)
        for g_arn in groups:
            effective_policy_arns.update(group_policies.get(g_arn, []))
            _add_edge(
                e_arn,
                g_arn,
                "member_of_group",
                "confirmed_config",
                f"{e_name} is a declared member of IAM group {g_arn}.",
            )

        for p_arn in attached:
            edge_label = "role_has_policy" if e_type == "role" else (
                "group_has_policy" if e_type == "group" else "user_has_policy"
            )
            _add_edge(
                e_arn,
                p_arn,
                edge_label,
                "confirmed_config",
                f"Policy {p_arn} is attached to {e_type} {e_name}.",
            )
            if p_arn not in policy_map:
                risk_factors.append(
                    {
                        "factor": "unindexed_policy",
                        "detail": f"Attached policy {p_arn} document not present in snapshot; effective permissions uncertain.",
                    }
                )

        has_admin = False
        has_high_risk_pol = False
        for p_arn in effective_policy_arns:
            if p_arn in policy_map:
                _, p_eval = policy_map[p_arn]
                if p_eval.has_full_admin_allow:
                    has_admin = True
                if p_eval.is_high_risk:
                    has_high_risk_pol = True

        # Check permissions boundary constraint if present
        if boundary_arn and boundary_arn in policy_map:
            _, b_eval = policy_map[boundary_arn]
            if not b_eval.has_full_admin_allow:
                has_admin = False
                risk_factors.append(
                    {
                        "factor": "permissions_boundary_present",
                        "detail": f"Constrained by permissions boundary {boundary_arn}.",
                    }
                )

        if has_admin:
            base_score += 55.0
            risk_factors.append(
                {
                    "factor": "broad_administrative_access",
                    "detail": "Principal holds wildcard administrative Allow permissions.",
                }
            )
        elif has_high_risk_pol:
            base_score += 35.0
            risk_factors.append(
                {
                    "factor": "excessive_permissions",
                    "detail": "Principal holds wildcard or privilege-escalation IAM capabilities.",
                }
            )

        if e_type == "user" and attached:
            base_score += 8.0
            risk_factors.append(
                {
                    "factor": "direct_user_policy",
                    "detail": "Policies attached directly to IAM user rather than via IAM roles/groups.",
                }
            )

        # Reliable stale identity check ONLY when explicit lastUsedAt evidence exists
        if last_used is not None and last_used < stale_cutoff:
            base_score += 10.0
            days_idle = (now_utc - last_used).days
            risk_factors.append(
                {
                    "factor": "stale_identity_verified",
                    "detail": f"Verified last-use timestamp is {days_idle} days old ({last_used.date().isoformat()}).",
                }
            )
            identity_findings.append(
                {
                    "category": "stale_identity",
                    "severity": "Medium" if has_high_risk_pol else "Low",
                    "target_arn": e_arn,
                    "target_name": e_name,
                    "title": f"Inactive privileged identity ({days_idle} days): {e_name}",
                    "explanation": (
                        f"Identity {e_arn} has reliable lastUsedAt telemetry ({last_used.isoformat()}) "
                        f"exceeding 90 days while retaining active policies."
                    ),
                    "certainty": "confirmed_config",
                }
            )

        # Role trust policy evaluation
        trust_doc = ent.get("trustPolicy") if isinstance(ent.get("trustPolicy"), dict) else {}
        legacy_trusted = [
            str(tp) for tp in ent.get("trustedPrincipals", []) if isinstance(tp, str)
        ]
        if e_type == "role":
            trust_entries = evaluate_trust_policy(trust_doc, local_account_id=acct)
            for te in trust_entries:
                tp_arn = te["principal"]
                if te["risk"] in ("critical", "high"):
                    base_score += 22.0
                    risk_factors.append(
                        {
                            "factor": "risky_trust_relationship",
                            "detail": te["reason"],
                        }
                    )
                    identity_findings.append(
                        {
                            "category": "risky_trust_policy",
                            "severity": "Critical" if te["risk"] == "critical" else "High",
                            "target_arn": e_arn,
                            "target_name": e_name,
                            "title": f"Risky role trust policy on {e_name}",
                            "explanation": f"Trusted principal {tp_arn}: {te['reason']}",
                            "certainty": te["certainty"],
                        }
                    )
                # Expand account-root trust (`arn:aws:iam::111122223333:root`) to local principals with sts:AssumeRole
                if tp_arn.endswith(":root") and _extract_account_from_arn(tp_arn) == acct:
                    _add_edge(
                        tp_arn,
                        e_arn,
                        "can_assume_role",
                        "partial",
                        f"Role {e_name} trusts same-account root {tp_arn}; any principal in account {acct} granted sts:AssumeRole on {e_arn} can assume it.",
                        actions=["sts:AssumeRole"],
                    )
                else:
                    _add_edge(
                        tp_arn,
                        e_arn,
                        "can_assume_role",
                        te["certainty"],
                        f"Role trust policy allows {tp_arn} to call sts:AssumeRole ({te['reason']}). Caller must also hold sts:AssumeRole permission if in IAM.",
                        actions=["sts:AssumeRole"],
                    )

            for tp_arn in legacy_trusted:
                _add_edge(
                    tp_arn,
                    e_arn,
                    "can_assume_role",
                    "partial",
                    f"Declared trusted principal {tp_arn} -> {e_arn}; trust conditions and caller sts:AssumeRole policies require verification.",
                    actions=["sts:AssumeRole"],
                )

        final_score = round(min(100.0, base_score), 1)
        priv_tier = (
            "critical"
            if has_admin or final_score >= 80
            else ("high" if has_high_risk_pol or final_score >= 55 else ("medium" if final_score >= 30 else "low"))
        )

        row = IdentityEntity(
            workspace_id=workspace_id,
            entity_type=e_type[:32],
            name=e_name[:160],
            arn=e_arn[:255],
            account_id=acct[:32],
            privilege_level=priv_tier,
            risk_score=final_score,
            risk_factors=risk_factors,
            trust_policy=trust_doc,
            attached_policies=attached,
            inline_policies=inline_list,
            group_memberships=groups,
            permission_boundary_arn=boundary_arn[:255],
            last_used_at=last_used,
            metadata_json={
                "mfa_enabled": ent.get("mfaEnabled"),
                "access_keys_active": ent.get("activeAccessKeys", 0),
                "tags": ent.get("tags", {}),
            },
        )
        db.add(row)
        entity_rows[e_arn] = row

    # Policy -> Sensitive Resource grant edges
    for p_arn, (pol_row, _p_eval) in policy_map.items():
        for res_ent in sensitive_resources:
            allows, cert, matched_acts, conds, reason = evaluate_policy_access_to_resource(
                pol_row.document_json, res_ent.arn
            )
            if allows:
                _add_edge(
                    p_arn,
                    res_ent.arn,
                    "policy_grants_resource",
                    cert,
                    reason,
                    is_direct=True,
                    actions=matched_acts,
                    conditions=conds,
                )

    # Same-account principal -> Role edges when role trusts account `:root` and principal has sts:AssumeRole
    role_entities = [e for e in entity_rows.values() if e.entity_type == "role"]
    for role_ent in role_entities:
        trusts_same_acct = any(
            edge.target_arn == role_ent.arn
            and edge.edge_type == "can_assume_role"
            and edge.source_arn.endswith(f":{role_ent.account_id}:root")
            for edge in edges_to_insert.values()
        )
        if not trusts_same_acct:
            continue
        for cand in entity_rows.values():
            if cand.arn == role_ent.arn or cand.entity_type not in ("user", "role"):
                continue
            if cand.account_id != role_ent.account_id:
                continue
            cand_pols = set(cand.attached_policies)
            for g in cand.group_memberships:
                cand_pols.update(group_policies.get(g, []))
            can_sts = False
            sts_cert = "evaluated_allow"
            for cp_arn in cand_pols:
                if cp_arn not in policy_map:
                    continue
                pol_rec, pol_eval = policy_map[cp_arn]
                if pol_eval.has_explicit_deny_all:
                    continue
                for st in pol_eval.statements:
                    if st.effect == "Allow" and any(
                        action_matches_pattern("sts:AssumeRole", a) for a in st.actions
                    ) and any(
                        r == "*" or fnmatch_arn(role_ent.arn, r) for r in st.resources
                    ):
                        can_sts = True
                        if st.supported_conditions or st.unsupported_conditions:
                            sts_cert = "partial"
            if can_sts:
                _add_edge(
                    cand.arn,
                    role_ent.arn,
                    "can_assume_role",
                    sts_cert,
                    f"{cand.name} holds sts:AssumeRole permission matching {role_ent.name}, and {role_ent.name} trusts account root {role_ent.account_id}.",
                    is_direct=True,
                    actions=["sts:AssumeRole"],
                )

    for edge in edges_to_insert.values():
        db.add(edge)

    db.commit()

    graph_data = build_workspace_attack_graph(db, workspace_id)
    return {
        "entities_count": len(entity_rows),
        "policies_count": len(policy_map),
        "sensitive_resources_count": len(sensitive_resources),
        "relationships_count": len(edges_to_insert),
        "attack_paths_count": len(graph_data["attack_paths"]),
        "identity_findings": identity_findings,
        "limitations": GRAPH_LIMITATIONS,
    }


def fnmatch_arn(arn: str, pattern: str) -> bool:
    import fnmatch

    return pattern == "*" or fnmatch.fnmatchcase(arn, pattern)


def build_workspace_attack_graph(
    db: Session,
    workspace_id: str,
    identity_filter: str | None = None,
    resource_filter: str | None = None,
) -> dict[str, Any]:
    """Construct full interactive graph payload + BFS shortest/all acyclic paths to sensitive resources."""
    entities = list(
        db.scalars(
            select(IdentityEntity).where(IdentityEntity.workspace_id == workspace_id)
        )
    )
    policies = list(
        db.scalars(
            select(IAMPolicyRecord).where(IAMPolicyRecord.workspace_id == workspace_id)
        )
    )
    relationships = list(
        db.scalars(
            select(GraphRelationship).where(GraphRelationship.workspace_id == workspace_id)
        )
    )

    if not entities and not policies:
        return {
            "loaded": False,
            "nodes": [],
            "edges": [],
            "attack_paths": [],
            "limitations": GRAPH_LIMITATIONS,
        }

    nodes_by_id: dict[str, dict[str, Any]] = {}
    for ent in entities:
        nodes_by_id[ent.arn] = {
            "id": ent.arn,
            "label": ent.name,
            "entity_type": ent.entity_type,
            "privilege_level": ent.privilege_level,
            "risk_score": ent.risk_score,
            "is_high_risk": ent.privilege_level in ("critical", "high"),
            "account_id": ent.account_id,
            "details": {
                "risk_factors": ent.risk_factors,
                "permission_boundary": ent.permission_boundary_arn,
                "last_used_at": ent.last_used_at.isoformat() if ent.last_used_at else None,
                **ent.metadata_json,
            },
        }

    for pol in policies:
        nodes_by_id[pol.arn] = {
            "id": pol.arn,
            "label": pol.name,
            "entity_type": "policy",
            "privilege_level": "high" if pol.is_high_risk else "low",
            "risk_score": 80.0 if pol.is_high_risk else 15.0,
            "is_high_risk": pol.is_high_risk,
            "account_id": _extract_account_from_arn(pol.arn),
            "details": pol.evaluation_summary,
        }

    # Ensure external principals (e.g. "*" or external account ARNs) appearing in edges get a node
    for rel in relationships:
        for endpoint in (rel.source_arn, rel.target_arn):
            if endpoint not in nodes_by_id:
                is_wild = endpoint == "*"
                nodes_by_id[endpoint] = {
                    "id": endpoint,
                    "label": "Wildcard Principal (*)" if is_wild else endpoint.split(":")[-1],
                    "entity_type": "external_principal" if is_wild or ":root" in endpoint else "policy",
                    "privilege_level": "critical" if is_wild else "medium",
                    "risk_score": 95.0 if is_wild else 45.0,
                    "is_high_risk": is_wild,
                    "account_id": _extract_account_from_arn(endpoint),
                    "details": {"external_or_unindexed": True},
                }

    adj: dict[str, list[GraphRelationship]] = {}
    edge_dicts: list[dict[str, Any]] = []
    for rel in relationships:
        adj.setdefault(rel.source_arn, []).append(rel)
        edge_dicts.append(
            {
                "id": rel.id,
                "source": rel.source_arn,
                "target": rel.target_arn,
                "edge_type": rel.edge_type,
                "certainty": rel.certainty,
                "is_direct": rel.is_direct,
                "actions": rel.actions,
                "conditions": rel.conditions_summary,
                "reasoning": rel.reasoning,
            }
        )

    sensitive_arns = {
        e.arn for e in entities if e.entity_type == "resource"
    }
    start_nodes = [
        nid
        for nid, ndata in nodes_by_id.items()
        if ndata["entity_type"] in ("user", "role", "external_principal")
    ]

    attack_paths: list[dict[str, Any]] = []
    max_hops = 6

    for start in start_nodes:
        if identity_filter and identity_filter.lower() not in start.lower() and identity_filter.lower() not in nodes_by_id[start]["label"].lower():
            continue

        queue: deque[tuple[str, list[str], list[GraphRelationship]]] = deque(
            [(start, [start], [])]
        )
        while queue:
            curr, visited_nodes, visited_edges = queue.popleft()
            if len(visited_edges) >= max_hops:
                continue
            for edge in adj.get(curr, []):
                nxt = edge.target_arn
                if nxt in visited_nodes:
                    continue
                new_nodes = visited_nodes + [nxt]
                new_edges = visited_edges + [edge]
                if nxt in sensitive_arns:
                    if resource_filter and resource_filter.lower() not in nxt.lower() and resource_filter.lower() not in nodes_by_id[nxt]["label"].lower():
                        continue
                    role_Or_group_hops = [
                        e
                        for e in new_edges
                        if e.edge_type in ("can_assume_role", "member_of_group")
                    ]
                    access_mode = "transitive" if role_Or_group_hops else "direct"
                    certainties = {e.certainty for e in new_edges}
                    if "uncertain" in certainties or "unknown" in certainties:
                        overall_certainty = "uncertain"
                    elif "partial" in certainties:
                        overall_certainty = "partial"
                    else:
                        overall_certainty = "partial"  # Always partial wrt uncollected org SCPs/resource policies, documented clearly

                    permissions_involved = sorted(
                        {act for e in new_edges for act in e.actions}
                    )
                    step_explanations = [
                        f"Step {idx + 1} [{e.edge_type} | {e.certainty}]: {e.reasoning}"
                        for idx, e in enumerate(new_edges)
                    ]
                    attack_paths.append(
                        {
                            "path_id": f"path-{len(attack_paths) + 1:03d}",
                            "source_arn": start,
                            "source_label": nodes_by_id[start]["label"],
                            "source_type": nodes_by_id[start]["entity_type"],
                            "target_arn": nxt,
                            "target_label": nodes_by_id[nxt]["label"],
                            "access_mode": access_mode,
                            "hop_count": len(new_edges),
                            "certainty": overall_certainty,
                            "permissions_involved": permissions_involved,
                            "nodes": new_nodes,
                            "steps": step_explanations,
                            "disclaimer": (
                                "Potential access path based on imported IAM policies and trust relationships; "
                                "subject to runtime conditions, permission boundaries, SCPs, and resource policies."
                            ),
                        }
                    )
                else:
                    queue.append((nxt, new_nodes, new_edges))

    # Filter displayed nodes/edges if filters supplied
    if identity_filter or resource_filter:
        relevant_nodes: set[str] = set()
        for p in attack_paths:
            relevant_nodes.update(p["nodes"])
        for nid, ndata in nodes_by_id.items():
            if identity_filter and (
                identity_filter.lower() in nid.lower()
                or identity_filter.lower() in ndata["label"].lower()
            ):
                relevant_nodes.add(nid)
            if resource_filter and (
                resource_filter.lower() in nid.lower()
                or resource_filter.lower() in ndata["label"].lower()
            ):
                relevant_nodes.add(nid)
        filtered_nodes = [n for nid, n in nodes_by_id.items() if nid in relevant_nodes]
        filtered_edges = [
            e
            for e in edge_dicts
            if e["source"] in relevant_nodes and e["target"] in relevant_nodes
        ]
    else:
        filtered_nodes = list(nodes_by_id.values())
        filtered_edges = edge_dicts

    return {
        "loaded": True,
        "generated_at": datetime.now(UTC).isoformat(),
        "nodes": filtered_nodes,
        "edges": filtered_edges,
        "attack_paths": attack_paths,
        "limitations": GRAPH_LIMITATIONS,
    }
