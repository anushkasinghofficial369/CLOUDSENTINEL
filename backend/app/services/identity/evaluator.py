"""Bounded AWS IAM Policy Evaluator and Identity Intelligence Engine.

Supports:
- Effect (Allow / Deny — explicit Deny always overrides Allow)
- Action and NotAction (wildcard fnmatch matching, case-insensitive service/action)
- Resource and NotResource (wildcard ARN matching)
- Principal (AWS ARN, account root, service, '*' wildcard)
- Documented subset of Condition operators & keys; unknown operators mark evaluation as 'partial/unknown'.
"""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

SUPPORTED_CONDITION_OPERATORS = {
    "StringEquals",
    "StringNotEquals",
    "StringLike",
    "StringNotLike",
    "ArnEquals",
    "ArnLike",
    "Bool",
    "IpAddress",
    "NotIpAddress",
    "NumericLessThan",
    "NumericLessThanEquals",
    "DateLessThan",
    "DateLessThanEquals",
    "Null",
}

SUPPORTED_CONDITION_KEYS = {
    "aws:MultiFactorAuthPresent",
    "aws:SourceIp",
    "aws:PrincipalOrgID",
    "aws:SourceArn",
    "aws:SourceAccount",
    "aws:PrincipalArn",
    "sts:ExternalId",
    "aws:SecureTransport",
    "aws:RequestedRegion",
}

PRIV_ESC_ACTIONS = {
    "iam:createaccesskey",
    "iam:createpolicyversion",
    "iam:setdefaultpolicyversion",
    "iam:attachuserpolicy",
    "iam:attachrolepolicy",
    "iam:attachgrouppolicy",
    "iam:putuserpolicy",
    "iam:putrolepolicy",
    "iam:putgrouppolicy",
    "iam:updateassumerolepolicy",
    "iam:passrole",
    "sts:assumerole",
}


def _as_str_list(val: Any) -> list[str] | None:
    if isinstance(val, str):
        return [val]
    if isinstance(val, list) and all(isinstance(item, str) for item in val):
        return list(val)
    return None


def action_matches_pattern(candidate_action: str, pattern: str) -> bool:
    return fnmatch.fnmatchcase(candidate_action.lower(), pattern.lower())


def resource_matches_pattern(candidate_resource: str, pattern: str) -> bool:
    if pattern == "*":
        return True
    return fnmatch.fnmatchcase(candidate_resource, pattern)


@dataclass(slots=True)
class StatementAnalysis:
    sid: str
    effect: str
    actions: list[str]
    not_actions: list[str]
    resources: list[str]
    not_resources: list[str]
    has_wildcard_action: bool
    has_full_admin: bool
    priv_esc_matches: list[str]
    supported_conditions: list[str]
    unsupported_conditions: list[str]
    unknown_constructs: list[str]


@dataclass(slots=True)
class PolicyEvaluationResult:
    is_valid: bool
    is_high_risk: bool
    has_full_admin_allow: bool
    has_wildcard_actions: bool
    has_wildcard_resources: bool
    has_explicit_deny_all: bool
    effective_breadth_score: float
    certainty: str  # evaluated_allow | partial | unknown | blocked_by_deny
    priv_esc_capabilities: list[str]
    statements: list[StatementAnalysis] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    unsupported_elements: list[str] = field(default_factory=list)

    def to_summary_dict(self) -> dict[str, Any]:
        return {
            "is_valid": self.is_valid,
            "is_high_risk": self.is_high_risk,
            "has_full_admin_allow": self.has_full_admin_allow,
            "has_wildcard_actions": self.has_wildcard_actions,
            "has_wildcard_resources": self.has_wildcard_resources,
            "has_explicit_deny_all": self.has_explicit_deny_all,
            "effective_breadth_score": round(self.effective_breadth_score, 2),
            "certainty": self.certainty,
            "priv_esc_capabilities": sorted(set(self.priv_esc_capabilities)),
            "warnings": self.warnings,
            "unsupported_elements": self.unsupported_elements,
        }


def evaluate_policy_document(document: Any) -> PolicyEvaluationResult:
    """Bounded AWS IAM policy document analysis respecting explicit Deny over Allow."""
    if not isinstance(document, dict):
        return PolicyEvaluationResult(
            is_valid=False,
            is_high_risk=False,
            has_full_admin_allow=False,
            has_wildcard_actions=False,
            has_wildcard_resources=False,
            has_explicit_deny_all=False,
            effective_breadth_score=0.0,
            certainty="unknown",
            priv_esc_capabilities=[],
            warnings=["Policy document is not a JSON object."],
            unsupported_elements=["malformed_document"],
        )

    raw_statements = document.get("Statement", [])
    if isinstance(raw_statements, dict):
        raw_statements = [raw_statements]
    if not isinstance(raw_statements, list):
        return PolicyEvaluationResult(
            is_valid=False,
            is_high_risk=False,
            has_full_admin_allow=False,
            has_wildcard_actions=False,
            has_wildcard_resources=False,
            has_explicit_deny_all=False,
            effective_breadth_score=0.0,
            certainty="unknown",
            priv_esc_capabilities=[],
            warnings=["Policy Statement must be an object or array."],
            unsupported_elements=["malformed_statement"],
        )

    parsed_statements: list[StatementAnalysis] = []
    unsupported_all: list[str] = []
    warnings: list[str] = []

    explicit_deny_unconditional_all = False
    denied_exact_actions: set[str] = set()
    denied_wildcard_patterns: list[str] = []

    # Pass 1: inspect all statements and collect unconditional explicit Denies
    for idx, stmt in enumerate(raw_statements):
        if not isinstance(stmt, dict):
            unsupported_all.append(f"statement[{idx}]:non_object")
            continue

        sid = str(stmt.get("Sid") or f"Stmt{idx}")
        effect = str(stmt.get("Effect") or "")
        if effect not in ("Allow", "Deny"):
            unsupported_all.append(f"{sid}:invalid_effect:{effect}")
            continue

        actions = _as_str_list(stmt.get("Action")) or []
        not_actions = _as_str_list(stmt.get("NotAction")) or []
        resources = _as_str_list(stmt.get("Resource")) or []
        not_resources = _as_str_list(stmt.get("NotResource")) or []

        unknown_constructs: list[str] = []
        if not actions and not not_actions:
            unknown_constructs.append("missing_action_or_notaction")
        if not resources and not not_resources and "Principal" not in stmt:
            unknown_constructs.append("missing_resource_or_notresource")

        cond_raw = stmt.get("Condition")
        supported_conds: list[str] = []
        unsupported_conds: list[str] = []
        if cond_raw is not None:
            if not isinstance(cond_raw, dict):
                unsupported_conds.append("malformed_condition_block")
            else:
                for op, kv in cond_raw.items():
                    base_op = op.removeprefix("ForAnyValue:").removeprefix("ForAllValues:").removesuffix("IfExists")
                    if base_op not in SUPPORTED_CONDITION_OPERATORS or not isinstance(kv, dict):
                        unsupported_conds.append(f"operator:{op}")
                    else:
                        for cond_key in kv:
                            if cond_key in SUPPORTED_CONDITION_KEYS:
                                supported_conds.append(f"{op}({cond_key})")
                            else:
                                unsupported_conds.append(f"key:{cond_key}")

        if effect == "Deny" and not supported_conds and not unsupported_conds and not not_actions and not not_resources:
            if "*" in resources:
                if "*" in actions:
                    explicit_deny_unconditional_all = True
                for act in actions:
                    if "*" in act:
                        denied_wildcard_patterns.append(act)
                    else:
                        denied_exact_actions.add(act.lower())

        has_wild_act = any("*" in a for a in actions) or bool(not_actions)
        has_admin = (
            effect == "Allow"
            and ("*" in actions or "iam:*" in [a.lower() for a in actions])
            and ("*" in resources or bool(not_resources))
        )

        priv_matches: list[str] = []
        if effect == "Allow":
            for target_pe in PRIV_ESC_ACTIONS:
                if any(action_matches_pattern(target_pe, pat) for pat in actions):
                    priv_matches.append(target_pe)
                elif not_actions and not any(
                    action_matches_pattern(target_pe, pat) for pat in not_actions
                ):
                    priv_matches.append(f"{target_pe} (via NotAction)")

        if unsupported_conds or unknown_constructs:
            unsupported_all.extend(unsupported_conds + unknown_constructs)

        parsed_statements.append(
            StatementAnalysis(
                sid=sid,
                effect=effect,
                actions=actions,
                not_actions=not_actions,
                resources=resources,
                not_resources=not_resources,
                has_wildcard_action=has_wild_act,
                has_full_admin=has_admin,
                priv_esc_matches=priv_matches,
                supported_conditions=supported_conds,
                unsupported_conditions=unsupported_conds,
                unknown_constructs=unknown_constructs,
            )
        )

    if explicit_deny_unconditional_all:
        return PolicyEvaluationResult(
            is_valid=True,
            is_high_risk=False,
            has_full_admin_allow=False,
            has_wildcard_actions=False,
            has_wildcard_resources=False,
            has_explicit_deny_all=True,
            effective_breadth_score=0.0,
            certainty="blocked_by_deny",
            priv_esc_capabilities=[],
            statements=parsed_statements,
            warnings=["Explicit unconditional Deny (* on *) overrides Allow statements in this policy."],
            unsupported_elements=unsupported_all,
        )

    def _is_denied(act: str) -> bool:
        clean = act.split(" ")[0].lower()
        if clean in denied_exact_actions:
            return True
        return any(action_matches_pattern(clean, pat) for pat in denied_wildcard_patterns)

    allow_statements = [s for s in parsed_statements if s.effect == "Allow"]
    has_admin_allow = any(s.has_full_admin and not _is_denied("iam:*") for s in allow_statements)
    has_wild_act = any(s.has_wildcard_action for s in allow_statements)
    has_wild_res = any("*" in r or bool(s.not_resources) for s in allow_statements for r in (s.resources or ["*"]))

    effective_pe = [
        pe for s in allow_statements for pe in s.priv_esc_matches if not _is_denied(pe)
    ]

    has_not_elements = any(s.not_actions or s.not_resources for s in allow_statements)
    has_any_conditions = any(
        s.supported_conditions or s.unsupported_conditions for s in parsed_statements
    )

    if unsupported_all:
        certainty = "unknown" if any("missing_" in x or "invalid_" in x for x in unsupported_all) else "partial"
    elif has_not_elements or has_any_conditions:
        certainty = "partial"
    else:
        certainty = "evaluated_allow"

    if has_not_elements:
        warnings.append(
            "Policy uses NotAction or NotResource; effective access marked partial pending runtime context."
        )
    if has_any_conditions:
        warnings.append(
            "Policy statements contain IAM Condition blocks; runtime request context determines whether conditions pass."
        )

    breadth = 0.15
    if has_admin_allow:
        breadth = 1.0
    elif has_wild_act and has_wild_res:
        breadth = 0.82
    elif effective_pe:
        breadth = 0.68
    elif has_wild_act or has_wild_res:
        breadth = 0.48

    is_high_risk = bool(has_admin_allow or (has_wild_act and has_wild_res) or len(effective_pe) >= 2)

    return PolicyEvaluationResult(
        is_valid=True,
        is_high_risk=is_high_risk,
        has_full_admin_allow=has_admin_allow,
        has_wildcard_actions=has_wild_act,
        has_wildcard_resources=has_wild_res,
        has_explicit_deny_all=False,
        effective_breadth_score=breadth,
        certainty=certainty,
        priv_esc_capabilities=sorted(set(effective_pe)),
        statements=parsed_statements,
        warnings=warnings,
        unsupported_elements=sorted(set(unsupported_all)),
    )


def evaluate_policy_access_to_resource(
    document: dict[str, Any], resource_arn: str
) -> tuple[bool, str, list[str], list[str], str]:
    """Check if policy document potentially allows actions on `resource_arn`.

    Returns: (potentially_allows, certainty, matched_actions, conditions, reason)
    """
    eval_res = evaluate_policy_document(document)
    if not eval_res.is_valid:
        return False, "unknown", [], [], "Malformed policy document."
    if eval_res.has_explicit_deny_all:
        return False, "blocked_by_deny", [], [], "Blocked by unconditional explicit Deny."

    # Check resource-specific unconditional explicit Deny
    for stmt in eval_res.statements:
        if (
            stmt.effect == "Deny"
            and not stmt.supported_conditions
            and not stmt.unsupported_conditions
            and "*" in stmt.actions
            and any(resource_matches_pattern(resource_arn, pat) for pat in stmt.resources)
        ):
            return (
                False,
                "blocked_by_deny",
                [],
                [],
                f"Explicitly denied on {resource_arn} by statement {stmt.sid}.",
            )

    matched_actions: list[str] = []
    conditions: list[str] = []
    partial_reasons: list[str] = []

    for stmt in eval_res.statements:
        if stmt.effect != "Allow":
            continue
        resource_hit = False
        if stmt.resources and any(
            resource_matches_pattern(resource_arn, pat) for pat in stmt.resources
        ):
            resource_hit = True
        elif stmt.not_resources and not any(
            resource_matches_pattern(resource_arn, pat) for pat in stmt.not_resources
        ):
            resource_hit = True
            partial_reasons.append("NotResource clause")

        if not resource_hit:
            continue

        if stmt.actions:
            matched_actions.extend(stmt.actions)
        elif stmt.not_actions:
            matched_actions.append(f"NotAction excluding {stmt.not_actions}")
            partial_reasons.append("NotAction clause")

        if stmt.supported_conditions:
            conditions.extend(stmt.supported_conditions)
            partial_reasons.append("runtime Condition evaluation required")
        if stmt.unsupported_conditions:
            conditions.extend(stmt.unsupported_conditions)
            partial_reasons.append("unsupported Condition keys/operators")

    if not matched_actions:
        return False, "evaluated_allow", [], [], "No Allow statement matched resource ARN."

    certainty = "partial" if partial_reasons else "evaluated_allow"
    reason = (
        f"Policy statement(s) match {resource_arn} with actions {sorted(set(matched_actions))}."
    )
    if partial_reasons:
        reason += f" Marked partial due to: {', '.join(sorted(set(partial_reasons)))}."
    else:
        reason += " Organization SCPs, resource policies, and session policies outside inventory remain unverified."
    return True, certainty, sorted(set(matched_actions)), sorted(set(conditions)), reason


def evaluate_trust_policy(
    trust_policy: dict[str, Any], local_account_id: str = ""
) -> list[dict[str, Any]]:
    """Extract trusted principals and evaluate trust-relationship risks."""
    results: list[dict[str, Any]] = []
    if not isinstance(trust_policy, dict):
        return results

    statements = trust_policy.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]
    if not isinstance(statements, list):
        return results

    for idx, stmt in enumerate(statements):
        if not isinstance(stmt, dict) or stmt.get("Effect") != "Allow":
            continue
        principal_block = stmt.get("Principal")
        principals: list[tuple[str, str]] = []
        if principal_block == "*":
            principals.append(("wildcard", "*"))
        elif isinstance(principal_block, dict):
            for p_type, p_val in principal_block.items():
                vals = _as_str_list(p_val) or []
                for v in vals:
                    principals.append((p_type, v))

        raw_cond = stmt.get("Condition")
        cond: dict[str, Any] = raw_cond if isinstance(raw_cond, dict) else {}
        has_external_id = any(
            isinstance(kv, dict) and "sts:ExternalId" in kv for kv in cond.values()
        )
        has_mfa = any(
            isinstance(kv, dict) and "aws:MultiFactorAuthPresent" in kv
            for kv in cond.values()
        )

        for p_type, p_arn in principals:
            is_wildcard = p_arn == "*"
            is_cross_account = (
                p_type == "AWS"
                and p_arn.startswith("arn:aws:iam::")
                and bool(local_account_id)
                and f":{local_account_id}:" not in p_arn
            )
            risk = "low"
            notes: list[str] = []
            if is_wildcard:
                risk = "critical" if not cond else "high"
                notes.append("Wildcard '*' principal in role trust policy.")
            elif is_cross_account:
                risk = "medium" if has_external_id else "high"
                notes.append(
                    "Cross-account trust relationship"
                    + (" with sts:ExternalId condition." if has_external_id else " WITHOUT sts:ExternalId protection.")
                )
            if has_mfa:
                notes.append("Requires MFA condition.")

            certainty = "partial" if cond else "confirmed_config"
            results.append(
                {
                    "statement_index": idx,
                    "principal_type": p_type,
                    "principal": p_arn,
                    "risk": risk,
                    "has_conditions": bool(cond),
                    "has_external_id": has_external_id,
                    "certainty": certainty,
                    "reason": " ".join(notes)
                    or "Trust policy allows sts:AssumeRole subject to caller IAM permissions.",
                }
            )
    return results


def parse_optional_timestamp(val: Any) -> datetime | None:
    if not val or not isinstance(val, str):
        return None
    try:
        dt = datetime.fromisoformat(val.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        return dt.astimezone(UTC)
    except ValueError:
        return None
