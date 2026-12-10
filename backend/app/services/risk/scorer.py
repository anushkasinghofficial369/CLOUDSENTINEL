"""Explainable weighted risk scoring engine (separate from Severity and Confidence)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

SEVERITY_BASE: dict[str, float] = {
    "Critical": 35.0,
    "High": 26.0,
    "Medium": 16.0,
    "Low": 8.0,
    "Informational": 3.0,
}

PRIVILEGE_WEIGHT: dict[str, float] = {
    "critical": 18.0,
    "high": 13.0,
    "medium": 7.0,
    "low": 2.0,
}


@dataclass(slots=True)
class RiskEvaluation:
    risk_score: float
    risk_level: str
    factors: list[dict[str, Any]]
    assumptions: list[str]
    confidence_limitations: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "model_version": "cs-risk-v1.0",
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "factors": self.factors,
            "assumptions": self.assumptions,
            "confidence_limitations": self.confidence_limitations,
        }


def classify_risk_level(score: float) -> str:
    if score >= 80.0:
        return "Critical"
    if score >= 60.0:
        return "High"
    if score >= 35.0:
        return "Medium"
    return "Low"


def evaluate_finding_risk(
    *,
    severity: str,
    confidence: float,
    identity_privilege_level: str = "low",
    permission_breadth_score: float = 0.0,  # 0.0 to 1.0
    sensitive_resource_count: int = 0,
    high_risk_relationship_count: int = 0,
    evidence_event_count: int = 1,
    has_root_or_wildcard: bool = False,
) -> RiskEvaluation:
    """Compute deterministic 0..100 risk score with full factor attribution."""
    factors: list[dict[str, Any]] = []

    sev_points = SEVERITY_BASE.get(severity, 12.0)
    factors.append(
        {
            "factor": "finding_severity",
            "label": f"Rule base severity ({severity})",
            "weight_max": 35.0,
            "contribution": round(sev_points, 2),
            "evidence": f"Rule configured severity is {severity}.",
        }
    )

    priv_points = PRIVILEGE_WEIGHT.get(identity_privilege_level.lower(), 4.0)
    factors.append(
        {
            "factor": "identity_privilege_level",
            "label": f"Principal privilege tier ({identity_privilege_level})",
            "weight_max": 18.0,
            "contribution": round(priv_points, 2),
            "evidence": f"Associated identity evaluated at '{identity_privilege_level}' privilege.",
        }
    )

    breadth_clamped = max(0.0, min(1.0, permission_breadth_score))
    breadth_points = round(breadth_clamped * 16.0, 2)
    factors.append(
        {
            "factor": "permission_breadth",
            "label": "Effective/declared permission breadth",
            "weight_max": 16.0,
            "contribution": breadth_points,
            "evidence": (
                "Wildcard or administrative actions present."
                if breadth_clamped >= 0.6
                else "Scoped or unverified IAM policy permissions."
            ),
        }
    )

    res_points = min(14.0, float(sensitive_resource_count) * 7.0)
    factors.append(
        {
            "factor": "sensitive_resource_exposure",
            "label": "Sensitive resource reachability",
            "weight_max": 14.0,
            "contribution": round(res_points, 2),
            "evidence": f"{sensitive_resource_count} sensitive resource(s) referenced or reachable.",
        }
    )

    rel_points = min(9.0, float(high_risk_relationship_count) * 3.0)
    factors.append(
        {
            "factor": "high_risk_relationships",
            "label": "Related high-risk graph paths",
            "weight_max": 9.0,
            "contribution": round(rel_points, 2),
            "evidence": f"{high_risk_relationship_count} risky trust/policy graph relationship(s).",
        }
    )

    conf_clamped = max(0.1, min(1.0, confidence))
    ev_quality = min(8.0, round(conf_clamped * 5.0 + (3.0 if has_root_or_wildcard else min(3.0, evidence_event_count * 0.6)), 2))
    factors.append(
        {
            "factor": "evidence_and_context",
            "label": "Evidence completeness & high-impact context",
            "weight_max": 8.0,
            "contribution": ev_quality,
            "evidence": (
                f"{evidence_event_count} supporting record(s), rule confidence {conf_clamped:.2f}."
            ),
        }
    )

    raw_total = sum(f["contribution"] for f in factors)
    final_score = round(min(100.0, max(1.0, raw_total)), 1)

    assumptions = [
        "Risk score prioritizes analyst triage order; it is not a probability of compromise.",
        "Identity privilege and resource reachability reflect only imported IAM inventory and events in this workspace.",
    ]
    limitations = [
        "AWS Organizations SCPs, session policies, and VPC endpoint policies outside imported data may constrain actual exploitability.",
        "Severity, detection confidence, and composite risk score are tracked as distinct metrics.",
    ]

    return RiskEvaluation(
        risk_score=final_score,
        risk_level=classify_risk_level(final_score),
        factors=factors,
        assumptions=assumptions,
        confidence_limitations=limitations,
    )
