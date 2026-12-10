# Detection Engineering, OCSF v1.1 Mapping & Risk Scoring Specification

## 1. Framework Version Pins
- **MITRE ATT&CK® Cloud Matrix (IaaS / AWS)**: `v16.1`
- **Open Cybersecurity Schema Framework (OCSF)**: `v1.1.0`

## 2. Initial 10-Rule Catalogue (`detection-rules/aws-cloudtrail/core_rules.yaml`)

| Rule ID | Name | Type | Default Severity | MITRE ATT&CK | Key Logic & Edge-Case Handling |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `CS-AUTH-001` | Repeated Failed Console Authentication | `correlation` | High | `T1110`, `T1110.003` | `ConsoleLogin` with `outcome == failure`, `>= 5` within `600s` grouped by `principal_id` + `source_ip`. |
| `CS-AUTH-002` | Successful Console Login Without MFA | `single_event` | Medium | `T1078.004` | Triggers **only** when `ConsoleLogin` succeeds and `mfa_authenticated == "false"`. Missing `MFAUsed` normalizes to `"unknown"` and does **not** trigger false MFA-disabled claims. |
| `CS-ROOT-001` | AWS Root Account Activity | `single_event` | Critical | `T1078.004` | Matches `identity_type == "Root"` excluding `AwsServiceEvent` background notifications. |
| `CS-IAM-001` | IAM Programmatic Access Key Creation | `single_event` | High | `T1098.001` | Successful `CreateAccessKey`, highlighting cross-principal key creation. |
| `CS-IAM-002` | Privilege-Modifying IAM Policy Operation | `single_event` | High | `T1098.003`, `T1484.001` | `AttachUserPolicy`, `AttachRolePolicy`, `AttachGroupPolicy`, `PutUserPolicy`, `PutRolePolicy`, `PutGroupPolicy`, `CreatePolicyVersion`, `SetDefaultPolicyVersion`. |
| `CS-CT-001` | CloudTrail Logging Impairment or Reconfiguration | `single_event` | Critical | `T1562.008` | `StopLogging`, `DeleteTrail`, `UpdateTrail`, `PutEventSelectors` disabling or modifying trail coverage. |
| `CS-IAM-003` | Dangerous Role Trust-Policy Modification | `single_event` | High | `T1098`, `T1199` | `UpdateAssumeRolePolicy` introducing wildcard principals or external account ARNs without `sts:ExternalId`. |
| `CS-S3-001` | Storage Bucket Public-Access or Policy Modification | `single_event` | High | `T1530`, `T1562.007` | `DeleteBucketPublicAccessBlock`, `DeletePublicAccessBlock`, `PutBucketPublicAccessBlock`, `PutPublicAccessBlock`, `PutBucketPolicy`, `PutBucketAcl`. |
| `CS-STS-001` | Suspicious or High-Privilege Role Assumption | `custom_role_assumption` | Medium | `T1550.001` | `AssumeRole`, `AssumeRoleWithSAML`, or `AssumeRoleWithWebIdentity` targeting privileged/sensitive roles or external principals. |
| `CS-IAM-010` | High-Risk Administrative or Wildcard IAM Policy | `iam_policy_analysis` | High | `T1078.004`, `T1098.003` | Inspects IAM policies via bounded evaluator; respects explicit `Deny` precedence over `*:*` `Allow`. |

## 3. Explainable Composite Risk Model (`cs-risk-v1.0`, Clamped `1.0–100.0`)
CloudSentinel separates **Rule Severity**, **Rule Confidence (`0.0–1.0`)**, and **Composite Risk Score (`1.0–100.0`)** across 6 deterministic factors (`backend/app/services/risk/scorer.py`):
1. **`finding_severity` (`max 35.0` pts)**: Critical `35.0`, High `26.0`, Medium `16.0`, Low `8.0`, Informational `3.0`.
2. **`identity_privilege_level` (`max 18.0` pts)**: Critical `18.0`, High `13.0`, Medium `7.0`, Low `2.0`.
3. **`permission_breadth` (`max 16.0` pts)**: `round(permission_breadth_score * 16.0, 2)` based on wildcard or privilege-escalation grants.
4. **`sensitive_resource_exposure` (`max 14.0` pts)**: `min(14.0, sensitive_resource_count * 7.0)` for referenced or reachable crown-jewel assets.
5. **`high_risk_relationships` (`max 9.0` pts)**: `min(9.0, high_risk_relationship_count * 3.0)` for trust/policy escalation edges.
6. **`evidence_and_context` (`max 8.0` pts)**: Combines rule confidence (`confidence * 5.0`) with corroborating event count or root/wildcard context (`+ up to 3.0`).

Risk tiers: **Critical** (`>= 80.0`), **High** (`>= 60.0`), **Medium** (`>= 35.0`), **Low** (`< 35.0`).

## 4. Bounded IAM Policy Evaluator Honesty Contract
- **Supported**: `Effect` (`Allow` / `Deny` with explicit `Deny` override), `Action`, `NotAction`, `Resource`, `NotResource`, `Principal` (AWS account, role/user ARN, `*`, service), permission boundaries (intersection), and `Condition` operators `StringEquals`, `StringLike`, `Bool` (`aws:MultiFactorAuthPresent`, `sts:ExternalId`), and `IpAddress` (`aws:SourceIp`).
- **Explicitly Bounded (`partial_conditions` / `unknown`)**: AWS Organizations SCPs, Resource Control Policies (RCPs), VPC Endpoint policies, KMS key policies outside imported snapshots, and dynamic runtime request tags not present in static posture snapshots. Paths traversing bounded conditions are badged `partial_conditions` rather than `evaluated_allow`.
