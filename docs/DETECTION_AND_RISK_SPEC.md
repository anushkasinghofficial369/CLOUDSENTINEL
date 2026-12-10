# Detection Engineering, OCSF v1.1 Mapping & Risk Scoring Specification

## 1. Framework Version Pins
- **MITRE ATT&CK® Cloud Matrix (IaaS / AWS)**: `v16.1`
- **Open Cybersecurity Schema Framework (OCSF)**: `v1.1.0`

## 2. Initial 10-Rule Catalogue (`detection-rules/aws-cloudtrail/core_rules.yaml`)

| Rule ID | Name | Type | Default Severity | MITRE ATT&CK | Key Logic & Edge-Case Handling |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `CS-AWS-CT-001` | Repeated Failed AWS Console Authentication | `threshold` | Medium | `T1110.001` | `ConsoleLogin` with `outcome == failure`, `>= 5` within `600s` grouped by `principal_id` + `source_ip`. |
| `CS-AWS-CT-002` | Successful AWS Console Sign-In Without MFA | `single_event` | High | `T1078.004` | Triggers **only** when `ConsoleLogin` succeeds and `mfa_authenticated == "no"`. Missing `MFAUsed` normalizes to `"unknown"` and does **not** trigger false MFA-disabled claims. |
| `CS-AWS-CT-003` | AWS Root Account Interactive or API Activity | `single_event` | Critical | `T1078.004` | Matches `identity_type == "Root"` excluding benign service-linked background noise. |
| `CS-AWS-CT-004` | IAM Long-Lived Access Key Creation | `single_event` | Medium | `T1098.001` | Successful `iam:CreateAccessKey`, highlighting cross-principal key creation. |
| `CS-AWS-CT-005` | Privilege-Changing IAM Policy or Group Mutation | `single_event` | High | `T1098.003` | `AttachUserPolicy`, `AttachRolePolicy`, `AttachGroupPolicy`, `PutUserPolicy`, `PutRolePolicy`, `PutGroupPolicy`, `CreatePolicyVersion`, `SetDefaultPolicyVersion`, `AddUserToGroup`. |
| `CS-AWS-CT-006` | CloudTrail Logging Impairment or Tampering | `single_event` | Critical | `T1562.008` | `StopLogging`, `DeleteTrail`, `UpdateTrail`, `PutEventSelectors` disabling management events. |
| `CS-AWS-CT-007` | Dangerous IAM Role Trust Policy Modification | `single_event` | Critical | `T1098`, `T1484.002` | `UpdateAssumeRolePolicy` introducing wildcard principals or external account ARNs without `sts:ExternalId`. |
| `CS-AWS-CT-008` | S3 Bucket Public Exposure Configuration Change | `single_event` | High | `T1530` | `PutBucketPublicAccessBlock` (disabling blocks), `DeleteBucketPublicAccessBlock`, `PutBucketPolicy`, `PutBucketAcl`. |
| `CS-AWS-CT-009` | High-Privilege or Cross-Account Role Assumption | `single_event` | Medium | `T1550.001` | `AssumeRole` targeting administrative/privileged role ARNs or external principals. |
| `CS-AWS-IAM-010` | Static IAM Posture: Administrative Wildcard or Privilege Escalation Grant | `iam_posture` | High | `T1078.004`, `T1098.003` | Inspects IAM policies via bounded evaluator; respects explicit `Deny` precedence over `*:*` `Allow`. |

## 3. Explainable Composite Risk Model (`0–100`)
CloudSentinel separates **Rule Severity**, **Rule Confidence (`0.0–1.0`)**, and **Composite Risk Score (`0–100`)**:
1. **Base Rule Severity (`0–35` pts)**: Critical `35`, High `26`, Medium `17`, Low `9`.
2. **Detection Confidence (`0–20` pts)**: `round(confidence * 20)`.
3. **Identity Privilege Tier (`0–20` pts)**: Root/Admin `20`, High `14`, Medium `8`, Low/Unknown `4`.
4. **Blast Radius / Attack-Path Exposure (`0–15` pts)**: Verified reachability to sensitive resources or admin roles.
5. **Corroborating Multi-Signal Context (`0–10` pts)**: Multiple distinct rule triggers on the same principal within the investigation window.

## 4. Bounded IAM Policy Evaluator Honesty Contract
- **Supported**: `Effect` (`Allow` / `Deny` with explicit `Deny` override), `Action`, `NotAction`, `Resource`, `NotResource`, `Principal` (AWS account, role/user ARN, `*`, service), permission boundaries (intersection), and `Condition` operators `StringEquals`, `StringLike`, `Bool` (`aws:MultiFactorAuthPresent`, `sts:ExternalId`), and `IpAddress` (`aws:SourceIp`).
- **Explicitly Bounded (`partial_conditions` / `unknown`)**: AWS Organizations SCPs, Resource Control Policies (RCPs), VPC Endpoint policies, KMS key policies outside imported snapshots, and dynamic runtime request tags not present in static posture snapshots. Paths traversing bounded conditions are badged `partial_conditions` rather than `evaluated_allow`.
