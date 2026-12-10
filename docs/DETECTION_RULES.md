# Detection Rules Catalogue & Engine Specification

CloudSentinel uses a deterministic, schema-validated YAML rule format (`detection-rules/aws-cloudtrail/core_rules.yaml`) paired with `detection-rules/framework_mappings.yaml` (pinned to **MITRE ATT&CK® Cloud Matrix v16.1** and **OCSF v1.1.0**). It does **not** use LLMs for alert verdicting and does **not** claim full Sigma syntax compatibility.

---

## Initial 10-Rule AWS CloudTrail & IAM Catalogue

| Rule ID | Rule Name | Type | Default Severity | Confidence | MITRE ATT&CK | Summary & Precision Controls |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `CS-AWS-CT-001` | Repeated Failed AWS Console Authentication | `threshold` | Medium | `0.82` | `T1110.001` | Correlates `>= 5` failed `ConsoleLogin` events within `600s` per `(principal_id, source_ip)`. Configurable per workspace via `threshold_override` and `window_seconds_override`. |
| `CS-AWS-CT-002` | Successful AWS Console Sign-In Without MFA | `single_event` | High | `0.90` | `T1078.004` | Triggers **only** when `ConsoleLogin` succeeds and `mfa_authenticated == "no"`. Events where `MFAUsed` is omitted normalize to `"unknown"` and are excluded from false "MFA disabled" claims. |
| `CS-AWS-CT-003` | AWS Root Account Interactive or API Activity | `single_event` | Critical | `0.95` | `T1078.004` | Detects `identity_type == "Root"` operations while recording full source IP, user-agent, and action context. |
| `CS-AWS-CT-004` | IAM Long-Lived Access Key Creation | `single_event` | Medium | `0.80` | `T1098.001` | Detects `CreateAccessKey` and records both the initiating actor and target IAM `userName`. |
| `CS-AWS-CT-005` | Privilege-Changing IAM Policy or Group Mutation | `single_event` | High | `0.86` | `T1098.003` | Covers `AttachUserPolicy`, `AttachRolePolicy`, `AttachGroupPolicy`, `PutUserPolicy`, `PutRolePolicy`, `PutGroupPolicy`, `CreatePolicyVersion`, `SetDefaultPolicyVersion`, and `AddUserToGroup`. |
| `CS-AWS-CT-006` | CloudTrail Logging Impairment or Tampering | `single_event` | Critical | `0.94` | `T1562.008` | Detects `StopLogging`, `DeleteTrail`, `UpdateTrail`, and `PutEventSelectors` disabling management event coverage. Framed as high-priority configuration tampering lead, not proof of breach. |
| `CS-AWS-CT-007` | Dangerous IAM Role Trust Policy Modification | `single_event` | Critical | `0.91` | `T1098`, `T1484.002` | Inspects `UpdateAssumeRolePolicy` request parameters for wildcard principals (`*`) or cross-account trust additions lacking `sts:ExternalId`. |
| `CS-AWS-CT-008` | S3 Bucket Public Exposure Configuration Change | `single_event` | High | `0.84` | `T1530` | Detects `DeleteBucketPublicAccessBlock`, `PutBucketPublicAccessBlock` (weakening flags), `PutBucketPolicy`, and `PutBucketAcl`. |
| `CS-AWS-CT-009` | High-Privilege or Cross-Account Role Assumption | `single_event` | Medium | `0.75` | `T1550.001` | Flags `AssumeRole` calls targeting privileged/admin roles or originating from external principals. |
| `CS-AWS-IAM-010` | High-Risk IAM Policy Permissions (Wildcard / PrivEsc) | `iam_posture` | High | `0.88` | `T1078.004`, `T1098.003` | Evaluates imported IAM policies with bounded semantics (`Explicit Deny > Allow`), flagging `*:*` admin grants and `iam:PassRole` / `iam:CreatePolicyVersion` escalation combinations. |

---

## Automated Fixture Validation
Positive, negative, missing-field, malformed-event, time-window boundary, and duplicate-event idempotency cases are executed automatically in:
- `backend/tests/integration/test_detection_catalogue.py`
- `backend/tests/unit/test_core_and_engines.py`
- `detection-rules/fixtures/rule_fixture_manifest.json`
