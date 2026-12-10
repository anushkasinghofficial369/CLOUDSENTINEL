# Detection Rules Catalogue & Engine Specification

CloudSentinel uses a deterministic, schema-validated YAML rule format (`detection-rules/aws-cloudtrail/core_rules.yaml`) paired with `detection-rules/framework_mappings.yaml` (pinned to **MITRE ATT&CK® Cloud Matrix v16.1** and **OCSF v1.1.0**). It does **not** use LLMs for alert verdicting and does **not** claim full Sigma syntax compatibility.

---

## Initial 10-Rule AWS CloudTrail & IAM Catalogue

| Rule ID | Rule Name | Type | Default Severity | Base Confidence | MITRE ATT&CK | Summary & Precision Controls |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `CS-AUTH-001` | Repeated Failed Console Authentication | `correlation` | High | `0.78` | `T1110`, `T1110.003` | Correlates `>= 5` failed `ConsoleLogin` events within `600s` per `(principal_id, source_ip)`. Configurable per workspace via `threshold_override` and `window_seconds_override`. |
| `CS-AUTH-002` | Successful Console Login Without MFA | `single_event` | Medium | `0.88` | `T1078.004` | Triggers **only** when `ConsoleLogin` succeeds and `mfa_authenticated == "false"`. Events where `MFAUsed` is omitted normalize to `"unknown"` and are excluded from false "MFA disabled" claims. |
| `CS-ROOT-001` | AWS Root Account Activity | `single_event` | Critical | `0.92` | `T1078.004` | Detects `identity_type == "Root"` operations (excluding `AwsServiceEvent`) while recording full source IP, user-agent, and action context. |
| `CS-IAM-001` | IAM Programmatic Access Key Creation | `single_event` | High | `0.82` | `T1098.001` | Detects `CreateAccessKey` and records both the initiating actor and target IAM `userName`. |
| `CS-IAM-002` | Privilege-Modifying IAM Policy Operation | `single_event` | High | `0.80` | `T1098.003`, `T1484.001` | Covers `AttachUserPolicy`, `AttachRolePolicy`, `AttachGroupPolicy`, `PutUserPolicy`, `PutRolePolicy`, `PutGroupPolicy`, `CreatePolicyVersion`, and `SetDefaultPolicyVersion`. |
| `CS-CT-001` | CloudTrail Logging Impairment or Reconfiguration | `single_event` | Critical | `0.86` | `T1562.008` | Detects `StopLogging`, `DeleteTrail`, `UpdateTrail`, and `PutEventSelectors`. Framed as a high-priority configuration tampering lead, not proof of breach. |
| `CS-IAM-003` | Dangerous Role Trust-Policy Modification | `single_event` | High | `0.81` | `T1098`, `T1199` | Inspects `UpdateAssumeRolePolicy` request parameters for wildcard principals (`*`) or external AWS account ARNs lacking `sts:ExternalId`. |
| `CS-S3-001` | Storage Bucket Public-Access or Policy Modification | `single_event` | High | `0.76` | `T1530`, `T1562.007` | Detects `DeleteBucketPublicAccessBlock`, `DeletePublicAccessBlock`, `PutBucketPublicAccessBlock`, `PutPublicAccessBlock`, `PutBucketPolicy`, and `PutBucketAcl`. |
| `CS-STS-001` | Suspicious or High-Privilege Role Assumption | `custom_role_assumption` | Medium | `0.72` | `T1550.001` | Flags `AssumeRole`, `AssumeRoleWithSAML`, and `AssumeRoleWithWebIdentity` targeting privileged/sensitive roles or cross-account principals. |
| `CS-IAM-010` | High-Risk Administrative or Wildcard IAM Policy | `iam_policy_analysis` | High | `0.85` | `T1078.004`, `T1098.003` | Evaluates imported IAM policies and inline CloudTrail policy mutations with bounded semantics (`Explicit Deny > Allow`), flagging `*` admin grants and `iam:PassRole` / `iam:*` escalation combinations. |

---

## Automated Fixture Validation
Positive, negative, missing-field, malformed-event, time-window boundary, and duplicate-event idempotency cases are executed automatically in:
- `backend/tests/integration/test_detection_catalogue.py`
- `backend/tests/unit/test_core_and_engines.py`
- `detection-rules/fixtures/rule_fixture_manifest.json`
