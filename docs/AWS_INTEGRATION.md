# AWS Integration & Opt-In Read-Only Connector

CloudSentinel operates **100% offline by default** (`CLOUDSENTINEL_AWS_CONNECTOR_ENABLED=false`). No AWS account or credentials are required to run the platform, ingest exported CloudTrail/OCSF files, evaluate IAM fixtures, or explore the Attack Graph.

---

## 1. Non-Negotiable Connector Safety Principles
1. **Standard Boto3 Credential Chain Only**: Supports local `~/.aws/config` named profiles, SSO sessions, and instance/ECS/EKS IAM roles.
2. **Zero Credential Persistence**: CloudSentinel has no database columns or API fields for `aws_access_key_id`, `aws_secret_access_key`, or `aws_session_token`, and never logs credentials.
3. **Code-Enforced Read-Only Allowlist (`backend/app/services/aws/connector.py`)**:
   - `sts`: `GetCallerIdentity`, `AssumeRole`
   - `cloudtrail`: `LookupEvents`, `DescribeTrails`, `GetTrailStatus`
   - `iam`: `ListUsers`, `ListRoles`, `ListGroups`, `ListGroupsForUser`, `ListAttachedUserPolicies`, `ListAttachedRolePolicies`, `ListAttachedGroupPolicies`, `ListUserPolicies`, `ListRolePolicies`, `ListGroupPolicies`, `GetUserPolicy`, `GetRolePolicy`, `GetGroupPolicy`, `GetPolicy`, `GetPolicyVersion`
   - `accessanalyzer`: `ListAnalyzers`, `ListFindings`
   - Any non-allowlisted operation (`CreateAccessKey`, `StopLogging`, `PutBucketPolicy`, `AttachRolePolicy`, etc.) immediately raises `DisallowedAWSOperationError` prior to network execution (verified in unit tests).

---

## 2. CloudTrail `LookupEvents` Visibility Disclosure
AWS CloudTrail Event History (`cloudtrail:LookupEvents`) returns up to **90 days of management events** in the queried AWS region. High-volume S3/Lambda **data events** are not returned by `LookupEvents` and require importing CloudTrail JSON/JSONL log exports via **Data Sources → Upload CloudTrail / OCSF File**.

---

## 3. Least-Privilege Role Setup via Terraform
Provision the read-only role with mandatory `sts:ExternalId` protection using `infrastructure/terraform/main.tf` (or `deploy/terraform/aws-readonly-role/main.tf`):

```bash
cd infrastructure/terraform
terraform init
terraform apply \
  -var="trusted_principal_arn=arn:aws:iam::123456789012:role/SecOpsWorkstation" \
  -var="external_id=replace-with-unique-random-external-id"
```

Then set `CLOUDSENTINEL_AWS_CONNECTOR_ENABLED=true`, restart the backend, open **Data Sources** as `Administrator`, click **1. Verify Caller Identity (STS)**, acknowledge the read-only permission list, and click **2. Run Read-Only Collection**.
