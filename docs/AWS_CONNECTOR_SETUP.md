# Opt-In Read-Only AWS Connector Guide

CloudSentinel runs **100% locally offline by default** (`CLOUDSENTINEL_AWS_CONNECTOR_OPT_IN=false`) using uploaded files or synthetic demonstration datasets.

## 1. Security Guarantees
1. **Zero Credential Persistence**: CloudSentinel never prompts for, accepts, logs, or stores `aws_access_key_id`, `aws_secret_access_key`, or `aws_session_token` in its database or browser storage.
2. **Standard Boto3 Credential Chain**: When opted in on a workstation or server, Boto3 resolves credentials from `~/.aws/config` named profiles, AWS SSO, or instance/container IAM roles.
3. **Code-Enforced Read-Only Allowlist**: Every AWS SDK call passes through `AWSReadOnlyConnector._assert_allowed(service, operation)` against a frozen allowlist of 20 read-only `sts`, `cloudtrail`, `iam`, and `accessanalyzer` operations. Any mutating operation raises `DisallowedAWSOperationError` before network I/O.

## 2. Provisioning the Least-Privilege IAM Role
Use the optional Terraform module in `deploy/terraform/aws-readonly-role/main.tf`:
```bash
cd deploy/terraform/aws-readonly-role
terraform init
terraform apply \
  -var="trusted_principal_arn=arn:aws:iam::123456789012:role/SecOpsWorkstation" \
  -var="external_id=replace-with-random-external-id"
```

## 3. Enabling Opt-In Verification
1. Set `CLOUDSENTINEL_AWS_CONNECTOR_OPT_IN=true` in `.env`.
2. Configure your local `~/.aws/config` profile assuming `CloudSentinelReadOnlyCollector`.
3. Sign in as a workspace `Administrator`, open **Data Sources**, review the 18+ read-only IAM permissions, and click **Verify Caller Identity (STS)**.
