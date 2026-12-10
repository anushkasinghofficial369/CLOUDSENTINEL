terraform {
  required_version = ">= 1.6.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.80"
    }
  }
}

variable "trusted_principal_arn" {
  type        = string
  description = "ARN of the workstation or compute role authorized to assume the CloudSentinel read-only role."
}

variable "external_id" {
  type        = string
  description = "Mandatory STS ExternalId condition preventing confused-deputy role assumption."
}

data "aws_iam_policy_document" "assume_role_trust" {
  statement {
    sid     = "AllowScopedReadOnlyAssumeRole"
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "AWS"
      identifiers = [var.trusted_principal_arn]
    }

    condition {
      test     = "StringEquals"
      variable = "sts:ExternalId"
      values   = [var.external_id]
    }
  }
}

data "aws_iam_policy_document" "readonly_allowlist" {
  statement {
    sid    = "CloudSentinelStrictReadOnlyAllowlist"
    effect = "Allow"
    actions = [
      "sts:GetCallerIdentity",
      "cloudtrail:LookupEvents",
      "cloudtrail:DescribeTrails",
      "cloudtrail:GetTrailStatus",
      "iam:ListUsers",
      "iam:ListRoles",
      "iam:ListGroups",
      "iam:GetGroup",
      "iam:ListGroupsForUser",
      "iam:ListAttachedUserPolicies",
      "iam:ListAttachedRolePolicies",
      "iam:ListAttachedGroupPolicies",
      "iam:ListUserPolicies",
      "iam:GetUserPolicy",
      "iam:ListRolePolicies",
      "iam:GetRolePolicy",
      "iam:ListGroupPolicies",
      "iam:GetGroupPolicy",
      "iam:ListPolicies",
      "iam:GetPolicy",
      "iam:GetPolicyVersion",
      "iam:GetAccountAuthorizationDetails",
      "access-analyzer:ListAnalyzers",
      "access-analyzer:ListFindings"
    ]
    resources = ["*"]
  }
}

resource "aws_iam_role" "cloudsentinel_readonly" {
  name               = "CloudSentinelReadOnlyCollector"
  description        = "Least-privilege read-only IAM & CloudTrail collection role for CloudSentinel."
  assume_role_policy = data.aws_iam_policy_document.assume_role_trust.json
}

resource "aws_iam_role_policy" "cloudsentinel_readonly_inline" {
  name   = "CloudSentinelStrictReadOnlyPolicy"
  role   = aws_iam_role.cloudsentinel_readonly.id
  policy = data.aws_iam_policy_document.readonly_allowlist.json
}

output "role_arn" {
  value       = aws_iam_role.cloudsentinel_readonly.arn
  description = "Configure in ~/.aws/config profile for opt-in CloudSentinel collection."
}
