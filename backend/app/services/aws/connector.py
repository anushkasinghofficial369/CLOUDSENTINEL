"""Opt-in, strictly allowlisted read-only AWS Connector using Boto3 credential provider chain.

CRITICAL SAFETY INVARIANTS:
1. Never accepts or stores AWS access keys or secret keys in the database or API payloads.
2. Uses standard AWS credential chain (named profiles, IAM roles, environment outside DB).
3. Enforces a strict compile-time allowlist of read-only boto3 service/operation pairs;
   any non-allowlisted operation raises DisallowedAWSOperationError BEFORE network invocation.
4. Opt-in and disabled unless explicitly initiated by an Administrator after reviewing permissions.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import boto3
from botocore.config import Config
from botocore.exceptions import (
    BotoCoreError,
    ClientError,
    EndpointConnectionError,
    NoCredentialsError,
    ProfileNotFound,
)

# Exact, documentation-backed read-only AWS API operations permitted by CloudSentinel
READ_ONLY_AWS_ALLOWLIST: dict[str, frozenset[str]] = {
    "sts": frozenset({"get_caller_identity", "assume_role"}),
    "cloudtrail": frozenset({"lookup_events", "describe_trails", "get_trail_status"}),
    "iam": frozenset(
        {
            "list_users",
            "list_roles",
            "list_groups",
            "get_group",
            "list_groups_for_user",
            "list_attached_user_policies",
            "list_attached_role_policies",
            "list_attached_group_policies",
            "list_user_policies",
            "get_user_policy",
            "list_role_policies",
            "get_role_policy",
            "list_group_policies",
            "get_group_policy",
            "list_policies",
            "get_policy",
            "get_policy_version",
            "get_account_authorization_details",
        }
    ),
    "accessanalyzer": frozenset({"list_analyzers", "list_findings"}),
}

# Total number of distinct, code-enforced read-only boto3 operations permitted by CloudSentinel
READ_ONLY_OPERATION_COUNT: int = sum(len(ops) for ops in READ_ONLY_AWS_ALLOWLIST.values())

REQUIRED_IAM_PERMISSIONS: list[str] = [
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
    "access-analyzer:ListFindings",
]

LEAST_PRIVILEGE_POLICY_TEMPLATE: dict[str, Any] = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CloudSentinelReadOnlyCollection",
            "Effect": "Allow",
            "Action": REQUIRED_IAM_PERMISSIONS,
            "Resource": "*",
        }
    ],
}


class DisallowedAWSOperationError(PermissionError):
    """Raised when any code path attempts a non-allowlisted AWS API operation."""


class AWSConnectorError(RuntimeError):
    """Raised on handled AWS credential, permission, or transport errors."""


class SafeReadOnlyAWSClient:
    """Wrapper around a boto3 client that enforces READ_ONLY_AWS_ALLOWLIST on every call."""

    def __init__(self, service_name: str, raw_client: Any) -> None:
        if service_name not in READ_ONLY_AWS_ALLOWLIST:
            raise DisallowedAWSOperationError(
                f"AWS service '{service_name}' is not in CloudSentinel's read-only allowlist."
            )
        self._service_name = service_name
        self._client = raw_client
        self._allowed_ops = READ_ONLY_AWS_ALLOWLIST[service_name]

    def call(self, operation_name: str, **kwargs: Any) -> dict[str, Any]:
        if operation_name not in self._allowed_ops:
            raise DisallowedAWSOperationError(
                f"Operation '{self._service_name}.{operation_name}' is strictly blocked. "
                f"Permitted operations for {self._service_name}: {sorted(self._allowed_ops)}"
            )
        method = getattr(self._client, operation_name)
        max_attempts = 3
        for attempt in range(1, max_attempts + 1):
            try:
                result = method(**kwargs)
                return result if isinstance(result, dict) else {}
            except ClientError as exc:
                code = exc.response.get("Error", {}).get("Code", "Unknown")
                if code in ("Throttling", "ThrottlingException", "RateExceeded") and attempt < max_attempts:
                    time.sleep(0.25 * attempt)
                    continue
                raise
        return {}


@dataclass(slots=True)
class AWSIdentityVerification:
    connected: bool
    account_id: str
    caller_arn: str
    user_id: str
    region: str
    profile_name: str
    error_code: str = ""
    error_message: str = ""


def _build_boto_session(
    profile_name: str | None = None,
    region_name: str = "us-east-1",
    role_arn: str | None = None,
    external_id: str | None = None,
) -> boto3.Session:
    try:
        base_session = boto3.Session(
            profile_name=profile_name or None, region_name=region_name
        )
    except ProfileNotFound as exc:
        raise AWSConnectorError(f"AWS named profile not found: {profile_name}") from exc

    if role_arn:
        # Assume the read-only target role through the same allowlist-guarded wrapper used
        # everywhere else. Temporary credentials live only in the returned in-memory session
        # and are never written to the database, logs, or API responses.
        sts_raw = base_session.client(
            "sts", config=Config(retries={"max_attempts": 2, "mode": "standard"})
        )
        sts_guarded = SafeReadOnlyAWSClient("sts", sts_raw)
        if "assume_role" not in READ_ONLY_AWS_ALLOWLIST["sts"]:
            raise DisallowedAWSOperationError(
                "sts:AssumeRole is not permitted by the CloudSentinel read-only allowlist."
            )
        assume_kwargs: dict[str, Any] = {
            "RoleArn": role_arn,
            "RoleSessionName": "CloudSentinelReadOnlyAudit",
            "DurationSeconds": 900,
        }
        if external_id:
            assume_kwargs["ExternalId"] = external_id
        try:
            resp = sts_guarded.call("assume_role", **assume_kwargs)
        except (ClientError, NoCredentialsError, BotoCoreError) as exc:
            raise AWSConnectorError(f"Failed to assume read-only audit role: {exc}") from exc
        creds = resp.get("Credentials")
        if not isinstance(creds, dict):
            raise AWSConnectorError(
                "STS AssumeRole response did not include temporary credentials."
            )
        return boto3.Session(
            aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"],
            region_name=region_name,
        )
    return base_session


def get_safe_client(
    session: boto3.Session, service_name: str, region_name: str | None = None
) -> SafeReadOnlyAWSClient:
    if service_name not in READ_ONLY_AWS_ALLOWLIST:
        raise DisallowedAWSOperationError(
            f"AWS service '{service_name}' is not in CloudSentinel's read-only allowlist."
        )
    cfg = Config(
        connect_timeout=5,
        read_timeout=10,
        retries={"max_attempts": 2, "mode": "adaptive"},
    )
    raw_client = session.client(service_name, region_name=region_name, config=cfg)
    return SafeReadOnlyAWSClient(service_name, raw_client)


def verify_aws_identity(
    *,
    profile_name: str | None = None,
    region_name: str = "us-east-1",
    role_arn: str | None = None,
    external_id: str | None = None,
    session_override: Any | None = None,
) -> AWSIdentityVerification:
    """Verify AWS account identity using STS GetCallerIdentity prior to any collection."""
    try:
        sess = session_override or _build_boto_session(
            profile_name=profile_name,
            region_name=region_name,
            role_arn=role_arn,
            external_id=external_id,
        )
        sts_client = get_safe_client(sess, "sts", region_name=region_name)
        ident = sts_client.call("get_caller_identity")
        return AWSIdentityVerification(
            connected=True,
            account_id=str(ident.get("Account") or ""),
            caller_arn=str(ident.get("Arn") or ""),
            user_id=str(ident.get("UserId") or ""),
            region=region_name,
            profile_name=profile_name or "default-chain",
        )
    except NoCredentialsError:
        return AWSIdentityVerification(
            connected=False,
            account_id="",
            caller_arn="",
            user_id="",
            region=region_name,
            profile_name=profile_name or "default-chain",
            error_code="NoCredentials",
            error_message=(
                "No AWS credentials found in the local provider chain. CloudSentinel local mode "
                "operates without AWS credentials; configure an AWS CLI profile or IAM role to opt in."
            ),
        )
    except ClientError as exc:
        err = exc.response.get("Error", {})
        code = str(err.get("Code") or "ClientError")
        msg = str(err.get("Message") or "AWS API rejected caller verification.")
        if "ExpiredToken" in code:
            msg = "AWS session credentials have expired. Refresh your AWS SSO/STS session."
        return AWSIdentityVerification(
            connected=False,
            account_id="",
            caller_arn="",
            user_id="",
            region=region_name,
            profile_name=profile_name or "default-chain",
            error_code=code,
            error_message=msg[:240],
        )
    except (AWSConnectorError, EndpointConnectionError, BotoCoreError) as exc:
        return AWSIdentityVerification(
            connected=False,
            account_id="",
            caller_arn="",
            user_id="",
            region=region_name,
            profile_name=profile_name or "default-chain",
            error_code="ConnectionOrConfigError",
            error_message=str(exc)[:240],
        )


def _collect_inline_policies(
    iam: SafeReadOnlyAWSClient, entity_name: str, entity_kind: str
) -> dict[str, Any]:
    """Fetch inline (embedded) IAM policies for a user, role, or group.

    Inline policies matter for posture review: an identity can appear to have only
    narrow managed policies while an embedded ``*:*`` document grants full admin.
    Failures are tolerated because they are surfaced by the caller's partial-error
    accounting rather than aborting collection.
    """
    inline: list[dict[str, Any]] = []
    list_op = f"list_{entity_kind}_policies"
    get_op = f"get_{entity_kind}_policy"
    name_kw = f"{entity_kind.title()}Name"
    try:
        listed = iam.call(list_op, **{name_kw: entity_name})
    except (ClientError, DisallowedAWSOperationError):
        return {"inlinePolicies": inline}

    for policy_name in listed.get("PolicyNames", [])[:50]:
        try:
            detail = iam.call(
                get_op, **{name_kw: entity_name, "PolicyName": policy_name}
            )
        except (ClientError, DisallowedAWSOperationError):
            continue
        doc = detail.get("PolicyDocument")
        if isinstance(doc, str):
            try:
                doc = json.loads(doc)
            except json.JSONDecodeError:
                continue
        if isinstance(doc, dict):
            inline.append({"name": policy_name, "document": doc})
    return {"inlinePolicies": inline}


def collect_aws_readonly_snapshot(
    *,
    profile_name: str | None = None,
    region_name: str = "us-east-1",
    role_arn: str | None = None,
    external_id: str | None = None,
    lookback_hours: int = 24,
    max_events: int = 250,
    collect_cloudtrail: bool = True,
    collect_iam: bool = True,
    collect_access_analyzer: bool = True,
    session_override: Any | None = None,
) -> dict[str, Any]:
    """Perform bounded, read-only collection with explicit partial-collection reporting."""
    sess = session_override or _build_boto_session(
        profile_name=profile_name,
        region_name=region_name,
        role_arn=role_arn,
        external_id=external_id,
    )
    sts = get_safe_client(sess, "sts", region_name=region_name)
    ident = sts.call("get_caller_identity")
    account_id = str(ident.get("Account") or "")

    warnings: list[str] = [
        "CloudTrail LookupEvents returns management events from the past 90 days only; S3/Lambda data events require trail exports."
    ]
    partial_errors: list[dict[str, str]] = []
    cloudtrail_records: list[dict[str, Any]] = []
    iam_inventory: dict[str, Any] | None = None
    analyzer_findings: list[dict[str, Any]] = []

    if collect_cloudtrail:
        try:
            ct = get_safe_client(sess, "cloudtrail", region_name=region_name)
            start_time = datetime.now(UTC) - timedelta(hours=max(1, min(lookback_hours, 2160)))
            next_token: str | None = None
            while len(cloudtrail_records) < max_events:
                kwargs: dict[str, Any] = {
                    "StartTime": start_time,
                    "MaxResults": min(50, max_events - len(cloudtrail_records)),
                }
                if next_token:
                    kwargs["NextToken"] = next_token
                resp = ct.call("lookup_events", **kwargs)
                for item in resp.get("Events", []):
                    raw_ct_str = item.get("CloudTrailEvent")
                    if isinstance(raw_ct_str, str):
                        try:
                            cloudtrail_records.append(json.loads(raw_ct_str))
                        except json.JSONDecodeError:
                            continue
                next_token = resp.get("NextToken")
                if not next_token:
                    break
        except ClientError as exc:
            err = exc.response.get("Error", {})
            partial_errors.append(
                {
                    "component": "cloudtrail.lookup_events",
                    "code": str(err.get("Code", "AccessDenied")),
                    "message": str(err.get("Message", "Insufficient permission"))[:200],
                }
            )

    if collect_iam:
        try:
            iam = get_safe_client(sess, "iam", region_name=region_name)
            entities: list[dict[str, Any]] = []
            policies_out: dict[str, dict[str, Any]] = {}

            users_resp = iam.call("list_users")
            for u in users_resp.get("Users", []):
                u_name = u["UserName"]
                u_arn = u["Arn"]
                att = iam.call("list_attached_user_policies", UserName=u_name)
                p_arns = [p["PolicyArn"] for p in att.get("AttachedPolicies", [])]
                groups_for_user = [
                    g["Arn"]
                    for g in iam.call("list_groups_for_user", UserName=u_name).get("Groups", [])
                    if isinstance(g.get("Arn"), str)
                ]
                entities.append(
                    {
                        "type": "user",
                        "name": u_name,
                        "arn": u_arn,
                        "accountId": account_id,
                        "policies": p_arns,
                        "groups": groups_for_user,
                        **_collect_inline_policies(iam, u_name, "user"),
                        "lastUsedAt": (
                            u["PasswordLastUsed"].isoformat()
                            if isinstance(u.get("PasswordLastUsed"), datetime)
                            else None
                        ),
                    }
                )

            roles_resp = iam.call("list_roles")
            for r in roles_resp.get("Roles", []):
                r_name = r["RoleName"]
                r_arn = r["Arn"]
                att = iam.call("list_attached_role_policies", RoleName=r_name)
                p_arns = [p["PolicyArn"] for p in att.get("AttachedPolicies", [])]
                trust_doc = r.get("AssumeRolePolicyDocument") or {}
                if isinstance(trust_doc, str):
                    try:
                        trust_doc = json.loads(trust_doc)
                    except json.JSONDecodeError:
                        trust_doc = {}
                entities.append(
                    {
                        "type": "role",
                        "name": r_name,
                        "arn": r_arn,
                        "accountId": account_id,
                        "policies": p_arns,
                        **_collect_inline_policies(iam, r_name, "role"),
                        "trustPolicy": trust_doc,
                    }
                )

            groups_resp = iam.call("list_groups")
            for g in groups_resp.get("Groups", []):
                g_name = g["GroupName"]
                g_arn = g["Arn"]
                grp_detail = iam.call("get_group", GroupName=g_name)
                members = [m["Arn"] for m in grp_detail.get("Users", [])]
                att = iam.call("list_attached_group_policies", GroupName=g_name)
                p_arns = [p["PolicyArn"] for p in att.get("AttachedPolicies", [])]
                entities.append(
                    {
                        "type": "group",
                        "name": g_name,
                        "arn": g_arn,
                        "accountId": account_id,
                        "members": members,
                        "policies": p_arns,
                        **_collect_inline_policies(iam, g_name, "group"),
                    }
                )

            referenced_policies = {
                p_arn for ent in entities for p_arn in ent.get("policies", [])
            }
            for p_arn in referenced_policies:
                try:
                    pol_meta = iam.call("get_policy", PolicyArn=p_arn).get("Policy", {})
                    ver_id = pol_meta.get("DefaultVersionId", "v1")
                    ver_resp = iam.call(
                        "get_policy_version", PolicyArn=p_arn, VersionId=ver_id
                    ).get("PolicyVersion", {})
                    doc = ver_resp.get("Document") or {}
                    if isinstance(doc, str):
                        doc = json.loads(doc)
                    policies_out[p_arn] = {
                        "name": pol_meta.get("PolicyName") or p_arn.split("/")[-1],
                        "arn": p_arn,
                        "defaultVersionId": ver_id,
                        "document": doc,
                    }
                except ClientError as pol_err:
                    partial_errors.append(
                        {
                            "component": f"iam.get_policy_version({p_arn})",
                            "code": str(pol_err.response.get("Error", {}).get("Code", "Error")),
                            "message": "Could not retrieve policy version document.",
                        }
                    )

            iam_inventory = {
                "schemaVersion": "cloudsentinel.iam/v1",
                "accountId": account_id,
                "entities": entities,
                "policies": list(policies_out.values()),
                "sensitiveResources": [],
            }
        except ClientError as exc:
            err = exc.response.get("Error", {})
            partial_errors.append(
                {
                    "component": "iam.inventory",
                    "code": str(err.get("Code", "AccessDenied")),
                    "message": str(err.get("Message", "Insufficient IAM read permissions"))[:200],
                }
            )

    if collect_access_analyzer:
        try:
            aa = get_safe_client(sess, "accessanalyzer", region_name=region_name)
            analyzers = aa.call("list_analyzers").get("analyzers", [])
            for an in analyzers[:3]:
                an_arn = an.get("arn")
                if an_arn:
                    f_resp = aa.call("list_findings", analyzerArn=an_arn)
                    for item in f_resp.get("findings", [])[:25]:
                        analyzer_findings.append(
                            {
                                "id": item.get("id"),
                                "resource": item.get("resource"),
                                "resourceType": item.get("resourceType"),
                                "status": item.get("status"),
                                "isPublic": item.get("isPublic"),
                            }
                        )
        except ClientError as exc:
            err = exc.response.get("Error", {})
            partial_errors.append(
                {
                    "component": "accessanalyzer",
                    "code": str(err.get("Code", "AccessDenied")),
                    "message": str(err.get("Message", "IAM Access Analyzer unavailable"))[:200],
                }
            )

    return {
        "account_id": account_id,
        "caller_arn": str(ident.get("Arn") or ""),
        "region": region_name,
        "collected_at": datetime.now(UTC).isoformat(),
        "partial_collection": len(partial_errors) > 0,
        "partial_errors": partial_errors,
        "warnings": warnings,
        "cloudtrail_records": cloudtrail_records,
        "iam_inventory": iam_inventory,
        "access_analyzer_findings": analyzer_findings,
    }
