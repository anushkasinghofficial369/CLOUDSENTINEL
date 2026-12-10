"""Event normalization engine and OCSF v1.1.0 mapping layer."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from app.core.security import redact_sensitive_data

OCSF_SCHEMA_VERSION = "1.1.0"
NORMALIZATION_VERSION = "1.1.0-ocsf-1.1.0"

SUPPORTED_OCSF_CLASS_UIDS: dict[int, tuple[str, int, str]] = {
    3001: ("Account Change", 3, "Identity & Access Management"),
    3002: ("Authentication", 3, "Identity & Access Management"),
    3005: ("User Access Management", 3, "Identity & Access Management"),
    6003: ("API Activity", 6, "Application Activity"),
}

AUTH_EVENTS = {
    "ConsoleLogin",
    "CheckMfa",
    "AssumeRole",
    "AssumeRoleWithSAML",
    "AssumeRoleWithWebIdentity",
    "GetSessionToken",
    "GetFederationToken",
}

ACCOUNT_CHANGE_EVENTS = {
    "CreateUser",
    "DeleteUser",
    "UpdateUser",
    "CreateAccessKey",
    "DeleteAccessKey",
    "UpdateAccessKey",
    "CreateLoginProfile",
    "UpdateLoginProfile",
    "DeleteLoginProfile",
    "EnableMFADevice",
    "DeactivateMFADevice",
}

ACCESS_MGMT_EVENTS = {
    "AttachUserPolicy",
    "AttachRolePolicy",
    "AttachGroupPolicy",
    "DetachUserPolicy",
    "DetachRolePolicy",
    "DetachGroupPolicy",
    "PutUserPolicy",
    "PutRolePolicy",
    "PutGroupPolicy",
    "DeleteUserPolicy",
    "DeleteRolePolicy",
    "CreatePolicy",
    "CreatePolicyVersion",
    "SetDefaultPolicyVersion",
    "UpdateAssumeRolePolicy",
    "AddUserToGroup",
    "RemoveUserFromGroup",
}


class NormalizationError(ValueError):
    """Raised when an input record cannot be safely normalized."""


@dataclass(slots=True)
class NormalizedEventData:
    provider_event_id: str
    event_fingerprint: str
    provider: str
    account_id: str
    region: str
    event_time: datetime
    event_source: str
    event_name: str
    event_category: str
    outcome: str
    error_code: str
    source_ip: str
    user_agent: str
    identity_type: str
    principal_id: str
    identity_arn: str
    identity_name: str
    access_key_id_masked: str
    mfa_authenticated: str
    read_only: bool | None
    management_event: bool
    request_parameters: dict[str, Any]
    response_elements: dict[str, Any]
    affected_resources: list[str]
    ocsf_class_uid: int
    ocsf_class_name: str
    ocsf_payload: dict[str, Any]
    sanitized_raw: dict[str, Any]
    normalization_version: str
    source_metadata: dict[str, Any]


def mask_access_key(access_key_id: str | None) -> str:
    if not access_key_id or not isinstance(access_key_id, str):
        return ""
    cleaned = access_key_id.strip()
    if len(cleaned) <= 8:
        return "****"
    return f"{cleaned[:4]}...{cleaned[-4:]}"


def parse_timestamp(raw_ts: Any) -> datetime:
    if isinstance(raw_ts, (int, float)):
        # OCSF epoch milliseconds or seconds
        ts = float(raw_ts)
        if ts > 1e11:
            ts = ts / 1000.0
        return datetime.fromtimestamp(ts, tz=UTC)
    if not isinstance(raw_ts, str) or not raw_ts.strip():
        raise NormalizationError("Missing or empty event timestamp.")
    cleaned = raw_ts.strip().replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(cleaned)
    except ValueError as exc:
        raise NormalizationError(f"Invalid ISO-8601 timestamp: {raw_ts!r}") from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def classify_cloudtrail_to_ocsf(event_name: str) -> tuple[int, str, int, str, bool]:
    """Return (class_uid, class_name, category_uid, category_name, is_explicit_mapping)."""
    if event_name in AUTH_EVENTS:
        return 3002, "Authentication", 3, "Identity & Access Management", True
    if event_name in ACCOUNT_CHANGE_EVENTS:
        return 3001, "Account Change", 3, "Identity & Access Management", True
    if event_name in ACCESS_MGMT_EVENTS:
        return 3005, "User Access Management", 3, "Identity & Access Management", True
    return 6003, "API Activity", 6, "Application Activity", False


def _extract_mfa_status(raw: dict[str, Any], identity: dict[str, Any]) -> str:
    add_data = raw.get("additionalEventData")
    if isinstance(add_data, dict) and "MFAUsed" in add_data:
        val = str(add_data["MFAUsed"]).strip().lower()
        if val in ("yes", "true"):
            return "true"
        if val in ("no", "false"):
            return "false"

    session_ctx = identity.get("sessionContext")
    if isinstance(session_ctx, dict):
        for subkey in ("attributes", "sessionIssuer"):
            sub = session_ctx.get(subkey)
            if isinstance(sub, dict) and "mfaAuthenticated" in sub:
                val = str(sub["mfaAuthenticated"]).strip().lower()
                if val in ("true", "yes"):
                    return "true"
                if val in ("false", "no"):
                    return "false"
    return "unknown"


def _extract_affected_resources(
    raw: dict[str, Any], req_params: dict[str, Any], resp_elements: dict[str, Any]
) -> list[str]:
    resources: list[str] = []
    raw_res = raw.get("resources")
    if isinstance(raw_res, list):
        for item in raw_res:
            if isinstance(item, dict) and item.get("ARN"):
                resources.append(str(item["ARN"]))
            elif isinstance(item, str):
                resources.append(item)

    for candidate_key in (
        "roleArn",
        "policyArn",
        "resourceArn",
        "bucketName",
        "trailName",
        "name",
        "userName",
        "roleName",
        "groupName",
    ):
        val = req_params.get(candidate_key)
        if isinstance(val, str) and val.strip():
            if candidate_key == "bucketName" and not val.startswith("arn:"):
                resources.append(f"arn:aws:s3:::{val.strip()}")
            else:
                resources.append(val.strip())

    access_key_obj = resp_elements.get("accessKey")
    if isinstance(access_key_obj, dict) and access_key_obj.get("userName"):
        resources.append(f"iam:user/{access_key_obj['userName']}")

    deduped: list[str] = []
    seen: set[str] = set()
    for r in resources:
        if r not in seen:
            seen.add(r)
            deduped.append(r)
    return deduped[:25]


def _as_dict(val: Any) -> dict[str, Any]:
    return val if isinstance(val, dict) else {}


def _is_ocsf_event(raw: dict[str, Any]) -> bool:
    return "class_uid" in raw and ("metadata" in raw or "time" in raw)


def _normalize_ocsf_record(
    raw: dict[str, Any], source_name: str
) -> NormalizedEventData:
    metadata = _as_dict(raw.get("metadata"))
    ocsf_version = str(metadata.get("version") or OCSF_SCHEMA_VERSION)
    if not ocsf_version.startswith("1."):
        raise NormalizationError(
            f"Unsupported OCSF schema version {ocsf_version!r}; supported: 1.x (pinned 1.1.0)."
        )

    try:
        class_uid = int(raw["class_uid"])
    except (KeyError, TypeError, ValueError) as exc:
        raise NormalizationError("OCSF event requires integer class_uid.") from exc

    if class_uid not in SUPPORTED_OCSF_CLASS_UIDS:
        raise NormalizationError(
            f"Unsupported OCSF class_uid {class_uid}. Supported: {sorted(SUPPORTED_OCSF_CLASS_UIDS)}"
        )

    class_name, category_uid, category_name = SUPPORTED_OCSF_CLASS_UIDS[class_uid]
    event_time = parse_timestamp(raw.get("time") or raw.get("time_dt"))

    api_obj = _as_dict(raw.get("api"))
    operation = (
        api_obj.get("operation")
        or raw.get("activity_name")
        or raw.get("type_name")
    )
    if not operation or not isinstance(operation, str):
        raise NormalizationError("OCSF event requires api.operation or activity_name.")

    cloud_obj = _as_dict(raw.get("cloud"))
    account_obj = _as_dict(cloud_obj.get("account"))
    actor_obj = _as_dict(raw.get("actor"))
    user_obj = _as_dict(actor_obj.get("user"))
    idp_obj = _as_dict(actor_obj.get("idp"))
    src_ep = _as_dict(raw.get("src_endpoint"))
    http_req = _as_dict(raw.get("http_request"))

    status_str = str(raw.get("status") or "").lower()
    status_id = raw.get("status_id")
    if status_id == 2 or status_str in ("failure", "failed", "denied", "error"):
        outcome = "failure"
    elif status_id == 1 or status_str in ("success", "succeeded", "ok"):
        outcome = "success"
    else:
        outcome = "success"

    sanitized_raw = redact_sensitive_data(raw)
    canonical_bytes = json.dumps(sanitized_raw, sort_keys=True, separators=(",", ":")).encode(
        "utf-8"
    )
    fingerprint = hashlib.sha256(canonical_bytes).hexdigest()
    provider_uid = str(metadata.get("uid") or raw.get("uid") or fingerprint[:36])

    service_obj = _as_dict(api_obj.get("service"))
    event_source = str(
        service_obj.get("name") or cloud_obj.get("provider") or "ocsf.imported"
    )
    principal = str(
        user_obj.get("uid")
        or user_obj.get("name")
        or user_obj.get("credential_uid")
        or "unknown"
    )
    identity_arn = str(user_obj.get("uid_alt") or user_obj.get("uid") or "")
    identity_type = str(user_obj.get("type") or "IAMUser")
    is_mfa = actor_obj.get("is_mfa")
    if isinstance(is_mfa, bool):
        mfa_str = "true" if is_mfa else "false"
    else:
        mfa_str = "unknown"

    api_req = _as_dict(api_obj.get("request"))
    api_resp = _as_dict(api_obj.get("response"))
    req_data = api_req.get("data")
    resp_data = api_resp.get("data")
    req_params = redact_sensitive_data(req_data) if isinstance(req_data, dict) else {}
    resp_elements = redact_sensitive_data(resp_data) if isinstance(resp_data, dict) else {}

    resources_list: list[str] = []
    if isinstance(raw.get("resources"), list):
        for r in raw["resources"]:
            if isinstance(r, dict) and r.get("uid"):
                resources_list.append(str(r["uid"]))

    ocsf_payload = {
        "schema_version": OCSF_SCHEMA_VERSION,
        "class_uid": class_uid,
        "class_name": class_name,
        "category_uid": category_uid,
        "category_name": category_name,
        "time": int(event_time.timestamp() * 1000),
        "status": "Failure" if outcome == "failure" else "Success",
        "status_id": 2 if outcome == "failure" else 1,
        "api": {"operation": operation, "service": {"name": event_source}},
        "actor": {
            "user": {"uid": principal, "type": identity_type, "name": str(user_obj.get("name") or "")},
            "idp": idp_obj,
        },
        "cloud": {
            "provider": str(cloud_obj.get("provider") or "aws"),
            "region": str(cloud_obj.get("region") or ""),
            "account": {"uid": str(account_obj.get("uid") or "")},
        },
        "src_endpoint": {"ip": str(src_ep.get("ip") or "")},
    }

    return NormalizedEventData(
        provider_event_id=provider_uid[:128],
        event_fingerprint=fingerprint,
        provider=str(cloud_obj.get("provider") or "aws").lower()[:32],
        account_id=str(account_obj.get("uid") or "")[:32],
        region=str(cloud_obj.get("region") or "")[:48],
        event_time=event_time,
        event_source=event_source[:128],
        event_name=operation[:128],
        event_category=category_name.lower()[:64],
        outcome=outcome,
        error_code=str(api_resp.get("error") or "")[:128],
        source_ip=str(src_ep.get("ip") or "")[:64],
        user_agent=str(http_req.get("user_agent") or "")[:255],
        identity_type=identity_type[:64],
        principal_id=principal[:180],
        identity_arn=identity_arn[:255],
        identity_name=str(user_obj.get("name") or "")[:128],
        access_key_id_masked=mask_access_key(str(user_obj.get("credential_uid") or "")),
        mfa_authenticated=mfa_str,
        read_only=None,
        management_event=True,
        request_parameters=req_params,
        response_elements=resp_elements,
        affected_resources=resources_list[:25],
        ocsf_class_uid=class_uid,
        ocsf_class_name=class_name,
        ocsf_payload=ocsf_payload,
        sanitized_raw=sanitized_raw,
        normalization_version=NORMALIZATION_VERSION,
        source_metadata={
            "input_format": "ocsf",
            "ocsf_input_version": ocsf_version,
            "source_name": source_name,
            "explicit_ocsf_mapping": True,
        },
    )


def normalize_event(raw: Any, source_name: str = "manual_upload") -> NormalizedEventData:
    """Normalize a CloudTrail or OCSF v1.1.0 record into Canonical Event Model."""
    if not isinstance(raw, dict):
        raise NormalizationError("Event record must be a JSON object.")
    if raw.get("_malformed_jsonl"):
        raise NormalizationError(
            f"Malformed JSONL line {raw.get('line', '?')}: {raw.get('reason', 'invalid JSON')}"
        )

    if _is_ocsf_event(raw):
        return _normalize_ocsf_record(raw, source_name=source_name)

    event_name = raw.get("eventName")
    event_time_raw = raw.get("eventTime")
    if not event_name or not isinstance(event_name, str):
        raise NormalizationError("CloudTrail event requires string 'eventName'.")
    if not event_time_raw:
        raise NormalizationError("CloudTrail event requires 'eventTime'.")

    event_time = parse_timestamp(event_time_raw)
    identity = _as_dict(raw.get("userIdentity"))

    identity_type = str(identity.get("type") or "unknown")
    identity_arn = str(identity.get("arn") or "")
    identity_name = str(identity.get("userName") or "")
    sess_ctx = _as_dict(identity.get("sessionContext"))
    if not identity_name and sess_ctx:
        issuer = _as_dict(sess_ctx.get("sessionIssuer"))
        if issuer.get("userName"):
            identity_name = str(issuer["userName"])

    principal_id = str(
        identity_name
        or identity.get("principalId")
        or identity_arn
        or (
            "root"
            if identity_type.lower() == "root"
            else "unknown"
        )
    )
    if identity_type == "Root" and principal_id == "unknown":
        principal_id = "root"

    error_code = str(raw.get("errorCode") or "")
    resp_elements_raw = _as_dict(raw.get("responseElements"))
    console_login_result = str(resp_elements_raw.get("ConsoleLogin") or "").lower()
    if error_code or console_login_result == "failure":
        outcome = "failure"
    else:
        outcome = "success"

    req_params_raw = _as_dict(raw.get("requestParameters"))
    sanitized_req = redact_sensitive_data(req_params_raw)
    sanitized_resp = redact_sensitive_data(resp_elements_raw)
    sanitized_raw = redact_sensitive_data(raw)

    canonical_for_hash = {
        "eventID": raw.get("eventID"),
        "eventTime": event_time.isoformat(),
        "eventSource": raw.get("eventSource"),
        "eventName": event_name,
        "account": raw.get("recipientAccountId"),
        "principal": principal_id,
        "ip": raw.get("sourceIPAddress"),
        "req": sanitized_req,
    }
    fingerprint = hashlib.sha256(
        json.dumps(canonical_for_hash, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    provider_event_id = str(raw.get("eventID") or fingerprint[:36])

    mfa_status = _extract_mfa_status(raw, identity)
    affected_resources = _extract_affected_resources(raw, sanitized_req, sanitized_resp)

    read_only_raw = raw.get("readOnly")
    read_only: bool | None = None
    if isinstance(read_only_raw, bool):
        read_only = read_only_raw
    elif isinstance(read_only_raw, str):
        if read_only_raw.lower() == "true":
            read_only = True
        elif read_only_raw.lower() == "false":
            read_only = False

    mgmt_raw = raw.get("managementEvent")
    management_event = True if mgmt_raw is None else bool(mgmt_raw)

    class_uid, class_name, category_uid, category_name, explicit_map = (
        classify_cloudtrail_to_ocsf(event_name)
    )
    event_source = str(raw.get("eventSource") or "aws.unknown")
    account_id = str(raw.get("recipientAccountId") or identity.get("accountId") or "")
    region = str(raw.get("awsRegion") or "")
    source_ip = str(raw.get("sourceIPAddress") or "")
    user_agent = str(raw.get("userAgent") or "")
    masked_key = mask_access_key(identity.get("accessKeyId"))

    ocsf_payload = {
        "schema_version": OCSF_SCHEMA_VERSION,
        "class_uid": class_uid,
        "class_name": class_name,
        "category_uid": category_uid,
        "category_name": category_name,
        "time": int(event_time.timestamp() * 1000),
        "status": "Failure" if outcome == "failure" else "Success",
        "status_id": 2 if outcome == "failure" else 1,
        "metadata": {
            "version": OCSF_SCHEMA_VERSION,
            "product": {"name": "AWS CloudTrail", "vendor_name": "AWS"},
            "uid": provider_event_id,
        },
        "cloud": {
            "provider": "AWS",
            "account": {"uid": account_id},
            "region": region,
        },
        "api": {
            "operation": event_name,
            "service": {"name": event_source},
            "request": {"data": sanitized_req},
            "response": {"data": sanitized_resp, "error": error_code},
        },
        "actor": {
            "user": {
                "uid": principal_id,
                "uid_alt": identity_arn,
                "name": identity_name,
                "type": identity_type,
                "credential_uid": masked_key,
            },
            "is_mfa": True if mfa_status == "true" else (False if mfa_status == "false" else None),
        },
        "src_endpoint": {"ip": source_ip},
        "http_request": {"user_agent": user_agent},
    }

    return NormalizedEventData(
        provider_event_id=provider_event_id[:128],
        event_fingerprint=fingerprint,
        provider="aws",
        account_id=account_id[:32],
        region=region[:48],
        event_time=event_time,
        event_source=event_source[:128],
        event_name=event_name[:128],
        event_category=str(raw.get("eventCategory") or "Management").lower()[:64],
        outcome=outcome,
        error_code=error_code[:128],
        source_ip=source_ip[:64],
        user_agent=user_agent[:255],
        identity_type=identity_type[:64],
        principal_id=principal_id[:180],
        identity_arn=identity_arn[:255],
        identity_name=identity_name[:128],
        access_key_id_masked=masked_key[:32],
        mfa_authenticated=mfa_status,
        read_only=read_only,
        management_event=management_event,
        request_parameters=sanitized_req,
        response_elements=sanitized_resp,
        affected_resources=affected_resources,
        ocsf_class_uid=class_uid,
        ocsf_class_name=class_name,
        ocsf_payload=ocsf_payload,
        sanitized_raw=sanitized_raw,
        normalization_version=NORMALIZATION_VERSION,
        source_metadata={
            "input_format": "cloudtrail",
            "event_version": str(raw.get("eventVersion") or "unknown"),
            "source_name": source_name,
            "explicit_ocsf_mapping": explicit_map,
            "ocsf_mapping_note": (
                "Explicitly mapped to OCSF IAM class"
                if explicit_map
                else "Mapped to fallback OCSF 6003 API Activity class"
            ),
        },
    )
