"""Unit tests for configuration hardening, Argon2id, CSRF, normalization, OCSF, IAM, risk, and AWS allowlist."""

from __future__ import annotations

import pytest
from botocore.exceptions import ClientError, NoCredentialsError
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.logging import scrub_sensitive_processor
from app.core.security import (
    LoginRateLimiter,
    generate_csrf_token,
    generate_session_token,
    hash_password,
    redact_sensitive_data,
    verify_csrf_token,
    verify_password,
)
from app.services.aws.connector import (
    DisallowedAWSOperationError,
    SafeReadOnlyAWSClient,
    collect_aws_readonly_snapshot,
    verify_aws_identity,
)
from app.services.identity.evaluator import (
    evaluate_policy_access_to_resource,
    evaluate_policy_document,
    evaluate_trust_policy,
)
from app.services.ingestion.pipeline import (
    IngestionPayloadError,
    parse_raw_upload_bytes,
    sanitize_filename,
)
from app.services.normalization.normalizer import NormalizationError, normalize_event
from app.services.risk.scorer import evaluate_finding_risk


def test_production_config_rejects_insecure_secrets_and_sqlite() -> None:
    with pytest.raises(ValueError, match="CLOUDSENTINEL_SECRET_KEY"):
        Settings(
            environment="production",
            secret_key="changeme",
            cookie_secure=True,
            database_url="postgresql+psycopg://u:p@localhost/cs",
        )

    with pytest.raises(ValueError, match="CLOUDSENTINEL_COOKIE_SECURE"):
        Settings(
            environment="production",
            secret_key="a" * 40,
            cookie_secure=False,
            database_url="postgresql+psycopg://u:p@localhost/cs",
        )

    with pytest.raises(ValueError, match="PostgreSQL"):
        Settings(
            environment="production",
            secret_key="a" * 40,
            cookie_secure=True,
            database_url="sqlite:///local.db",
        )

    valid_prod = Settings(
        environment="production",
        secret_key="x" * 48,
        cookie_secure=True,
        database_url="postgresql+psycopg://u:p@localhost:5432/cloudsentinel",
        seed_demo_on_startup=False,
    )
    assert valid_prod.environment == "production"


def test_argon2id_hashing_and_csrf_verification() -> None:
    with pytest.raises(ValueError, match="at least 10"):
        hash_password("short")

    hashed = hash_password("StrongPassphrase#2026!")
    assert hashed.startswith("$argon2id$")
    assert verify_password("StrongPassphrase#2026!", hashed) is True
    assert verify_password("WrongPassphrase#2026!", hashed) is False

    raw_tok, tok_hash = generate_session_token()
    assert raw_tok != tok_hash
    csrf = generate_csrf_token(tok_hash, "secret-key-32-chars-000000000000")
    assert verify_csrf_token(csrf, csrf, tok_hash, "secret-key-32-chars-000000000000")
    assert not verify_csrf_token(csrf, "tampered", tok_hash, "secret-key-32-chars-000000000000")
    assert not verify_csrf_token(csrf, csrf, "other-session", "secret-key-32-chars-000000000000")


def test_login_rate_limiter_blocks_and_resets() -> None:
    limiter = LoginRateLimiter(max_attempts=3, window_seconds=120)
    for _ in range(3):
        allowed, _ = limiter.is_allowed("198.51.100.1:user@example.com")
        assert allowed is True
        limiter.record_failure("198.51.100.1:user@example.com")

    allowed_after, retry_after = limiter.is_allowed("198.51.100.1:user@example.com")
    assert allowed_after is False
    assert retry_after > 0

    limiter.reset("198.51.100.1:user@example.com")
    assert limiter.is_allowed("198.51.100.1:user@example.com")[0] is True


def test_redaction_and_log_scrubbing() -> None:
    dirty = {
        "user": "alice",
        "nested": {
            "secretAccessKey": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "SessionToken": "FwoGZXIvYXdzE...",
            "Authorization": "Bearer eyJhbGci...",
        },
    }
    cleaned = redact_sensitive_data(dirty)
    assert cleaned["nested"]["secretAccessKey"] == "[REDACTED]"
    assert cleaned["nested"]["SessionToken"] == "[REDACTED]"
    assert cleaned["nested"]["Authorization"] == "[REDACTED]"

    log_ev = scrub_sensitive_processor(
        None,
        "info",
        {"event": "login", "password": "secret-password", "user": "alice"},
    )
    assert log_ev["password"] == "[REDACTED]"
    assert log_ev["user"] == "alice"


def test_cloudtrail_and_ocsf_normalization() -> None:
    ct_raw = {
        "eventID": "ct-101",
        "eventTime": "2026-12-08T10:00:00Z",
        "eventSource": "iam.amazonaws.com",
        "eventName": "CreateAccessKey",
        "awsRegion": "us-east-1",
        "sourceIPAddress": "203.0.113.9",
        "recipientAccountId": "111122223333",
        "userIdentity": {
            "type": "IAMUser",
            "userName": "alice",
            "arn": "arn:aws:iam::111122223333:user/alice",
            "accessKeyId": "AKIAIOSFODNN7EXAMPLE",
        },
        "requestParameters": {"userName": "bob"},
        "responseElements": {
            "accessKey": {
                "userName": "bob",
                "secretAccessKey": "NEVER_PERSIST_THIS",
            }
        },
    }
    norm = normalize_event(ct_raw)
    assert norm.ocsf_class_uid == 3001
    assert norm.ocsf_class_name == "Account Change"
    assert norm.access_key_id_masked == "AKIA...MPLE"
    assert "NEVER_PERSIST_THIS" not in str(norm.sanitized_raw)
    assert "NEVER_PERSIST_THIS" not in str(norm.response_elements)

    ocsf_raw = {
        "class_uid": 3002,
        "time": 1796724000000,
        "status_id": 1,
        "metadata": {"version": "1.1.0", "uid": "ocsf-99"},
        "api": {"operation": "ConsoleLogin", "service": {"name": "signin.amazonaws.com"}},
        "actor": {"is_mfa": False, "user": {"uid": "charlie", "type": "IAMUser"}},
        "cloud": {"provider": "aws", "region": "us-west-2", "account": {"uid": "111122223333"}},
        "src_endpoint": {"ip": "198.51.100.5"},
    }
    norm_ocsf = normalize_event(ocsf_raw)
    assert norm_ocsf.event_name == "ConsoleLogin"
    assert norm_ocsf.mfa_authenticated == "false"
    assert norm_ocsf.principal_id == "charlie"

    with pytest.raises(NormalizationError, match="Unsupported OCSF class_uid"):
        normalize_event({"class_uid": 99999, "time": "2026-12-08T10:00:00Z"})

    with pytest.raises(NormalizationError, match="Unsupported OCSF schema version"):
        normalize_event(
            {
                "class_uid": 3002,
                "time": "2026-12-08T10:00:00Z",
                "metadata": {"version": "2.9.0"},
            }
        )


def test_upload_parser_path_traversal_and_binary_rejection() -> None:
    assert sanitize_filename("../../etc/passwd") == "passwd"
    with pytest.raises(IngestionPayloadError, match="Binary file rejected"):
        parse_raw_upload_bytes(b"\x89PNG\r\n\x1a\n\x00\x00", filename="evil.json")
    with pytest.raises(IngestionPayloadError, match="exceeds maximum"):
        parse_raw_upload_bytes(b'{"a": 1}', max_bytes=4)

    fmt, recs = parse_raw_upload_bytes(
        b'{"eventTime":"2026-12-08T00:00:00Z","eventName":"ListBuckets"}\n{bad_json}\n',
        filename="batch.jsonl",
    )
    assert fmt == "jsonl"
    assert len(recs) == 2
    assert recs[1]["_malformed_jsonl"] is True


def test_iam_policy_evaluator_deny_precedence_and_conditions() -> None:
    # Explicit unconditional Deny overrides Allow *
    doc_denied = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "*", "Resource": "*"},
            {"Effect": "Deny", "Action": "*", "Resource": "*"},
        ],
    }
    res_denied = evaluate_policy_document(doc_denied)
    assert res_denied.has_explicit_deny_all is True
    assert res_denied.is_high_risk is False
    assert res_denied.certainty == "blocked_by_deny"

    # Resource-specific Deny blocks sensitive bucket access even with s3:* Allow
    doc_bucket_deny = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:*", "Resource": "*"},
            {"Effect": "Deny", "Action": "*", "Resource": "arn:aws:s3:::vault/*"},
        ],
    }
    allows, cert, _, _, _ = evaluate_policy_access_to_resource(
        doc_bucket_deny, "arn:aws:s3:::vault/*"
    )
    assert allows is False
    assert cert == "blocked_by_deny"

    # NotAction + unsupported Condition operator -> marked partial
    doc_partial = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "NotAction": "iam:*",
                "Resource": "arn:aws:s3:::analytics/*",
                "Condition": {"CustomUnsupportedOp": {"custom:Key": "val"}},
            }
        ],
    }
    res_part = evaluate_policy_document(doc_partial)
    assert res_part.certainty == "partial"
    assert any("operator:CustomUnsupportedOp" in x for x in res_part.unsupported_elements)

    # Trust policy evaluation flags wildcard & cross-account without ExternalId
    trust = {
        "Statement": [
            {"Effect": "Allow", "Principal": "*", "Action": "sts:AssumeRole"},
            {
                "Effect": "Allow",
                "Principal": {"AWS": "arn:aws:iam::999999999999:root"},
                "Action": "sts:AssumeRole",
            },
        ]
    }
    trust_res = evaluate_trust_policy(trust, local_account_id="111122223333")
    assert trust_res[0]["risk"] == "critical"
    assert trust_res[1]["risk"] == "high"


def test_risk_scoring_is_explainable_and_distinct_from_severity() -> None:
    eval_low_ctx = evaluate_finding_risk(
        severity="Medium",
        confidence=0.70,
        identity_privilege_level="low",
        permission_breadth_score=0.1,
        sensitive_resource_count=0,
    )
    eval_crit_ctx = evaluate_finding_risk(
        severity="Critical",
        confidence=0.95,
        identity_privilege_level="critical",
        permission_breadth_score=1.0,
        sensitive_resource_count=2,
        high_risk_relationship_count=3,
        has_root_or_wildcard=True,
    )
    assert eval_crit_ctx.risk_score > eval_low_ctx.risk_score
    assert eval_crit_ctx.risk_level == "Critical"
    assert len(eval_crit_ctx.factors) == 6
    assert eval_crit_ctx.assumptions


def test_aws_connector_strictly_rejects_non_allowlisted_operations() -> None:
    class FakeRawClient:
        def get_caller_identity(self) -> dict[str, str]:
            return {"Account": "111122223333", "Arn": "arn:aws:iam::111122223333:role/Audit"}

        def create_access_key(self, **_kw: object) -> dict[str, str]:
            raise AssertionError("Mutating operation should never be reached!")

    safe_sts = SafeReadOnlyAWSClient("sts", FakeRawClient())
    assert safe_sts.call("get_caller_identity")["Account"] == "111122223333"

    with pytest.raises(DisallowedAWSOperationError, match="not in CloudSentinel"):
        SafeReadOnlyAWSClient("s3", FakeRawClient())

    safe_iam = SafeReadOnlyAWSClient("iam", FakeRawClient())
    with pytest.raises(DisallowedAWSOperationError, match="strictly blocked"):
        safe_iam.call("create_access_key", UserName="victim")
    with pytest.raises(DisallowedAWSOperationError, match="strictly blocked"):
        safe_iam.call("attach_role_policy")


def test_aws_connector_handles_missing_creds_and_partial_collection() -> None:
    class NoCredsSession:
        def client(self, *_a: object, **_kw: object) -> object:
            class Stub:
                def get_caller_identity(self) -> None:
                    raise NoCredentialsError()

            return Stub()

    ver = verify_aws_identity(session_override=NoCredsSession())
    assert ver.connected is False
    assert ver.error_code == "NoCredentials"

    class PartialSession:
        def client(self, service_name: str, **_kw: object) -> object:
            class Stub:
                def get_caller_identity(self) -> dict[str, str]:
                    return {"Account": "111122223333", "Arn": "arn:aws:iam::111122223333:role/RO"}

                def lookup_events(self, **_k: object) -> dict[str, list[dict[str, str]]]:
                    return {
                        "Events": [
                            {
                                "CloudTrailEvent": '{"eventID":"live-1","eventTime":"2026-12-08T00:00:00Z","eventName":"ListBuckets"}'
                            }
                        ]
                    }

                def list_users(self) -> None:
                    raise ClientError(
                        {"Error": {"Code": "AccessDenied", "Message": "Denied iam:ListUsers"}},
                        "ListUsers",
                    )

                def list_analyzers(self) -> dict[str, list[object]]:
                    return {"analyzers": []}

            return Stub()

    snap = collect_aws_readonly_snapshot(session_override=PartialSession())
    assert snap["account_id"] == "111122223333"
    assert snap["partial_collection"] is True
    assert len(snap["cloudtrail_records"]) == 1
    assert any(e["component"] == "iam.inventory" for e in snap["partial_errors"])


def test_aws_allowlist_covers_documented_read_only_surface() -> None:
    from app.services.aws.connector import (
        READ_ONLY_AWS_ALLOWLIST,
        READ_ONLY_OPERATION_COUNT,
        REQUIRED_IAM_PERMISSIONS,
    )

    assert READ_ONLY_OPERATION_COUNT == 25
    # Every permission advertised to operators must be a real, allowlisted boto3 call.
    for permission in REQUIRED_IAM_PERMISSIONS:
        service, action = permission.split(":", 1)
        snake = "".join(f"_{c.lower()}" if c.isupper() else c for c in action).lstrip("_")
        boto_service = service.replace("-", "")
        assert boto_service in READ_ONLY_AWS_ALLOWLIST, permission
        # boto3 normalizes `access-analyzer` to the `accessanalyzer` service name
        candidates = {snake, snake.replace("_", "")}
        assert candidates & READ_ONLY_AWS_ALLOWLIST[boto_service], permission


def test_aws_connector_collects_inline_policies_and_groups() -> None:
    class InlineSession:
        def client(self, service_name: str, **_kw: object) -> object:
            class Stub:
                def get_caller_identity(self) -> dict[str, str]:
                    return {"Account": "111122223333", "Arn": "arn:aws:iam::111122223333:role/RO"}

                def list_users(self) -> dict[str, list[dict[str, str]]]:
                    return {"Users": [{"UserName": "alice", "Arn": "arn:aws:iam::111122223333:user/alice"}]}

                def list_attached_user_policies(self, **_kw: object) -> dict[str, list[object]]:
                    return {"AttachedPolicies": []}

                def list_groups_for_user(self, **_kw: object) -> dict[str, list[dict[str, str]]]:
                    return {"Groups": [{"Arn": "arn:aws:iam::111122223333:group/Engineering"}]}

                def list_user_policies(self, **_kw: object) -> dict[str, list[str]]:
                    return {"PolicyNames": ["user-inline-admin"]}

                def get_user_policy(self, **_kw: object) -> dict[str, object]:
                    return {
                        "PolicyDocument": {
                            "Version": "2012-10-17",
                            "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
                        }
                    }

                def list_roles(self) -> dict[str, list[object]]:
                    return {"Roles": []}

                def list_groups(self) -> dict[str, list[object]]:
                    return {"Groups": []}

                def list_analyzers(self) -> dict[str, list[object]]:
                    return {"analyzers": []}

                def lookup_events(self, **_kw: object) -> dict[str, list[object]]:
                    return {"Events": []}

            return Stub()

    snapshot = collect_aws_readonly_snapshot(
        session_override=InlineSession(), collect_cloudtrail=False
    )
    inventory = snapshot["iam_inventory"]
    assert inventory is not None
    user = next(e for e in inventory["entities"] if e["arn"].endswith("user/alice"))
    assert user["groups"] == ["arn:aws:iam::111122223333:group/Engineering"]
    assert user["inlinePolicies"][0]["name"] == "user-inline-admin"
    assert user["inlinePolicies"][0]["document"]["Statement"][0]["Action"] == "*"
    assert snapshot["partial_collection"] is False


def test_demo_seed_is_idempotent_across_restarts(db_session: Session) -> None:
    from sqlalchemy import func, select

    from app.models.entities import CloudEvent
    from app.workers.seed import seed_development_demo

    seed_development_demo(db_session, load_sample_telemetry=True)
    first = db_session.scalar(select(func.count(CloudEvent.id)))
    seed_development_demo(db_session, load_sample_telemetry=True)
    second = db_session.scalar(select(func.count(CloudEvent.id)))
    assert first and first > 0
    assert first == second
