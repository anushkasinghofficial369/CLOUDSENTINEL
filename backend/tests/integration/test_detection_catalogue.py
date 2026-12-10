"""Comprehensive positive, negative, boundary, and idempotency tests for all 10 detection rules."""

from __future__ import annotations

import json

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.entities import Finding, Workspace
from app.services.attack_graph.builder import import_and_analyze_iam_inventory
from app.services.detection.engine import run_workspace_detections
from app.services.ingestion.pipeline import ingest_bytes_synchronously


def _create_ws(db: Session, slug: str = "det-test") -> Workspace:
    ws = Workspace(slug=slug, name="Detection Test WS")
    db.add(ws)
    db.commit()
    db.refresh(ws)
    return ws


def test_all_ten_detections_positive_fixtures_and_idempotency(db_session: Session) -> None:
    ws = _create_ws(db_session, "positive-suite")

    # Import synthetic IAM posture with AdministratorAccess -> triggers CS-IAM-010
    inv = {
        "schemaVersion": "cloudsentinel.iam/v2",
        "accountId": "111122223333",
        "entities": [
            {
                "type": "user",
                "name": "bob",
                "arn": "arn:aws:iam::111122223333:user/bob",
                "policies": ["arn:aws:iam::aws:policy/AdministratorAccess"],
            },
            {
                "type": "role",
                "name": "ProdVaultRole",
                "arn": "arn:aws:iam::111122223333:role/ProdVaultRole",
                "policies": ["arn:aws:iam::aws:policy/AdministratorAccess"],
                "trustPolicy": {
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {"AWS": "arn:aws:iam::111122223333:root"},
                            "Action": "sts:AssumeRole",
                        }
                    ]
                },
            },
        ],
        "policies": [
            {
                "name": "AdministratorAccess",
                "arn": "arn:aws:iam::aws:policy/AdministratorAccess",
                "document": {
                    "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]
                },
            }
        ],
        "sensitiveResources": [
            {
                "type": "s3_bucket",
                "name": "prod-vault",
                "arn": "arn:aws:s3:::prod-vault/*",
            }
        ],
    }
    import_and_analyze_iam_inventory(db_session, ws.id, inv)

    events = [
        # CS-AUTH-001: 5 failed ConsoleLogins within 10 minutes (exact 600s boundary on 5th)
        *[
            {
                "eventID": f"fail-{i}",
                "eventTime": f"2026-12-08T10:{i * 2:02d}:00Z",
                "eventSource": "signin.amazonaws.com",
                "eventName": "ConsoleLogin",
                "sourceIPAddress": "198.51.100.25",
                "userIdentity": {"type": "IAMUser", "userName": "bob"},
                "errorCode": "Failed authentication",
            }
            for i in range(4)
        ],
        {
            "eventID": "fail-boundary-600s",
            "eventTime": "2026-12-08T10:10:00Z",  # Exactly +600s from 10:00:00Z
            "eventSource": "signin.amazonaws.com",
            "eventName": "ConsoleLogin",
            "sourceIPAddress": "198.51.100.25",
            "userIdentity": {"type": "IAMUser", "userName": "bob"},
            "errorCode": "Failed authentication",
        },
        # CS-AUTH-002: Explicit MFA == No
        {
            "eventID": "nomfa-1",
            "eventTime": "2026-12-08T10:11:00Z",
            "eventSource": "signin.amazonaws.com",
            "eventName": "ConsoleLogin",
            "sourceIPAddress": "198.51.100.25",
            "userIdentity": {"type": "IAMUser", "userName": "bob"},
            "additionalEventData": {"MFAUsed": "No"},
            "responseElements": {"ConsoleLogin": "Success"},
        },
        # CS-ROOT-001: Root account activity
        {
            "eventID": "root-1",
            "eventTime": "2026-12-08T10:12:00Z",
            "eventSource": "ec2.amazonaws.com",
            "eventName": "AuthorizeSecurityGroupIngress",
            "sourceIPAddress": "192.0.2.10",
            "userIdentity": {"type": "Root", "arn": "arn:aws:iam::111122223333:root"},
        },
        # CS-IAM-001: CreateAccessKey
        {
            "eventID": "key-1",
            "eventTime": "2026-12-08T10:13:00Z",
            "eventSource": "iam.amazonaws.com",
            "eventName": "CreateAccessKey",
            "userIdentity": {"type": "IAMUser", "userName": "bob"},
            "requestParameters": {"userName": "svc-account"},
        },
        # CS-IAM-002: AttachRolePolicy
        {
            "eventID": "priv-1",
            "eventTime": "2026-12-08T10:14:00Z",
            "eventSource": "iam.amazonaws.com",
            "eventName": "AttachRolePolicy",
            "userIdentity": {"type": "IAMUser", "userName": "bob"},
            "requestParameters": {
                "roleName": "ProdVaultRole",
                "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess",
            },
        },
        # CS-CT-001: StopLogging
        {
            "eventID": "ct-1",
            "eventTime": "2026-12-08T10:15:00Z",
            "eventSource": "cloudtrail.amazonaws.com",
            "eventName": "StopLogging",
            "userIdentity": {"type": "IAMUser", "userName": "bob"},
            "requestParameters": {"name": "org-trail"},
        },
        # CS-IAM-003: UpdateAssumeRolePolicy
        {
            "eventID": "trust-1",
            "eventTime": "2026-12-08T10:16:00Z",
            "eventSource": "iam.amazonaws.com",
            "eventName": "UpdateAssumeRolePolicy",
            "userIdentity": {"type": "IAMUser", "userName": "bob"},
            "requestParameters": {
                "roleName": "ProdVaultRole",
                "policyDocument": '{"Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRole"}]}',
            },
        },
        # CS-S3-001: DeleteBucketPublicAccessBlock
        {
            "eventID": "s3-1",
            "eventTime": "2026-12-08T10:17:00Z",
            "eventSource": "s3.amazonaws.com",
            "eventName": "DeleteBucketPublicAccessBlock",
            "userIdentity": {"type": "IAMUser", "userName": "bob"},
            "requestParameters": {"bucketName": "prod-vault"},
        },
        # CS-STS-001: Suspicious role assumption
        {
            "eventID": "sts-1",
            "eventTime": "2026-12-08T10:18:00Z",
            "eventSource": "sts.amazonaws.com",
            "eventName": "AssumeRole",
            "recipientAccountId": "111122223333",
            "userIdentity": {"type": "IAMUser", "userName": "bob"},
            "requestParameters": {
                "roleArn": "arn:aws:iam::111122223333:role/ProdVaultRole"
            },
        },
    ]

    payload = json.dumps({"Records": events}).encode("utf-8")
    job1 = ingest_bytes_synchronously(
        db_session,
        workspace_id=ws.id,
        user_id=None,
        raw_bytes=payload,
        filename="positive_suite.json",
    )
    assert job1.status == "Completed"
    assert job1.processed_records == len(events)

    triggered_rules = set(
        db_session.scalars(select(Finding.rule_id).where(Finding.workspace_id == ws.id))
    )
    expected_rules = {
        "CS-AUTH-001",
        "CS-AUTH-002",
        "CS-ROOT-001",
        "CS-IAM-001",
        "CS-IAM-002",
        "CS-CT-001",
        "CS-IAM-003",
        "CS-S3-001",
        "CS-STS-001",
        "CS-IAM-010",
    }
    assert expected_rules.issubset(triggered_rules)

    # Re-importing identical records must produce 0 new events and 0 duplicate findings
    count_before = len(
        list(db_session.scalars(select(Finding).where(Finding.workspace_id == ws.id)))
    )
    job2 = ingest_bytes_synchronously(
        db_session,
        workspace_id=ws.id,
        user_id=None,
        raw_bytes=payload,
        filename="positive_suite.json",
    )
    assert job2.processed_records == 0
    assert job2.duplicate_records == len(events)
    assert job2.findings_generated == 0
    count_after = len(
        list(db_session.scalars(select(Finding).where(Finding.workspace_id == ws.id)))
    )
    assert count_after == count_before


def test_negative_fixtures_missing_mfa_and_outside_window_do_not_false_positive(
    db_session: Session,
) -> None:
    ws = _create_ws(db_session, "negative-suite")

    negative_events = [
        # 5 failed logins spread across >10 minutes (3 minutes apart => 5th is at +12m = 720s > 600s)
        *[
            {
                "eventID": f"spread-fail-{i}",
                "eventTime": f"2026-12-08T14:{i * 3:02d}:00Z",
                "eventSource": "signin.amazonaws.com",
                "eventName": "ConsoleLogin",
                "sourceIPAddress": "203.0.113.50",
                "userIdentity": {"type": "IAMUser", "userName": "alice"},
                "errorCode": "Failed authentication",
            }
            for i in range(5)
        ],
        # ConsoleLogin with missing MFA field -> unknown, MUST NOT trigger CS-AUTH-002
        {
            "eventID": "sso-login-unknown-mfa",
            "eventTime": "2026-12-08T15:00:00Z",
            "eventSource": "signin.amazonaws.com",
            "eventName": "ConsoleLogin",
            "userIdentity": {"type": "AssumedRole", "principalId": "SSOUser"},
            "responseElements": {"ConsoleLogin": "Success"},
        },
        # ConsoleLogin with MFA == Yes -> MUST NOT trigger CS-AUTH-002
        {
            "eventID": "mfa-yes-login",
            "eventTime": "2026-12-08T15:05:00Z",
            "eventSource": "signin.amazonaws.com",
            "eventName": "ConsoleLogin",
            "userIdentity": {"type": "IAMUser", "userName": "alice"},
            "additionalEventData": {"MFAUsed": "Yes"},
            "responseElements": {"ConsoleLogin": "Success"},
        },
        # Failed CreateAccessKey (AccessDenied) -> MUST NOT trigger CS-IAM-001
        {
            "eventID": "denied-key",
            "eventTime": "2026-12-08T15:10:00Z",
            "eventSource": "iam.amazonaws.com",
            "eventName": "CreateAccessKey",
            "errorCode": "AccessDenied",
            "userIdentity": {"type": "IAMUser", "userName": "alice"},
        },
        # Routine same-account non-sensitive role assumption without prior IAM changes -> no CS-STS-001
        {
            "eventID": "benign-sts",
            "eventTime": "2026-12-08T16:00:00Z",
            "eventSource": "sts.amazonaws.com",
            "eventName": "AssumeRole",
            "recipientAccountId": "111122223333",
            "userIdentity": {"type": "IAMUser", "userName": "alice"},
            "requestParameters": {
                "roleArn": "arn:aws:iam::111122223333:role/MetricsCollectorRole"
            },
        },
    ]

    job = ingest_bytes_synchronously(
        db_session,
        workspace_id=ws.id,
        user_id=None,
        raw_bytes=json.dumps({"Records": negative_events}).encode("utf-8"),
        filename="negative.json",
    )
    assert job.status == "Completed"
    findings = list(db_session.scalars(select(Finding).where(Finding.workspace_id == ws.id)))
    assert findings == []
    assert run_workspace_detections(db_session, ws.id) == 0
