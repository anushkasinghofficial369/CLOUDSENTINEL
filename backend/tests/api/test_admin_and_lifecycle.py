"""Additional API tests covering bootstrap, member lifecycle, retention, rule catalogue, AWS spec, and metrics."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.core.config import get_settings
from app.core.database import Base, init_engine
from app.main import create_app
from tests.conftest import authenticate_client


def test_bootstrap_first_administrator_on_empty_db(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "empty_bootstrap.db"
    db_url = f"sqlite:///{db_file.as_posix()}"
    monkeypatch.setenv("CLOUDSENTINEL_DATABASE_URL", db_url)
    get_settings.cache_clear()
    engine = init_engine(db_url)
    Base.metadata.create_all(bind=engine)

    with TestClient(create_app()) as tc:
        st = tc.get("/api/v1/auth/bootstrap-status")
        assert st.status_code == 200
        assert st.json()["needs_bootstrap"] is True

        boot = tc.post(
            "/api/v1/auth/bootstrap",
            json={
                "email": "founder@secops.example",
                "full_name": "Founder Admin",
                "password": "Founder!StrongPassword2026",
                "workspace_name": "Enterprise AWS Prod",
            },
        )
        assert boot.status_code == 201
        profile = boot.json()
        assert profile["role"] == "Administrator"

        # Second bootstrap call must return 409 Conflict
        boot2 = tc.post(
            "/api/v1/auth/bootstrap",
            json={
                "email": "attacker@secops.example",
                "full_name": "Attacker",
                "password": "Attacker!StrongPassword2026",
                "workspace_name": "Evil",
            },
            headers={"X-CSRF-Token": profile["csrf_token"]},
        )
        assert boot2.status_code == 409

    engine.dispose()


def test_workspace_member_management_settings_retention_and_catalogue(
    client: TestClient,
) -> None:
    hdr = authenticate_client(
        client, "admin@cloudsentinel.local", "Admin!CloudSentinel#2026"
    )

    me = client.get("/api/v1/auth/me").json()
    assert me["email"] == "admin@cloudsentinel.local"

    # Add a new member and update their role
    created = client.post(
        "/api/v1/users",
        json={
            "email": "new.responder@cloudsentinel.local",
            "full_name": "New Responder",
            "password": "Responder!Pass2026",
            "role_name": "Viewer",
        },
        headers=hdr,
    )
    assert created.status_code == 201
    new_uid = created.json()["user_id"]

    members = client.get("/api/v1/users").json()["items"]
    assert any(m["email"] == "new.responder@cloudsentinel.local" for m in members)

    role_up = client.patch(
        f"/api/v1/users/{new_uid}/role",
        json={"role_name": "Security Analyst"},
        headers=hdr,
    )
    assert role_up.status_code == 200
    assert role_up.json()["role"] == "Security Analyst"

    # Admin cannot demote self
    self_demote = client.patch(
        f"/api/v1/users/{me['id']}/role",
        json={"role_name": "Viewer"},
        headers=hdr,
    )
    assert self_demote.status_code == 400

    # Workspace settings + retention purge
    assert client.get("/api/v1/workspaces/current/settings").status_code == 200
    assert (
        client.patch(
            "/api/v1/workspaces/current/settings",
            json={
                "retention_days": 30,
                "detection_preferences": {"auto_run_on_ingest": True},
            },
            headers=hdr,
        ).status_code
        == 200
    )

    # Ingest an old event (2024) and verify retention purge removes it
    raw_old = json.dumps(
        {
            "eventID": "old-2024",
            "eventTime": "2024-01-01T00:00:00Z",
            "eventSource": "s3.amazonaws.com",
            "eventName": "ListBuckets",
        }
    )
    assert (
        client.post(
            "/api/v1/ingestion/raw",
            content=raw_old,
            headers={**hdr, "Content-Type": "application/json"},
        ).status_code
        == 201
    )
    purge = client.post("/api/v1/workspaces/current/retention/purge", headers=hdr)
    assert purge.status_code == 200
    assert purge.json()["deleted_events"] == 1

    # Detection catalogue, assignment, ingestion job list, identities list, AWS spec, and metrics
    client.post(
        "/api/v1/ingestion/sample-dataset",
        json={"dataset": "full_demo_scenario"},
        headers=hdr,
    )
    dets = client.get("/api/v1/detections").json()["items"]
    assert len(dets) == 10

    scan = client.post("/api/v1/detections/run", headers=hdr)
    assert scan.status_code == 200

    findings = client.get("/api/v1/findings?severity=Critical&sort_by=risk_score").json()["items"]
    assert len(findings) >= 1
    fid = findings[0]["id"]

    assign = client.patch(
        f"/api/v1/findings/{fid}/assign",
        json={"assigned_to_user_id": new_uid},
        headers=hdr,
    )
    assert assign.status_code == 200
    assert assign.json()["assigned_to_email"] == "new.responder@cloudsentinel.local"

    assert client.get(f"/api/v1/investigations/{fid}").status_code == 200
    assert client.get("/api/v1/identities?entity_type=role").status_code == 200
    assert client.get("/api/v1/ingestion/sources").status_code == 200
    jobs = client.get("/api/v1/ingestion/jobs").json()["items"]
    assert len(jobs) >= 1
    assert client.get(f"/api/v1/ingestion/jobs/{jobs[0]['id']}").status_code == 200

    ev_list = client.get("/api/v1/events?search=ConsoleLogin").json()["items"]
    assert len(ev_list) >= 1
    assert client.get(f"/api/v1/events/{ev_list[0]['id']}").status_code == 200

    aws_spec = client.get("/api/v1/aws/specification").json()
    assert "sts:GetCallerIdentity" in aws_spec["required_iam_permissions"]
    aws_ver = client.post(
        "/api/v1/aws/verify", json={"region_name": "us-east-1"}, headers=hdr
    )
    assert aws_ver.status_code == 200
    assert aws_ver.json()["opt_in_disabled"] is True

    # Verify both /api/v1/health and /api/v1/health/live + CSP header
    live_h = client.get("/api/v1/health/live")
    assert live_h.status_code == 200
    assert live_h.json()["status"] == "ok"
    # API responses are non-document payloads: strict deny-all CSP, never frameable.
    csp = live_h.headers["Content-Security-Policy"]
    assert "default-src 'none'" in csp
    assert "frame-ancestors 'none'" in csp
    assert "X-Request-ID" in live_h.headers
    assert live_h.headers["X-Content-Type-Options"] == "nosniff"
    assert live_h.headers["Cache-Control"] == "no-store"

    # Export attack graph JSON
    graph_exp = client.get("/api/v1/attack-graph/export")
    assert graph_exp.status_code == 200
    assert "attack_paths" in graph_exp.json()

    metrics = client.get("/api/v1/health/metrics")
    assert metrics.status_code == 200
    assert metrics.json()["events_persisted"] > 0

    # Create additional workspace
    ws_create = client.post(
        "/api/v1/workspaces",
        json={"name": "Incident War Room", "description": "IR team", "retention_days": 180},
        headers=hdr,
    )
    assert ws_create.status_code == 201
