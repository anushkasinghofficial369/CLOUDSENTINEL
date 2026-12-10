"""API integration tests covering Auth, CSRF, Server-side RBAC, Workspace Isolation, Attack Graph, and Reports."""

from __future__ import annotations

import json

from fastapi.testclient import TestClient

from tests.conftest import authenticate_client


def test_health_and_unauthenticated_rejection(client: TestClient) -> None:
    assert client.get("/api/v1/health").status_code == 200
    assert client.get("/api/v1/health/ready").status_code == 200

    # Protected endpoints must reject unauthenticated requests with 401
    for path in (
        "/api/v1/overview",
        "/api/v1/events",
        "/api/v1/findings",
        "/api/v1/identities",
        "/api/v1/attack-graph",
        "/api/v1/audit",
    ):
        assert client.get(path).status_code == 401


def test_csrf_enforced_on_cookie_authenticated_mutations(client: TestClient) -> None:
    headers = authenticate_client(
        client, "admin@cloudsentinel.local", "Admin!CloudSentinel#2026"
    )
    # Without X-CSRF-Token header -> 403 Forbidden
    resp_no_csrf = client.post(
        "/api/v1/ingestion/sample-dataset",
        json={"dataset": "normal_cloudtrail"},
    )
    assert resp_no_csrf.status_code == 403
    assert resp_no_csrf.json()["error"]["code"] == "csrf_validation_failed"

    # With valid X-CSRF-Token header -> 201 Created
    resp_ok = client.post(
        "/api/v1/ingestion/sample-dataset",
        json={"dataset": "normal_cloudtrail"},
        headers=headers,
    )
    assert resp_ok.status_code == 201


def test_server_side_rbac_enforces_viewer_analyst_and_admin_boundaries(
    client: TestClient,
) -> None:
    # 1. Admin loads full synthetic scenario so findings and rules exist
    admin_hdr = authenticate_client(
        client, "admin@cloudsentinel.local", "Admin!CloudSentinel#2026"
    )
    seed_resp = client.post(
        "/api/v1/ingestion/sample-dataset",
        json={"dataset": "full_demo_scenario"},
        headers=admin_hdr,
    )
    assert seed_resp.status_code == 201

    findings = client.get("/api/v1/findings").json()["items"]
    assert len(findings) >= 6
    target_finding_id = findings[0]["id"]

    # Admin can toggle detection rules
    assert (
        client.patch(
            "/api/v1/detections/CS-STS-001",
            json={"enabled": False},
            headers=admin_hdr,
        ).status_code
        == 200
    )
    client.post("/api/v1/auth/logout", headers=admin_hdr)

    # 2. Viewer can read dashboards/reports, CANNOT ingest, update findings, or manage rules/users
    viewer_hdr = authenticate_client(
        client, "viewer@cloudsentinel.local", "Viewer!CloudSentinel#2026"
    )
    assert client.get("/api/v1/overview").status_code == 200
    assert client.get("/api/v1/attack-graph").status_code == 200
    assert (
        client.get(f"/api/v1/reports/findings/{target_finding_id}?format=json").status_code
        == 200
    )

    assert (
        client.patch(
            f"/api/v1/findings/{target_finding_id}/status",
            json={"status": "Acknowledged"},
            headers=viewer_hdr,
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"/api/v1/findings/{target_finding_id}/notes",
            json={"body": "Viewer unauthorized note"},
            headers=viewer_hdr,
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/api/v1/ingestion/sample-dataset",
            json={"dataset": "normal_cloudtrail"},
            headers=viewer_hdr,
        ).status_code
        == 403
    )
    assert (
        client.patch(
            "/api/v1/detections/CS-STS-001",
            json={"enabled": True},
            headers=viewer_hdr,
        ).status_code
        == 403
    )
    client.post("/api/v1/auth/logout", headers=viewer_hdr)

    # 3. Security Analyst CAN triage findings, add notes, assign, and export, CANNOT manage rules or members
    analyst_hdr = authenticate_client(
        client, "analyst@cloudsentinel.local", "Analyst!CloudSentinel#2026"
    )
    st_resp = client.patch(
        f"/api/v1/findings/{target_finding_id}/status",
        json={"status": "Investigating", "resolution_summary": "Triaging CloudTrail trail"},
        headers=analyst_hdr,
    )
    assert st_resp.status_code == 200
    assert st_resp.json()["status"] == "Investigating"

    note_resp = client.post(
        f"/api/v1/findings/{target_finding_id}/notes",
        json={"body": "Verified source IP 198.51.100.77 is anomalous.", "note_type": "triage_hypothesis"},
        headers=analyst_hdr,
    )
    assert note_resp.status_code == 201

    # Analyst cannot alter workspace settings or rule enablement
    assert (
        client.patch(
            "/api/v1/detections/CS-STS-001",
            json={"enabled": True},
            headers=analyst_hdr,
        ).status_code
        == 403
    )
    assert (
        client.patch(
            "/api/v1/workspaces/current/settings",
            json={"retention_days": 14},
            headers=analyst_hdr,
        ).status_code
        == 403
    )

    # Export CSV & JSON reports and verify notes + ATT&CK + limitations are present
    csv_resp = client.get(f"/api/v1/reports/findings/{target_finding_id}?format=csv")
    assert csv_resp.status_code == 200
    assert "text/csv" in csv_resp.headers["content-type"]
    assert "198.51.100.77" in csv_resp.text

    json_resp = client.get(f"/api/v1/reports/findings/{target_finding_id}?format=json")
    assert json_resp.status_code == 200
    bundle = json_resp.json()
    assert bundle["finding"]["status"] == "Investigating"
    assert len(bundle["notes"]) >= 2
    assert len(bundle["limitations"]) >= 2


def test_strict_cross_workspace_data_isolation(client: TestClient) -> None:
    # Admin imports synthetic attack data into Primary Workspace
    admin_hdr = authenticate_client(
        client, "admin@cloudsentinel.local", "Admin!CloudSentinel#2026"
    )
    client.post(
        "/api/v1/ingestion/sample-dataset",
        json={"dataset": "full_demo_scenario"},
        headers=admin_hdr,
    )
    primary_findings = client.get("/api/v1/findings").json()["items"]
    primary_events = client.get("/api/v1/events").json()["items"]
    assert len(primary_findings) > 0
    assert len(primary_events) > 0
    primary_finding_id = primary_findings[0]["id"]
    primary_event_id = primary_events[0]["id"]

    # Locate Secondary Workspace ID
    workspaces = client.get("/api/v1/workspaces").json()["items"]
    secondary_ws = next(w for w in workspaces if w["slug"] == "aws-sandbox-isolated")

    # Switch Admin session to Secondary Workspace -> must see 0 events, 0 findings, 404 on Primary IDs
    sw = client.post(
        "/api/v1/auth/switch-workspace",
        json={"workspace_id": secondary_ws["id"]},
        headers=admin_hdr,
    )
    assert sw.status_code == 200
    assert client.get("/api/v1/events").json()["meta"]["total"] == 0
    assert client.get("/api/v1/findings").json()["meta"]["total"] == 0
    assert client.get(f"/api/v1/findings/{primary_finding_id}").status_code == 404
    assert client.get(f"/api/v1/events/{primary_event_id}").status_code == 404
    client.post("/api/v1/auth/logout", headers=admin_hdr)

    # Analyst is ONLY a member of Primary Workspace; attempting to pass X-Workspace-ID for Secondary must return 403
    authenticate_client(
        client, "analyst@cloudsentinel.local", "Analyst!CloudSentinel#2026"
    )
    cross_attempt = client.get(
        "/api/v1/events",
        headers={"X-Workspace-ID": secondary_ws["id"]},
    )
    assert cross_attempt.status_code == 403
    assert cross_attempt.json()["error"]["code"] == "workspace_access_denied"


def test_multipart_upload_malformed_jsonl_and_attack_graph_export(
    client: TestClient,
) -> None:
    hdr = authenticate_client(
        client, "admin@cloudsentinel.local", "Admin!CloudSentinel#2026"
    )

    jsonl_content = (
        json.dumps(
            {
                "eventID": "up-1",
                "eventTime": "2026-12-08T09:00:00Z",
                "eventSource": "cloudtrail.amazonaws.com",
                "eventName": "StopLogging",
                "userIdentity": {"type": "IAMUser", "userName": "rogue-op"},
            }
        )
        + "\n{broken-json-line}\n"
    ).encode("utf-8")

    up_resp = client.post(
        "/api/v1/ingestion/upload",
        files={"file": ("mixed_batch.jsonl", jsonl_content, "application/jsonl")},
        headers=hdr,
    )
    assert up_resp.status_code == 201
    job = up_resp.json()
    assert job["status"] == "Completed with errors"
    assert job["processed_records"] == 1
    assert job["failed_records"] == 1
    assert job["findings_generated"] >= 1

    # Load IAM inventory and verify transitive attack path discovery (marcus.vance -> ProdCustomerVaultAdminRole -> Vault)
    client.post(
        "/api/v1/ingestion/sample-dataset",
        json={"dataset": "iam_inventory"},
        headers=hdr,
    )
    graph = client.get("/api/v1/attack-graph").json()
    assert graph["loaded"] is True
    assert len(graph["attack_paths"]) >= 2
    assert any(
        p["source_label"] == "marcus.vance" and p["access_mode"] == "transitive"
        for p in graph["attack_paths"]
    )
    # SandboxedDeveloperRole has explicit Deny on Customer Vault -> must NOT have path to Vault
    assert not any(
        p["source_label"] == "SandboxedDeveloperRole"
        and "prod-customer-pii-vault" in p["target_arn"]
        for p in graph["attack_paths"]
    )

    exp = client.get("/api/v1/attack-graph/export")
    assert exp.status_code == 200
    assert "application/json" in exp.headers["content-type"]

    audit_items = client.get("/api/v1/audit").json()["items"]
    assert any(a["action"] == "attack_graph.exported" for a in audit_items)
