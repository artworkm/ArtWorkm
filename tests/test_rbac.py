
from test_api import register, make_key, SQLI_EVENT
import pytest

from test_investigation import (
    SOURCES,
    fake_llm,
)

def invite_user(client, admin_headers, email, role):
    response = client.post(
        "/users/invite",
        json={
            "email": email,
            "password": "StrongPass123",
            "role": role,
        },
        headers=admin_headers,
    )

    assert response.status_code == 200
    return response.json()


def login_user(client, email):
    response = client.post(
        "/auth/login",
        json={
            "email": email,
            "password": "StrongPass123",
        },
    )

    assert response.status_code == 200

    return {
        "Authorization": (
            f"Bearer {response.json()['access_token']}"
        )
    }


def create_test_incident(client, admin_headers):
    api_key = make_key(client, admin_headers)

    response = client.post(
        "/events",
        json=SQLI_EVENT,
        headers={"X-API-Key": api_key},
    )

    assert response.status_code == 200

    incidents = client.get(
        "/incidents",
        headers=admin_headers,
    )

    assert incidents.status_code == 200
    assert len(incidents.json()) > 0

    return incidents.json()[0]["id"]


def test_admin_can_invite_analysts_and_viewers(client):
    admin_headers = register(
        client,
        "admin@example.com",
        "RBAC Organization",
    )

    analyst = invite_user(
        client,
        admin_headers,
        "analyst@example.com",
        "analyst",
    )

    viewer = invite_user(
        client,
        admin_headers,
        "viewer@example.com",
        "viewer",
    )

    assert analyst["role"] == "analyst"
    assert viewer["role"] == "viewer"

    users = client.get(
        "/users",
        headers=admin_headers,
    )

    assert users.status_code == 200

    roles = {
        user["email"]: user["role"]
        for user in users.json()
    }

    assert roles["admin@example.com"] == "admin"
    assert roles["analyst@example.com"] == "analyst"
    assert roles["viewer@example.com"] == "viewer"


def test_analysts_and_viewers_cannot_manage_users(client):
    admin_headers = register(
        client,
        "owner@example.com",
        "RBAC Organization",
    )

    invite_user(
        client,
        admin_headers,
        "analyst@example.com",
        "analyst",
    )

    invite_user(
        client,
        admin_headers,
        "viewer@example.com",
        "viewer",
    )

    analyst_headers = login_user(
        client,
        "analyst@example.com",
    )

    viewer_headers = login_user(
        client,
        "viewer@example.com",
    )

    for headers in (analyst_headers, viewer_headers):
        users = client.get(
            "/users",
            headers=headers,
        )
        assert users.status_code == 403

        invitation = client.post(
            "/users/invite",
            json={
                "email": "unauthorized@example.com",
                "password": "StrongPass123",
                "role": "viewer",
            },
            headers=headers,
        )
        assert invitation.status_code == 403


def test_incident_permissions_follow_role_matrix(client):
    admin_headers = register(
        client,
        "admin@example.com",
        "RBAC Organization",
    )

    invite_user(
        client,
        admin_headers,
        "analyst@example.com",
        "analyst",
    )

    invite_user(
        client,
        admin_headers,
        "viewer@example.com",
        "viewer",
    )

    analyst_headers = login_user(
        client,
        "analyst@example.com",
    )

    viewer_headers = login_user(
        client,
        "viewer@example.com",
    )

    incident_id = create_test_incident(
        client,
        admin_headers,
    )

    # Admin, analyst, and viewer can view incidents.
    for headers in (
        admin_headers,
        analyst_headers,
        viewer_headers,
    ):
        response = client.get(
            "/incidents",
            headers=headers,
        )
        assert response.status_code == 200

    # Viewer cannot change incident status.
    viewer_update = client.patch(
        f"/incidents/{incident_id}",
        json={
            "status": "resolved",
            "note": "RBAC permission test",
        },
        headers=viewer_headers,
    )

    assert viewer_update.status_code == 403

    # Analyst can change incident status.
    analyst_update = client.patch(
        f"/incidents/{incident_id}",
        json={
            "status": "resolved",
            "note": "Updated by analyst",
        },
        headers=analyst_headers,
    )

    assert analyst_update.status_code == 200
    assert analyst_update.json()["status"] == "resolved"

@pytest.fixture
def investigation_setup(client, monkeypatch):
    from app.agents import nodes

    monkeypatch.setattr(nodes, "call_llm", fake_llm)
    monkeypatch.setattr(
        nodes,
        "search_knowledge",
        lambda q, k=5: SOURCES,
    )
    monkeypatch.setattr(
        nodes.intel,
        "enrich_ip",
        lambda db, ip: {"ip": ip},
    )

    admin_headers = register(
        client,
        "admin@example.com",
        "RBAC Investigation Org",
    )

    invite_user(
        client,
        admin_headers,
        "analyst@example.com",
        "analyst",
    )

    invite_user(
        client,
        admin_headers,
        "viewer@example.com",
        "viewer",
    )

    incident_id = create_test_incident(
        client,
        admin_headers,
    )

    return {
        "admin": admin_headers,
        "analyst": login_user(client, "analyst@example.com"),
        "viewer": login_user(client, "viewer@example.com"),
        "incident_id": incident_id,
    }

def test_viewer_cannot_start_or_review_investigation(
    client,
    investigation_setup,
):
    viewer = investigation_setup["viewer"]
    incident_id = investigation_setup["incident_id"]

    # Viewer cannot start an investigation.
    start = client.post(
        f"/incidents/{incident_id}/investigate",
        headers=viewer,
    )

    assert start.status_code == 403

    # Admin creates an investigation for the review test.
    start = client.post(
        f"/incidents/{incident_id}/investigate",
        headers=investigation_setup["admin"],
    )

    assert start.status_code == 202

    investigation_id = start.json()["investigation_id"]

    # Viewer cannot review it.
    review = client.post(
        f"/investigations/{investigation_id}/review",
        json={"decision": "approved"},
        headers=viewer,
    )

    assert review.status_code == 403


def test_analyst_can_start_and_review_investigation(
    client,
    investigation_setup,
):
    analyst = investigation_setup["analyst"]
    incident_id = investigation_setup["incident_id"]

    # Analyst can start an investigation.
    start = client.post(
        f"/incidents/{incident_id}/investigate",
        headers=analyst,
    )

    assert start.status_code == 202

    investigation_id = start.json()["investigation_id"]

    # Analyst can review the pending investigation.
    review = client.post(
        f"/investigations/{investigation_id}/review",
        json={
            "decision": "approved",
            "note": "Approved by analyst during RBAC test",
        },
        headers=analyst,
    )

    assert review.status_code == 200
    assert review.json()["review_status"] == "approved"


def test_admin_only_endpoints_reject_analysts_and_viewers(client):
    admin_headers = register(
        client,
        "admin@example.com",
        "RBAC Admin Endpoints Org",
    )

    invite_user(
        client,
        admin_headers,
        "analyst@example.com",
        "analyst",
    )

    invite_user(
        client,
        admin_headers,
        "viewer@example.com",
        "viewer",
    )

    analyst_headers = login_user(
        client,
        "analyst@example.com",
    )

    viewer_headers = login_user(
        client,
        "viewer@example.com",
    )

    for headers in (analyst_headers, viewer_headers):

        # Organization listing is admin-only.
        organizations = client.get(
            "/organizations",
            headers=headers,
        )
        assert organizations.status_code == 403

        # API key creation is admin-only.
        api_key = client.post(
            "/api-keys",
            json={"name": "Unauthorized Key"},
            headers=headers,
        )
        assert api_key.status_code == 403

        # Automation key creation is admin-only.
        automation_key = client.post(
            "/automation-keys",
            json={"name": "Unauthorized Automation"},
            headers=headers,
        )
        assert automation_key.status_code == 403

        # Audit log access is admin-only.
        audit_logs = client.get(
            "/audit-logs",
            headers=headers,
        )
        assert audit_logs.status_code == 403
