
import pytest

from app import models
from app.database import SessionLocal, set_org_context
from test_api import SQLI_EVENT
from test_investigation import SOURCES, fake_llm


def register_org(client, email, org_name):
    response = client.post(
        "/auth/register",
        json={
            "email": email,
            "password": "StrongPass123",
            "org_name": org_name,
        },
    )

    assert response.status_code == 200

    data = response.json()

    return (
        {"Authorization": f"Bearer {data['access_token']}"},
        data["org_id"],
        data["user_id"],
    )


def read_audit_logs(org_id):
    """Read audit logs through the restricted application role."""
    db = SessionLocal()

    try:
        set_org_context(db, org_id)

        return db.query(models.AuditLog).order_by(
            models.AuditLog.id
        ).all()

    finally:
        db.close()


def prepare_incident(client, headers):
    key_response = client.post(
        "/api-keys",
        json={"name": "Audit Test Key"},
        headers=headers,
    )
    assert key_response.status_code == 200

    event_response = client.post(
        "/events",
        json=SQLI_EVENT,
        headers={
            "X-API-Key": key_response.json()["api_key"]
        },
    )
    assert event_response.status_code == 200

    incidents = client.get(
        "/incidents",
        headers=headers,
    )
    assert incidents.status_code == 200
    assert incidents.json()

    return incidents.json()[0]["id"]


def test_login_audit_and_failed_login(client):
    headers, org_id, user_id = register_org(
        client, "login@audit.com", "Login Audit Org"
    )

    login_response = client.post(
        "/auth/login",
        json={
            "email": "login@audit.com",
            "password": "StrongPass123",
        },
    )
    assert login_response.status_code == 200

    failed_response = client.post(
        "/auth/login",
        json={
            "email": "login@audit.com",
            "password": "wrong-password",
        },
    )
    assert failed_response.status_code == 401

    logs = read_audit_logs(org_id)

    login_logs = [
        log for log in logs
        if log.action == "login_success"
    ]

    assert len(login_logs) == 1
    assert login_logs[0].org_id == org_id
    assert login_logs[0].user_id == user_id
    assert login_logs[0].resource == "user"
    assert login_logs[0].detail == {"role": "admin"}


def test_invitation_audit_and_duplicate_invitation(client):
    headers, org_id, user_id = register_org(
        client, "admin@invite.com", "Invitation Audit Org"
    )

    invitation = {
        "email": "analyst@invite.com",
        "password": "StrongPass123",
        "role": "analyst",
    }

    response = client.post(
        "/users/invite",
        json=invitation,
        headers=headers,
    )
    assert response.status_code == 200

    duplicate_response = client.post(
        "/users/invite",
        json=invitation,
        headers=headers,
    )
    assert duplicate_response.status_code == 409

    logs = read_audit_logs(org_id)

    invitation_logs = [
        log for log in logs
        if log.action == "user_invited"
    ]

    assert len(invitation_logs) == 1

    record = invitation_logs[0]

    assert record.org_id == org_id
    assert record.user_id == user_id
    assert record.resource == "user"
    assert record.detail["email"] == "analyst@invite.com"
    assert record.detail["role"] == "analyst"


def test_api_key_creation_audit(client):
    headers, org_id, user_id = register_org(
        client, "key@audit.com", "API Key Audit Org"
    )

    response = client.post(
        "/api-keys",
        json={"name": "Audit Verification Key"},
        headers=headers,
    )
    assert response.status_code == 200

    logs = read_audit_logs(org_id)

    key_logs = [
        log for log in logs
        if log.action == "api_key_created"
    ]

    assert len(key_logs) == 1

    record = key_logs[0]

    assert record.org_id == org_id
    assert record.user_id == user_id
    assert record.resource == "api_key"
    assert record.detail["name"] == "Audit Verification Key"
    assert "api_key_id" in record.detail


def test_incident_status_change_audit(client):
    headers, org_id, user_id = register_org(
        client, "incident@audit.com", "Incident Audit Org"
    )

    incident_id = prepare_incident(client, headers)

    response = client.patch(
        f"/incidents/{incident_id}",
        json={
            "status": "resolved",
            "note": "Resolved during audit test",
        },
        headers=headers,
    )

    assert response.status_code == 200

    logs = read_audit_logs(org_id)

    incident_logs = [
        log for log in logs
        if log.action == "incident_status_changed"
    ]

    assert len(incident_logs) == 1

    record = incident_logs[0]

    assert record.org_id == org_id
    assert record.user_id == user_id
    assert record.resource == "incident"
    assert record.detail["incident_id"] == incident_id
    assert record.detail["previous_status"] == "open"
    assert record.detail["new_status"] == "resolved"


def test_investigation_review_audit(client, monkeypatch):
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

    headers, org_id, user_id = register_org(
        client, "investigation@audit.com",
        "Investigation Audit Org"
    )

    incident_id = prepare_incident(client, headers)

    investigation_response = client.post(
        f"/incidents/{incident_id}/investigate",
        headers=headers,
    )
    assert investigation_response.status_code == 202

    investigation_id = investigation_response.json()[
        "investigation_id"
    ]

    review_response = client.post(
        f"/investigations/{investigation_id}/review",
        json={"decision": "approved"},
        headers=headers,
    )

    assert review_response.status_code == 200

    logs = read_audit_logs(org_id)

    review_logs = [
        log for log in logs
        if log.action == "investigation_reviewed"
    ]

    assert len(review_logs) == 1

    record = review_logs[0]

    assert record.org_id == org_id
    assert record.user_id == user_id
    assert record.resource == "investigation"
    assert record.detail["investigation_id"] == investigation_id
    assert record.detail["previous_status"] == "pending"
    assert record.detail["decision"] == "approved"


def test_audit_logs_are_isolated_between_organizations(client):
    headers_a, org_a, _ = register_org(
        client, "org-a@audit.com", "Audit Organization A"
    )

    headers_b, org_b, _ = register_org(
        client, "org-b@audit.com", "Audit Organization B"
    )

    # Generate one audit record in each organization.
    assert client.post(
        "/auth/login",
        json={
            "email": "org-a@audit.com",
            "password": "StrongPass123",
        },
    ).status_code == 200

    assert client.post(
        "/auth/login",
        json={
            "email": "org-b@audit.com",
            "password": "StrongPass123",
        },
    ).status_code == 200

    logs_a = read_audit_logs(org_a)
    logs_b = read_audit_logs(org_b)

    assert logs_a
    assert logs_b

    assert all(log.org_id == org_a for log in logs_a)
    assert all(log.org_id == org_b for log in logs_b)

    assert not {
        log.id for log in logs_a
    }.intersection({
        log.id for log in logs_b
    })
