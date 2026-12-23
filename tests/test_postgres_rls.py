from sqlalchemy import text

from app.database import SessionLocal
from app.security import sign_org_context


EVENT = {
    "event_type": "web_request",
    "source_ip": "5.5.5.5",
    "request_path": "/rls-test"
}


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
    return {
        "Authorization": (
            f"Bearer {response.json()['access_token']}"
        )
    }


def create_event(client, headers):
    key_response = client.post(
        "/api-keys",
        json={"name": "RLS Test Key"},
        headers=headers,
    )
    assert key_response.status_code == 200

    response = client.post(
        "/events",
        json=EVENT,
        headers={
            "X-API-Key": key_response.json()["api_key"]
        },
    )
    assert response.status_code == 200


def read_events_with_context(org_id=None, signature=None):
    db = SessionLocal()

    try:
        if org_id is not None:
            db.execute(
                text("""
                    SELECT set_config(
                        'app.current_org', :org_id, true
                    )
                """),
                {"org_id": str(org_id)},
            )

        if signature is not None:
            db.execute(
                text("""
                    SELECT set_config(
                        'app.current_org_signature',
                        :signature,
                        true
                    )
                """),
                {"signature": signature},
            )

        return db.execute(
            text("""
                SELECT id, org_id
                FROM public.security_events
                ORDER BY id
            """)
        ).all()

    finally:
        db.rollback()
        db.close()


def test_postgres_rls_enforces_tenant_isolation(client):
    headers_a = register_org(
        client, "rls_a@example.com", "RLS Organization A"
    )
    headers_b = register_org(
        client, "rls_b@example.com", "RLS Organization B"
    )

    create_event(client, headers_a)
    create_event(client, headers_b)

    org_a = client.get(
        "/auth/me", headers=headers_a
    ).json()["org_id"]

    org_b = client.get(
        "/auth/me", headers=headers_b
    ).json()["org_id"]

    # A valid signature exposes only its own organization's rows.
    events_a = read_events_with_context(
        org_a, sign_org_context(org_a)
    )
    assert len(events_a) == 1
    assert all(row.org_id == org_a for row in events_a)

    events_b = read_events_with_context(
        org_b, sign_org_context(org_b)
    )
    assert len(events_b) == 1
    assert all(row.org_id == org_b for row in events_b)

    # A malformed or incorrect signature exposes no rows.
    invalid_events = read_events_with_context(
        org_a, "0" * 64
    )
    assert invalid_events == []

    # No organization context exposes no rows.
    missing_context_events = read_events_with_context()
    assert missing_context_events == []
