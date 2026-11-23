def register_user(client, email, org):
    response = client.post(
        "/auth/register",
        json={
            "email": email,
            "password": "StrongPass123",
            "org_name": org
        }
    )
    assert response.status_code == 200
    return {
        "Authorization": f"Bearer {response.json()['access_token']}"
    }


def create_sqli_event(client, headers, source_ip):
    key_response = client.post(
        "/api-keys",
        json={"name": "Incident Test Key"},
        headers=headers
    )
    assert key_response.status_code == 200

    return client.post(
        "/events",
        json={
            "event_type": "web_request",
            "source_ip": source_ip,
            "request_path": "/login?id=1' OR 1=1 --"
        },
        headers={"X-API-Key": key_response.json()["api_key"]}
    )


def test_same_source_and_category_are_grouped(client):
    headers = register_user(client, "group@example.com", "GroupOrg")

    for _ in range(3):
        response = create_sqli_event(client, headers, "10.10.10.10")
        assert response.status_code == 200

    incidents = client.get("/incidents", headers=headers)

    assert incidents.status_code == 200
    assert len(incidents.json()) == 1
    assert incidents.json()[0]["detection_count"] == 3
    assert incidents.json()[0]["category"] == "SQLInjection"


def test_different_source_ips_create_separate_incidents(client):
    headers = register_user(client, "separate@example.com", "SeparateOrg")

    first = create_sqli_event(client, headers, "10.10.10.11")
    second = create_sqli_event(client, headers, "10.10.10.12")

    assert first.status_code == 200
    assert second.status_code == 200

    incidents = client.get("/incidents", headers=headers)

    assert incidents.status_code == 200
    assert len(incidents.json()) == 2
    assert {item["source_ip"] for item in incidents.json()} == {
        "10.10.10.11",
        "10.10.10.12"
    }


def test_resolved_incident_is_not_reused(client):
    headers = register_user(client, "resolved@example.com", "ResolvedOrg")

    first = create_sqli_event(client, headers, "10.10.10.13")
    assert first.status_code == 200

    incidents = client.get("/incidents", headers=headers).json()
    assert len(incidents) == 1

    incident_id = incidents[0]["id"]

    update = client.patch(
        f"/incidents/{incident_id}",
        json={
            "status": "resolved",
            "note": "Resolved during automated test"
        },
        headers=headers
    )
    assert update.status_code == 200
    assert update.json()["status"] == "resolved"

    second = create_sqli_event(client, headers, "10.10.10.13")
    assert second.status_code == 200

    incidents = client.get("/incidents", headers=headers).json()

    assert len(incidents) == 2
    assert sum(item["status"] == "resolved" for item in incidents) == 1
    assert sum(item["status"] == "open" for item in incidents) == 1


def test_incident_tenant_isolation_and_invalid_status(client):
    headers_a = register_user(client, "tenant-a@example.com", "TenantA")
    headers_b = register_user(client, "tenant-b@example.com", "TenantB")

    response = create_sqli_event(client, headers_a, "10.10.10.14")
    assert response.status_code == 200

    incidents_a = client.get("/incidents", headers=headers_a)
    incidents_b = client.get("/incidents", headers=headers_b)

    assert incidents_a.status_code == 200
    assert len(incidents_a.json()) == 1
    assert incidents_b.status_code == 200
    assert incidents_b.json() == []

    incident_id = incidents_a.json()[0]["id"]

    # Another organization must not access or update this incident.
    detail = client.get(
        f"/incidents/{incident_id}",
        headers=headers_b
    )
    assert detail.status_code == 404

    update = client.patch(
        f"/incidents/{incident_id}",
        json={"status": "resolved"},
        headers=headers_b
    )
    assert update.status_code == 404

    # Invalid status values must be rejected by schema validation.
    invalid = client.patch(
        f"/incidents/{incident_id}",
        json={"status": "closed"},
        headers=headers_a
    )
    assert invalid.status_code == 422
