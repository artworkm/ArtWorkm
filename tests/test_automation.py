from test_api import register, make_key, SQLI_EVENT
from test_investigation import setup  # noqa: F401


def auto_key(client, h):
    response = client.post(
        "/automation-keys",
        json={"name": "n8n"},
        headers=h
    )
    return response.json()["key"]


def test_automation_endpoints_require_a_valid_key(client):
    assert client.get("/automation/summary").status_code == 401

    assert client.get(
        "/automation/summary",
        headers={"X-Automation-Key": "ak_fake"}
    ).status_code == 401


def test_key_types_are_not_interchangeable(client):
    h = register(client, "a@x.com", "OrgA")

    assert client.get(
        "/automation/summary",
        headers={"X-Automation-Key": make_key(client, h)}
    ).status_code == 401

    assert client.post(
        "/events",
        json=SQLI_EVENT,
        headers={"X-API-Key": auto_key(client, h)}
    ).status_code == 401


def test_summary_counts_and_isolation(client):
    ha = register(client, "a@x.com", "OrgA")
    hb = register(client, "b@x.com", "OrgB")

    key = make_key(client, ha)

    for _ in range(2):
        client.post(
            "/events",
            json=SQLI_EVENT,
            headers={"X-API-Key": key}
        )

    sa = client.get(
        "/automation/summary?hours=24",
        headers={"X-Automation-Key": auto_key(client, ha)}
    ).json()

    assert sa["events"] == 2
    assert sa["detections"] == 2
    assert sa["incidents_opened"] == 1

    sb = client.get(
        "/automation/summary?hours=24",
        headers={"X-Automation-Key": auto_key(client, hb)}
    ).json()

    assert sb["events"] == 0
    assert sb["detections"] == 0


def test_auto_investigate_is_idempotent_and_shows_in_pending_reviews(client, setup):
    ha, inc_id = setup

    ak = {"X-Automation-Key": auto_key(client, ha)}

    assert client.post(
        f"/automation/incidents/{inc_id}/investigate",
        headers=ak
    ).status_code == 202

    again = client.post(
        f"/automation/incidents/{inc_id}/investigate",
        headers=ak
    )

    assert again.status_code == 200
    assert again.json()["skipped"] is True

    pend = client.get(
        "/automation/pending-reviews?older_than_minutes=0",
        headers=ak
    ).json()

    assert pend["count"] == 1
    assert pend["items"][0]["incident_id"] == inc_id


def test_automation_key_cannot_touch_another_orgs_incident(client, setup):
    ha, inc_id = setup

    hb = register(client, "b@x.com", "OrgB")

    r = client.post(
        f"/automation/incidents/{inc_id}/investigate",
        headers={"X-Automation-Key": auto_key(client, hb)}
    )

    assert r.status_code == 404


def test_kev_refresh_endpoint(client, monkeypatch):
    monkeypatch.setattr(
        "app.routes_automation.refresh_kev",
        lambda: {
            "total": 10,
            "new": 2,
            "new_cves": ["CVE-1", "CVE-2"]
        }
    )

    h = register(client, "a@x.com", "OrgA")

    r = client.post(
        "/automation/knowledge/refresh-kev",
        headers={"X-Automation-Key": auto_key(client, h)}
    )

    assert r.status_code == 200
    assert r.json()["new"] == 2