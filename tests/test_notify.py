import pytest
import requests

from test_api import register, make_key, SQLI_EVENT
from test_investigation import setup, investigate  # noqa: F401


class FakeResponse:
    def raise_for_status(self):
        pass


@pytest.fixture
def n8n(monkeypatch):
    monkeypatch.setenv("N8N_WEBHOOK_BASE", "http://n8n.test/webhook")
    monkeypatch.setenv("N8N_SHARED_SECRET", "s3cret")

    sent = []

    monkeypatch.setattr(
        "app.notify.requests.post",
        lambda url, **kw: sent.append((url, kw)) or FakeResponse()
    )

    return sent


def post_events(client, key, n=1, ip="5.5.5.5"):
    for _ in range(n):
        client.post(
            "/events",
            json={**SQLI_EVENT, "source_ip": ip},
            headers={"X-API-Key": key}
        )


def test_high_severity_incident_sends_minimal_signed_alert(client, n8n):
    h = register(client, "a@x.com", "OrgA")
    post_events(client, make_key(client, h))

    assert len(n8n) == 1

    url, kw = n8n[0]

    assert url.endswith("/sentinel-events")
    assert kw["headers"]["X-Sentinel-Secret"] == "s3cret"

    body = kw["json"]

    assert body["event"] == "incident.alert"
    assert body["org_name"] == "OrgA"
    assert "payload" not in body
    assert "request_path" not in body


def test_one_alert_per_incident(client, n8n):
    h = register(client, "a@x.com", "OrgA")

    post_events(client, make_key(client, h), n=3)

    assert len(n8n) == 1


def test_notifications_are_recorded_and_tenant_scoped(client, n8n):
    ha = register(client, "a@x.com", "OrgA")
    hb = register(client, "b@x.com", "OrgB")

    post_events(client, make_key(client, ha))

    notes = client.get("/notifications", headers=ha).json()

    assert len(notes) == 1
    assert notes[0]["delivered"] is True

    assert client.get("/notifications", headers=hb).json() == []


def test_n8n_outage_does_not_break_ingestion(client, monkeypatch):
    monkeypatch.setenv("N8N_WEBHOOK_BASE", "http://n8n.test/webhook")
    monkeypatch.setenv("N8N_SHARED_SECRET", "s3cret")

    def boom(url, **kw):
        raise requests.ConnectionError("down")

    monkeypatch.setattr("app.notify.requests.post", boom)

    h = register(client, "a@x.com", "OrgA")
    key = make_key(client, h)

    r = client.post(
        "/events",
        json=SQLI_EVENT,
        headers={"X-API-Key": key}
    )

    assert r.status_code == 200
    assert r.json()["detections"]

    assert client.get("/notifications", headers=h).json()[0]["delivered"] is False


def test_nothing_is_sent_when_n8n_is_not_configured(client, monkeypatch):
    monkeypatch.delenv("N8N_WEBHOOK_BASE", raising=False)
    monkeypatch.delenv("N8N_SHARED_SECRET", raising=False)

    sent = []

    monkeypatch.setattr(
        "app.notify.requests.post",
        lambda url, **kw: sent.append(url)
    )

    h = register(client, "a@x.com", "OrgA")

    post_events(client, make_key(client, h))

    assert sent == []


def test_investigation_completed_alert(client, n8n, setup):
    ha, inc_id = setup

    investigate(client, ha, inc_id)

    events = {
        kw["json"]["event"]: kw["json"]
        for _, kw in n8n
    }

    assert set(events) == {
        "incident.alert",
        "investigation.completed"
    }

    done = events["investigation.completed"]

    assert done["review_status"] == "pending"
    assert done["actions_needing_approval"] == 1
    assert len(done["summary"]) <= 300
    assert "facts" not in done