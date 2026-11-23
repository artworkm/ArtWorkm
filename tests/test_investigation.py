
import pytest

from test_api import register, make_key, SQLI_EVENT


SOURCES = [
    {
        "score": 0.9,
        "text": "Exploit public-facing application guidance.",
        "source": "mitre-attack",
        "kind": "technique",
        "technique_id": "T1190",
        "name": "Exploit Public-Facing Application",
    }
]

LOGS = {
    "pattern_summary": "Repeated SQL injection probes.",
    "notable_indicators": ["OR 1=1"],
    "possible_benign_explanations": ["Security scanner"],
}

REPORT = {
    "title": "SQL injection attempt",
    "executive_summary": "Probing of a web endpoint.",
    "timeline": ["First probe observed"],
    "assessment": "Likely automated probing.",
    "mitre_techniques": ["T1190"],
    "recommended_actions": [
        {
            "action": "Block the source IP at the firewall",
            "priority": "immediate",
            "requires_approval": False,
        },
        {
            "action": "Use parameterized queries",
            "priority": "soon",
            "requires_approval": False,
        },
    ],
    "evidence_used": ["S1", "S99"],
    "confidence": "high",
    "limitations": "One request.",
}


def fake_llm(system, user, schema, num_ctx=4096):
    if "pattern_summary" in schema.get("properties", {}):
        return dict(LOGS)

    return dict(REPORT)


def broken_llm(system, user, schema, num_ctx=4096):
    raise RuntimeError("model offline")


@pytest.fixture
def setup(client, monkeypatch):
    from app.agents import nodes

    # Replace external services with predictable test responses.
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

    headers = register(client, "a@x.com", "OrgA")

    # Create an event and its associated detection/incident.
    client.post(
        "/events",
        json=SQLI_EVENT,
        headers={"X-API-Key": make_key(client, headers)},
    )

    incident_id = client.get(
        "/incidents",
        headers=headers,
    ).json()[0]["id"]

    return headers, incident_id


def investigate(client, headers, incident_id):
    response = client.post(
        f"/incidents/{incident_id}/investigate",
        headers=headers,
    )

    assert response.status_code == 202

    investigation_id = response.json()["investigation_id"]

    return client.get(
        f"/investigations/{investigation_id}",
        headers=headers,
    ).json()


def test_full_pipeline_runs_all_agents(client, setup):
    headers, incident_id = setup

    inv = investigate(client, headers, incident_id)

    assert inv["status"] == "completed"

    expected_agents = {
        "coordinator",
        "log_analysis",
        "threat_intel",
        "correlation",
        "risk",
        "report",
    }

    actual_agents = {
        activity["agent"] for activity in inv["activity"]
    }

    assert expected_agents <= actual_agents
    assert inv["risk"]["score"] > 0
    assert inv["report"]["generated_by"] == "llm"


def test_invented_citations_dropped_and_risk_comes_from_code(
    client,
    setup,
):
    headers, incident_id = setup

    inv = investigate(client, headers, incident_id)

    report = inv["report"]

    # S99 was never retrieved, so it must be removed.
    assert report["evidence_used"] == ["S1"]
    assert report["grounded"] is True

    # The report must use the deterministic risk score.
    assert report["risk_score"] == inv["risk"]["score"]


def test_high_impact_actions_always_need_approval(client, setup):
    headers, incident_id = setup

    inv = investigate(client, headers, incident_id)

    actions = {
        action["action"]: action["requires_approval"]
        for action in inv["report"]["recommended_actions"]
    }

    assert actions["Block the source IP at the firewall"] is True
    assert actions["Use parameterized queries"] is False
    assert inv["review_status"] == "pending"


def test_pipeline_survives_llm_outage(
    client,
    setup,
    monkeypatch,
):
    from app.agents import nodes

    # Simulate an unavailable LLM.
    monkeypatch.setattr(nodes, "call_llm", broken_llm)

    headers, incident_id = setup

    inv = investigate(client, headers, incident_id)

    assert inv["status"] == "completed"
    assert inv["report"]["generated_by"] == "template-fallback"
    assert inv["error"]


def test_review_flow(client, setup):
    headers, incident_id = setup

    inv = investigate(client, headers, incident_id)

    response = client.post(
        f"/investigations/{inv['id']}/review",
        json={"decision": "approved"},
        headers=headers,
    )

    assert response.status_code == 200
    assert response.json()["review_status"] == "approved"

    # A completed review cannot be submitted again.
    second_response = client.post(
        f"/investigations/{inv['id']}/review",
        json={"decision": "rejected"},
        headers=headers,
    )

    assert second_response.status_code == 409


def test_investigation_tenant_isolation(client, setup):
    headers_a, incident_id = setup

    inv = investigate(client, headers_a, incident_id)

    headers_b = register(client, "b@x.com", "OrgB")

    # Organization B cannot investigate Organization A's incident.
    assert client.post(
        f"/incidents/{incident_id}/investigate",
        headers=headers_b,
    ).status_code == 404

    # Organization B cannot view Organization A's investigation.
    assert client.get(
        f"/investigations/{inv['id']}",
        headers=headers_b,
    ).status_code == 404

    # Organization B cannot review Organization A's investigation.
    assert client.post(
        f"/investigations/{inv['id']}/review",
        json={"decision": "approved"},
        headers=headers_b,
    ).status_code == 404
