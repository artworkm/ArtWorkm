
import os
import sys
import time
import requests
from dotenv import load_dotenv

load_dotenv()

base = os.getenv("N8N_WEBHOOK_BASE", "http://localhost:5678/webhook")

if "test" in sys.argv:
    base = base.replace("/webhook", "/webhook-test")

secret = os.environ["N8N_SHARED_SECRET"]
dash = os.getenv("DASHBOARD_URL", "http://localhost:5173")

EVENTS = {
    "alert": {
        "event": "incident.alert",
        "org_name": "TestOrg",
        "incident_id": 25,
        "title": "SQLInjection from 203.0.113.30",
        "severity": "critical",
        "category": "SQLInjection",
        "source_ip": "203.0.113.30",
    },
    "done": {
        "event": "investigation.completed",
        "org_name": "TestOrg",
        "incident_id": 25,
        "title": "SQLInjection from 203.0.113.30",
        "risk_score": 83,
        "risk_level": "critical",
        "severity": "critical",
        "review_status": "pending",
        "actions_needing_approval": 2,
        "generated_by": "llm",
        "summary": "Repeated SQL injection probes against /item.",
    },
    "low": {
        "event": "incident.alert",
        "org_name": "TestOrg",
        "incident_id": 26,
        "title": "Low severity test incident",
        "severity": "low",
        "category": "Test",
        "source_ip": "203.0.113.40",
    },
}

which = next(
    (name for name in ("done", "low") if name in sys.argv),
    "alert"
)

start = time.perf_counter()

try:
    response = requests.post(
        f"{base}/sentinel-events",
        headers={"X-Sentinel-Secret": secret},
        json={**EVENTS[which], "dashboard_url": dash},
        timeout=10,
    )

    elapsed_ms = (time.perf_counter() - start) * 1000

    print(f"HTTP status: {response.status_code}")
    print(f"Response: {response.text[:200]}")
    print(f"Webhook response time: {elapsed_ms:.2f} ms")

except requests.RequestException as error:
    elapsed_ms = (time.perf_counter() - start) * 1000
    print(f"Request failed: {error}")
    print(f"Time until failure: {elapsed_ms:.2f} ms")
