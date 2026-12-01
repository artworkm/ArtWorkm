import os, sys
import requests
from dotenv import load_dotenv

load_dotenv()
base = os.getenv("N8N_WEBHOOK_BASE", "http://localhost:5678/webhook")
if "test" in sys.argv:                      # use the TEST url (editor is "listening")
    base = base.replace("/webhook", "/webhook-test")
secret = os.environ["N8N_SHARED_SECRET"]
dash = os.getenv("DASHBOARD_URL", "http://localhost:5173")

EVENTS = {
    "alert": {"event": "incident.alert", "org_name": "TestOrg", "incident_id": 999,
              "title": "SQLInjection from 203.0.113.30", "severity": "critical",
              "category": "SQLInjection", "source_ip": "203.0.113.30"},
    "done": {"event": "investigation.completed", "org_name": "TestOrg", "incident_id": 999,
             "title": "SQLInjection from 203.0.113.30", "risk_score": 83, "risk_level": "critical",
             "severity": "critical", "review_status": "pending", "actions_needing_approval": 2,
             "generated_by": "llm", "summary": "Repeated SQL injection probes against /item."},
}
which = "done" if "done" in sys.argv else "alert"
r = requests.post(f"{base}/sentinel-events", headers={"X-Sentinel-Secret": secret},
                  json={**EVENTS[which], "dashboard_url": dash}, timeout=10)
print(r.status_code, r.text[:200])