
import os
from pathlib import Path

import pandas as pd
import requests


API = "http://localhost:8000/events"
API_KEY = os.environ.get("SENTINEL_API_KEY")

if not API_KEY:
    raise RuntimeError(
        "SENTINEL_API_KEY is not set. Set it in PowerShell before running."
    )

HEADERS = {"X-API-Key": API_KEY}

# Use the existing cleaned Parquet dataset instead of the missing CSV.
SAMPLE = (
    Path(__file__).resolve().parents[2]
    / "data"
    / "clean.parquet"
)

if not SAMPLE.exists():
    raise FileNotFoundError(f"Dataset not found: {SAMPLE}")

print(f"Loading dataset: {SAMPLE}")
DATA = pd.read_parquet(SAMPLE)

if "Group" not in DATA.columns:
    raise ValueError("Dataset does not contain the Group column.")

print(f"Dataset loaded: {DATA.shape}")
print("Available attack groups:", sorted(DATA["Group"].unique()))


def send(ev: dict):
    response = requests.post(
        API,
        json=ev,
        headers=HEADERS,
        timeout=30,
    )
    response.raise_for_status()


def auth(ip: str, ok: bool):
    send({
        "event_type": "auth",
        "source_ip": ip,
        "success": ok,
    })


def flows(ip: str, group: str, n: int):
    rows = DATA[DATA["Group"] == group].head(n)

    if rows.empty:
        raise ValueError(f"No dataset rows found for group: {group}")

    print(f"Sending {len(rows)} {group} network-flow events from {ip}")

    for _, row in rows.iterrows():
        features = row.drop("Group").astype(float).to_dict()

        send({
            "event_type": "network_flow",
            "source_ip": ip,
            "features": features,
        })


# Scenario 1: Brute force followed by a successful login.
# Expected: critical risk and possible compromise.
print("\nScenario 1: Brute force followed by successful login")

for _ in range(8):
    auth("203.0.113.10", False)

auth("203.0.113.10", True)


# Scenario 2: Port scan followed by brute force from the same IP.
# Expected: multi-stage activity.
print("\nScenario 2: Port scan followed by brute force")

flows("203.0.113.20", "PortScan", 30)

for _ in range(6):
    auth("203.0.113.20", False)


# Scenario 3: SQL injection attempts.
# Expected: high risk and investigation of the web attack.
print("\nScenario 3: SQL injection attempts")

for path in [
    "/item?id=1' OR 1=1 --",
    "/item?id=1 UNION SELECT user,pass FROM users --",
    "/search?q=x'; DROP TABLE users; --",
]:
    send({
        "event_type": "web_request",
        "source_ip": "203.0.113.30",
        "request_path": path,
    })


# Scenario 4: DDoS network flows.
# Expected: high or critical risk, depending on scoring.
print("\nScenario 4: DDoS network flows")

flows("203.0.113.40", "DDoS", 30)


# Scenario 5: Login failures followed by success.
# Expected: a brute-force alert; inspect whether the report
# considers a possible benign explanation.
print("\nScenario 5: Repeated login failures followed by success")

for _ in range(5):
    auth("203.0.113.50", False)

auth("203.0.113.50", True)

print("\nScenario event submission completed.")
print("Open the Incidents page and investigate the resulting incidents.")
