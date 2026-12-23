
import os
from pathlib import Path

from dotenv import load_dotenv
from sqlalchemy import text
from sqlalchemy.engine import make_url

# Locate the project root and load its existing environment.
PROJECT_ROOT = Path(__file__).resolve().parents[1]
load_dotenv(PROJECT_ROOT / ".env")

# Redirect BOTH database connections to the dedicated test database.
# Keep the original credentials and connection settings.
owner_url = make_url(os.environ["DATABASE_URL"])
app_url = make_url(os.environ["APP_DATABASE_URL"])

os.environ["DATABASE_URL"] = owner_url.set(
    database="sentinelai_test"
).render_as_string(hide_password=False)

os.environ["APP_DATABASE_URL"] = app_url.set(
    database="sentinelai_test"
).render_as_string(hide_password=False)

# Test-only JWT secret.
os.environ["SECRET_KEY"] = (
    "test-secret-key-for-tests-only-0123456789abcdef"
)

import pytest
from fastapi.testclient import TestClient

from app.main import app, limiter
from app.database import engine


@pytest.fixture(autouse=True)
def fresh_db():
    # Reset rate-limit counters before every test.
    limiter._storage.reset()

    # Clear test records without dropping tables, policies,
    # functions, roles, or the RLS signing secret.
    with engine.begin() as connection:
        connection.execute(text("""
            TRUNCATE TABLE
                public.audit_logs,
                public.agent_activity,
                public.investigations,
                public.incident_detections,
                public.incidents,
                public.analyses,
                public.detection_results,
                public.notifications,
                public.automation_keys,
                public.api_keys,
                public.users,
                public.security_events,
                public.organizations
            RESTART IDENTITY CASCADE
        """))

    yield


@pytest.fixture
def client():
    return TestClient(app)
