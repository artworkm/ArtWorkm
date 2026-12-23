import os
import sys
from pathlib import Path

from dotenv import load_dotenv
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

# Locate the SentinelAI project root.
PROJECT_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT_ROOT))

# Load the existing environment variables.
load_dotenv(PROJECT_ROOT / ".env")

# Read and validate the signing secret.
secret = os.environ["RLS_CONTEXT_SECRET"]

if len(secret) != 64:
    raise ValueError("RLS_CONTEXT_SECRET must contain 64 characters.")

try:
    bytes.fromhex(secret)
except ValueError as exc:
    raise ValueError(
        "RLS_CONTEXT_SECRET must be valid hexadecimal."
    ) from exc

# Derive the test database URL from the owner connection.
# Only the database name changes; credentials remain in .env.
owner_url = make_url(os.environ["DATABASE_URL"])

# Use the same PostgreSQL driver as the main application.
if owner_url.drivername == "postgresql":
    owner_url = owner_url.set(
        drivername="postgresql+psycopg2"
    )

test_url = owner_url.set(database="sentinelai_test")

engine = create_engine(test_url)

try:
    # Store the secret in sentinelai_test.
    with engine.begin() as connection:
        connection.execute(
            text("""
                INSERT INTO app_private.rls_signing_secret
                    (id, secret_hex)
                VALUES
                    (1, :secret)
                ON CONFLICT (id)
                DO UPDATE SET secret_hex = EXCLUDED.secret_hex
            """),
            {"secret": secret}
        )

    print("Test database RLS signing secret stored successfully.")

finally:
    engine.dispose()
