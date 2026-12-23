
import os
import sys
from pathlib import Path

from dotenv import load_dotenv
from sqlalchemy import text

# Add the SentinelAI project root to Python's import path.
PROJECT_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT_ROOT))

# Load environment variables from the project root.
load_dotenv(PROJECT_ROOT / ".env")

from backend.app.database import AdminSessionLocal

# Read and validate the secret without displaying it.
secret = os.environ["RLS_CONTEXT_SECRET"]

if len(secret) != 64:
    raise ValueError("RLS_CONTEXT_SECRET must contain 64 characters.")

try:
    bytes.fromhex(secret)
except ValueError as exc:
    raise ValueError(
        "RLS_CONTEXT_SECRET must be valid hexadecimal."
    ) from exc

# Store the secret using the administrator connection.
with AdminSessionLocal.begin() as db:
    db.execute(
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

print("RLS signing secret stored successfully.")
