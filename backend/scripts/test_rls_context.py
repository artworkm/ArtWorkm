
import sys
from pathlib import Path

from sqlalchemy import text

# Add the SentinelAI project root to Python's import path.
PROJECT_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT_ROOT))

from backend.app.database import app_engine
from backend.app.security import sign_org_context

org_id = 1
signature = sign_org_context(org_id)

with app_engine.begin() as connection:

    # Test a genuine signature.
    connection.execute(
        text("""
            SELECT set_config(
                'app.current_org', :org_id, true
            )
        """),
        {"org_id": str(org_id)}
    )

    connection.execute(
        text("""
            SELECT set_config(
                'app.current_org_signature', :signature, true
            )
        """),
        {"signature": signature}
    )

    valid_result = connection.execute(
        text("SELECT app_private.valid_org_context()")
    ).scalar()

    # Test an invalid signature.
    connection.execute(
        text("""
            SELECT set_config(
                'app.current_org_signature', :signature, true
            )
        """),
        {"signature": "0" * 64}
    )

    invalid_result = connection.execute(
        text("SELECT app_private.valid_org_context()")
    ).scalar()

print("Valid signature accepted:", valid_result)
print("Invalid signature rejected:", not invalid_result)

if valid_result is not True or invalid_result is not False:
    raise RuntimeError("RLS signature verification test failed.")

print("RLS context verification tests passed.")
