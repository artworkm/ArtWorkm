
import sys
from pathlib import Path

from sqlalchemy import text

PROJECT_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT_ROOT))

from backend.app.database import SessionLocal, set_org_context

db = SessionLocal()

try:
    # Assign organization 1 to this database session.
    set_org_context(db, 1)

    # Start a transaction and verify its context.
    result = db.execute(
        text("""
            SELECT
                current_setting('app.current_org', true),
                app_private.valid_org_context()
        """)
    ).one()

    current_org, signature_valid = result

    print("Current organization:", current_org)
    print("Signature valid:", signature_valid)

    if current_org != "1" or signature_valid is not True:
        raise RuntimeError("Automatic RLS context test failed.")

    print("Automatic RLS context test passed.")

finally:
    db.close()
