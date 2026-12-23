
import sys
from pathlib import Path

from sqlalchemy import text

# Add the SentinelAI project root to Python's import path.
PROJECT_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT_ROOT))

from backend.app.database import SessionLocal


db = SessionLocal()

try:
    db.execute(
        text("""
            SELECT
                set_config('app.current_org', '1', true),
                set_config(
                    'app.current_org_signature',
                    repeat('0', 64),
                    true
                )
        """)
    )

    valid = db.execute(
        text("SELECT app_private.valid_org_context()")
    ).scalar()

    print("Invalid signature accepted:", valid)

    assert valid is False, (
        "Security failure: PostgreSQL accepted an invalid signature!"
    )

    print("Invalid signature correctly rejected.")

finally:
    db.rollback()
    db.close()
