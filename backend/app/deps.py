from fastapi import Depends, HTTPException, Header
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy import text
from sqlalchemy.orm import Session

from .database import get_db, set_org_context
from . import models
from .security import decode_token, hash_api_key

bearer = HTTPBearer()


def current_user(
    creds: HTTPAuthorizationCredentials = Depends(bearer),
    db: Session = Depends(get_db)
):
    # Decode and validate the signed JWT.
    try:
        payload = decode_token(creds.credentials)

        user_id = int(payload["sub"])
        org_id = int(payload["org"])

        if user_id <= 0 or org_id <= 0:
            raise ValueError("Invalid token identifiers")

    except Exception:
        raise HTTPException(
            status_code=401,
            detail="Invalid or expired token"
        )

    # Establish tenant context before querying the users table.
    set_org_context(db, org_id)

    # Verify that the user belongs to the organization in the JWT.
    user = db.query(models.User).filter(
        models.User.id == user_id,
        models.User.org_id == org_id
    ).first()

    if not user:
        raise HTTPException(
            status_code=401,
            detail="User not found or organization mismatch"
        )

    return user


def require_admin(user=Depends(current_user)):
    if user.role != "admin":
        raise HTTPException(
            status_code=403,
            detail="Admin access required"
        )

    return user


def api_key_org(
    x_api_key: str | None = Header(default=None),
    db=Depends(get_db)
):
    if not x_api_key:
        raise HTTPException(status_code=401, detail="Missing API key")

    key_hash = hash_api_key(x_api_key)

    result = db.execute(
        text("""
            SELECT app_private.lookup_api_key_org(:key_hash)
        """),
        {"key_hash": key_hash}
    )

    org_id = result.scalar()

    if not org_id:
        raise HTTPException(status_code=401, detail="Invalid API key")

    set_org_context(db, org_id)

    org = db.query(models.Organization).filter(
        models.Organization.id == org_id
    ).first()

    if not org:
        raise HTTPException(status_code=401, detail="Invalid API key")

    return org


def require_analyst(user: models.User = Depends(current_user)):
    if user.role not in ("admin", "analyst"):
        raise HTTPException(
            status_code=403,
            detail="Analyst or admin only"
        )

    return user

def automation_key_org(
    x_automation_key: str | None = Header(default=None),
    db=Depends(get_db)
):
    if not x_automation_key:
        raise HTTPException(
            status_code=401,
            detail="Missing automation key"
        )

    key_hash = hash_api_key(x_automation_key)

    result = db.execute(
        text("""
            SELECT app_private.lookup_automation_key_org(:key_hash)
        """),
        {"key_hash": key_hash}
    )

    org_id = result.scalar()

    if not org_id:
        raise HTTPException(
            status_code=401,
            detail="Invalid automation key"
        )

    set_org_context(db, org_id)

    return org_id