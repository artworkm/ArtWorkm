
from sqlalchemy.orm import Session

from . import models


def log(
    db: Session,
    org_id: int,
    user_id: int | None,
    action: str,
    resource: str,
    detail: dict | None = None,
    ip: str | None = None
):
    """
    Add an audit record to the current database transaction.

    The database session must already have its signed
    organization context established.
    """

    org_id = int(org_id)

    # Prevent audit records from being written under
    # a different organization context.
    if db.info.get("org_id") != org_id:
        raise ValueError(
            "Audit organization does not match database session context."
        )

    db.add(
        models.AuditLog(
            org_id=org_id,
            user_id=user_id,
            action=action,
            resource=resource,
            detail=detail,
            ip_address=ip
        )
    )
