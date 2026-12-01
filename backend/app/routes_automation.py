from datetime import datetime, timedelta

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Response
from pydantic import BaseModel
from sqlalchemy import func
from sqlalchemy.orm import Session

from . import models
from .database import get_db
from .deps import current_user, require_admin, automation_key_org
from .security import new_api_key
from .routes_incidents import start_investigation
from .rag.kev import refresh_kev


router = APIRouter()


# --------------------------------------------------
# Request schemas
# --------------------------------------------------

class AutoInvestigateIn(BaseModel):
    incident_id: int


# --------------------------------------------------
# Create automation keys (human admin)
# --------------------------------------------------

@router.post("/automation-keys")
def create_automation_key(
    body: dict,
    user: models.User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    name = str(body.get("name", "n8n automation"))[:100]

    raw_key, key_hash = new_api_key("ak_")

    key = models.AutomationKey(
        org_id=user.org_id,
        name=name,
        key_hash=key_hash,
        active=True,
    )

    db.add(key)
    db.commit()
    db.refresh(key)

    # The raw key is shown only once.
    return {
        "id": key.id,
        "name": key.name,
        "key": raw_key,
        "created_at": key.created_at,
        "warning": "Copy this key now. It will not be shown again."
    }


# --------------------------------------------------
# List recent notifications (human user)
# --------------------------------------------------

@router.get("/notifications")
def list_notifications(
    limit: int = 10,
    user: models.User = Depends(current_user),
    db: Session = Depends(get_db)
):
    limit = max(1, min(limit, 100))

    notifications = (
        db.query(models.Notification)
        .filter(models.Notification.org_id == user.org_id)
        .order_by(models.Notification.created_at.desc())
        .limit(limit)
        .all()
    )

    return [
        {
            "id": notification.id,
            "kind": notification.kind,
            "severity": notification.severity,
            "title": notification.title,
            "incident_id": notification.incident_id,
            "delivered": notification.delivered,
            "created_at": notification.created_at,
        }
        for notification in notifications
    ]


# --------------------------------------------------
# Automation: security summary
# --------------------------------------------------

@router.get("/automation/summary")
def automation_summary(
    hours: int = 24,
    org_id: int = Depends(automation_key_org),
    db: Session = Depends(get_db)
):
    hours = max(1, min(hours, 168))
    since = datetime.utcnow() - timedelta(hours=hours)

    event_count = (
        db.query(func.count(models.SecurityEvent.id))
        .filter(
            models.SecurityEvent.org_id == org_id,
            models.SecurityEvent.timestamp >= since
        )
        .scalar()
        or 0
    )

    detections = (
        db.query(
            models.DetectionResult.predicted_label,
            func.count(models.DetectionResult.id)
        )
        .join(
            models.SecurityEvent,
            models.DetectionResult.event_id == models.SecurityEvent.id
        )
        .filter(
            models.SecurityEvent.org_id == org_id,
            models.DetectionResult.created_at >= since
        )
        .group_by(models.DetectionResult.predicted_label)
        .all()
    )

    detection_counts = {
        label: count
        for label, count in detections
    }

    incident_counts = (
        db.query(
            models.Incident.severity,
            func.count(models.Incident.id)
        )
        .filter(
            models.Incident.org_id == org_id,
            models.Incident.created_at >= since
        )
        .group_by(models.Incident.severity)
        .all()
    )

    incidents_by_severity = {
        severity: count
        for severity, count in incident_counts
    }

    pending_reviews = (
        db.query(func.count(models.Investigation.id))
        .filter(
            models.Investigation.org_id == org_id,
            models.Investigation.review_status == "pending",
            models.Investigation.finished_at >= since
        )
        .scalar()
        or 0
    )

    return {
    "period_hours": hours,
    "since": since,

    # Summary counts
    "events": event_count,
    "detections": sum(detection_counts.values()),

    # Number of incidents opened during this period
    "incidents_opened": sum(incidents_by_severity.values()),

    # Detailed breakdowns
    "detections_by_label": detection_counts,
    "incidents_by_severity": incidents_by_severity,
    "pending_reviews": pending_reviews,

    # Keep the existing field names for compatibility
    "event_count": event_count,
    "detection_count": sum(detection_counts.values()),
}


# --------------------------------------------------
# Automation: investigations awaiting review
# --------------------------------------------------

@router.get("/automation/pending-reviews")
def pending_reviews(
    older_than_minutes: int = 30,
    org_id: int = Depends(automation_key_org),
    db: Session = Depends(get_db)
):
    older_than_minutes = max(
        0,
        min(older_than_minutes, 10080)
    )

    cutoff = datetime.utcnow() - timedelta(
        minutes=older_than_minutes
    )

    investigations = (
        db.query(models.Investigation)
        .filter(
            models.Investigation.org_id == org_id,
            models.Investigation.review_status == "pending",
            models.Investigation.finished_at <= cutoff
        )
        .order_by(models.Investigation.finished_at.asc())
        .limit(100)
        .all()
    )

    items = [
    {
        "id": inv.id,
        "incident_id": inv.incident_id,
        "status": inv.status,
        "review_status": inv.review_status,
        "risk": inv.risk,
        "finished_at": inv.finished_at,
    }
    for inv in investigations
]

    return {
    "count": len(items),
    "items": items,
    "investigations": items
}


# --------------------------------------------------
# Automation: start investigation
# --------------------------------------------------

@router.post("/automation/auto-investigate", status_code=202)
def auto_investigate(
    body: AutoInvestigateIn,
    background: BackgroundTasks,
    org_id: int = Depends(automation_key_org),
    db: Session = Depends(get_db)
):
    incident = (
        db.query(models.Incident)
        .filter(
            models.Incident.id == body.incident_id,
            models.Incident.org_id == org_id
        )
        .first()
    )

    if not incident:
        raise HTTPException(
            status_code=404,
            detail="Incident not found"
        )

    # Avoid repeatedly starting investigations for the same incident.
    recent_cutoff = datetime.utcnow() - timedelta(minutes=60)

    recent_investigation = (
        db.query(models.Investigation)
        .filter(
            models.Investigation.incident_id == incident.id,
            models.Investigation.org_id == org_id,
            models.Investigation.started_at >= recent_cutoff
        )
        .order_by(models.Investigation.started_at.desc())
        .first()
    )

    if recent_investigation:
        return {
            "investigation_id": recent_investigation.id,
            "status": recent_investigation.status,
            "message": "A recent investigation already exists; duplicate avoided."
        }

    investigation = start_investigation(
        db,
        incident,
        background
    )

    return {
        "investigation_id": investigation.id,
        "status": investigation.status,
        "incident_id": incident.id
    }

# --------------------------------------------------
# Automation: investigate a specific incident
# --------------------------------------------------

@router.post("/automation/incidents/{incident_id}/investigate", status_code=202)
def investigate_incident_automation(
    incident_id: int,
    background: BackgroundTasks,
    response: Response,
    org_id: int = Depends(automation_key_org),
    db: Session = Depends(get_db)
):
    incident = (
        db.query(models.Incident)
        .filter(
            models.Incident.id == incident_id,
            models.Incident.org_id == org_id
        )
        .first()
    )

    if not incident:
        raise HTTPException(
            status_code=404,
            detail="Incident not found"
        )

    # Check whether a recent investigation already exists.
    recent_cutoff = datetime.utcnow() - timedelta(minutes=60)

    recent_investigation = (
        db.query(models.Investigation)
        .filter(
            models.Investigation.incident_id == incident.id,
            models.Investigation.org_id == org_id,
            models.Investigation.started_at >= recent_cutoff
        )
        .order_by(models.Investigation.started_at.desc())
        .first()
    )

    if recent_investigation:
        response.status_code = 200

        return {
            "investigation_id": recent_investigation.id,
            "status": recent_investigation.status,
            "skipped": True
        }

    investigation = start_investigation(
        db,
        incident,
        background
    )

    return {
        "investigation_id": investigation.id,
        "status": investigation.status,
        "incident_id": incident.id
    }
# --------------------------------------------------
# Automation: CISA KEV catalog refresh
# --------------------------------------------------

@router.post("/automation/kev-refresh")
@router.post("/automation/knowledge/refresh-kev")
def automation_kev_refresh(
    org_id: int = Depends(automation_key_org)
):
    # org_id validates the automation key.
    # The KEV knowledge catalog is shared by the application.
    try:
        result = refresh_kev()
    except Exception as exc:
        raise HTTPException(
            status_code=502,
            detail=f"KEV refresh failed: {type(exc).__name__}"
        )

    return {
        "status": "success",
        **result
    }