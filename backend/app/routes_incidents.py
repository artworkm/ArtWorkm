from datetime import datetime, timedelta
from typing import Optional

from fastapi import (
    APIRouter,
    BackgroundTasks,
    Depends,
    HTTPException,
    Request,
)
from sqlalchemy import select
from sqlalchemy.orm import Session

from . import models, schemas, audit
from .agents.runner import run_investigation
from .database import get_db
from .deps import current_user, require_analyst
from .limiter import limiter
from .llm import MODEL


router = APIRouter()


# --------------------------------------------------
# Helper functions
# --------------------------------------------------

def _incident_or_404(
    db: Session,
    org_id: int,
    incident_id: int
) -> models.Incident:

    incident = db.query(models.Incident).filter_by(
        id=incident_id,
        org_id=org_id
    ).first()

    if not incident:
        raise HTTPException(
            status_code=404,
            detail="Incident not found"
        )

    return incident


def _inv_or_404(
    db: Session,
    org_id: int,
    inv_id: int
) -> models.Investigation:

    investigation = db.query(models.Investigation).filter_by(
        id=inv_id,
        org_id=org_id
    ).first()

    if not investigation:
        raise HTTPException(
            status_code=404,
            detail="Investigation not found"
        )

    return investigation


def _incident_dict(incident: models.Incident) -> dict:

    return {
        "id": incident.id,
        "title": incident.title,
        "status": incident.status,
        "severity": incident.severity,
        "category": incident.category,
        "source_ip": incident.source_ip,
        "detection_count": incident.detection_count,
        "risk_score": incident.risk_score,
        "first_seen": incident.first_seen,
        "last_seen": incident.last_seen,
        "resolution_note": incident.resolution_note,
    }

def start_investigation(
    db: Session,
    incident: models.Incident,
    background: BackgroundTasks
) -> models.Investigation:

    investigation = models.Investigation(
        incident_id=incident.id,
        org_id=incident.org_id,
        status="running",
        model=MODEL,
    )

    db.add(investigation)

    if incident.status == "open":
        incident.status = "investigating"

    db.commit()
    db.refresh(investigation)

    background.add_task(
        run_investigation,
        investigation.id,
        incident.org_id
    )

    return investigation
# --------------------------------------------------
# List incidents
# --------------------------------------------------

@router.get("/incidents")
def list_incidents(
    status: Optional[str] = None,
    limit: int = 50,
    user: models.User = Depends(current_user),
    db: Session = Depends(get_db)
):

    query = db.query(models.Incident).filter(
        models.Incident.org_id == user.org_id
    )

    if status:
        query = query.filter(
            models.Incident.status == status
        )

    limit = max(1, min(limit, 200))

    incidents = query.order_by(
        models.Incident.last_seen.desc()
    ).limit(limit).all()

    return [
        _incident_dict(incident)
        for incident in incidents
    ]


# --------------------------------------------------
# Incident details
# --------------------------------------------------

@router.get("/incidents/{incident_id}")
def get_incident(
    incident_id: int,
    user: models.User = Depends(current_user),
    db: Session = Depends(get_db)
):

    incident = _incident_or_404(
        db,
        user.org_id,
        incident_id
    )

    # Get detection IDs associated with this incident.
    linked_detection_ids = select(
        models.IncidentDetection.detection_id
    ).where(
        models.IncidentDetection.incident_id == incident.id
    )

    # Tenant isolation:
    # DetectionResult has no org_id in our database.
    # We therefore join SecurityEvent and filter by its org_id.
    detections = (
        db.query(models.DetectionResult)
        .join(
            models.SecurityEvent,
            models.DetectionResult.event_id
            == models.SecurityEvent.id
        )
        .filter(
            models.SecurityEvent.org_id == user.org_id,
            models.DetectionResult.id.in_(linked_detection_ids)
        )
        .order_by(
            models.DetectionResult.id.desc()
        )
        .limit(50)
        .all()
    )

    latest_investigation = (
        db.query(models.Investigation)
        .filter_by(
            incident_id=incident.id,
            org_id=user.org_id
        )
        .order_by(
            models.Investigation.id.desc()
        )
        .first()
    )

    result = _incident_dict(incident)

    result["detections"] = [
        {
            "id": detection.id,
            "label": detection.predicted_label,
            "detector": detection.model_name,
            "confidence": detection.confidence,
            "severity": detection.severity,
            "time": detection.created_at,
        }
        for detection in detections
    ]

    result["latest_investigation"] = (
        {
            "id": latest_investigation.id,
            "status": latest_investigation.status,
            "review_status": latest_investigation.review_status,
        }
        if latest_investigation
        else None
    )

    return result


# --------------------------------------------------
# Update incident status
# --------------------------------------------------


@router.patch("/incidents/{incident_id}")
def update_incident(
    request: Request,
    incident_id: int,
    body: schemas.IncidentUpdate,
    user: models.User = Depends(require_analyst),
    db: Session = Depends(get_db)
):

    incident = _incident_or_404(
        db,
        user.org_id,
        incident_id
    )

    # Capture the previous status before updating.
    previous_status = incident.status

    incident.status = body.status

    if body.note:
        incident.resolution_note = body.note[:2000]

    # Record the incident status change.
    audit.log(
        db=db,
        org_id=user.org_id,
        user_id=user.id,
        action="incident_status_changed",
        resource="incident",
        detail={
            "incident_id": incident.id,
            "previous_status": previous_status,
            "new_status": body.status
        },
        ip=request.client.host if request.client else None
    )

    # Commit the incident update and audit record together.
    db.commit()

    return _incident_dict(incident)



# --------------------------------------------------
# Start an investigation
# --------------------------------------------------

@router.post(
    "/incidents/{incident_id}/investigate",
    status_code=202
)
@limiter.limit("10/minute")
def investigate(
    request: Request,
    incident_id: int,
    background: BackgroundTasks,
    user: models.User = Depends(require_analyst),
    db: Session = Depends(get_db)
):

    incident = _incident_or_404(
        db,
        user.org_id,
        incident_id
    )

    # Prevent duplicate investigations from running
    # for the same incident within the recent window.
    running = (
        db.query(models.Investigation)
        .filter(
            models.Investigation.incident_id == incident.id,
            models.Investigation.status == "running",
            models.Investigation.started_at
            > datetime.utcnow() - timedelta(minutes=15)
        )
        .first()
    )

    if running:
        raise HTTPException(
            status_code=409,
            detail="An investigation is already running for this incident"
        )

    investigation = start_investigation(
        db,
        incident,
        background
    )

    return {
        "investigation_id": investigation.id,
        "status": "running"
    }


# --------------------------------------------------
# Get investigation results and agent activity
# --------------------------------------------------

@router.get("/investigations/{inv_id}")
def get_investigation(
    inv_id: int,
    user: models.User = Depends(current_user),
    db: Session = Depends(get_db)
):

    investigation = _inv_or_404(
        db,
        user.org_id,
        inv_id
    )

    activities = (
        db.query(models.AgentActivity)
        .filter_by(
            investigation_id=investigation.id,
            org_id=user.org_id
        )
        .order_by(
            models.AgentActivity.id
        )
        .all()
    )

    return {
        "id": investigation.id,
        "incident_id": investigation.incident_id,
        "status": investigation.status,
        "review_status": investigation.review_status,
        "model": investigation.model,
        "risk": investigation.risk,
        "report": investigation.report,
        "error": investigation.error,
        "started_at": investigation.started_at,
        "finished_at": investigation.finished_at,
        "review_note": investigation.review_note,
        "activity": [
            {
                "agent": activity.agent,
                "status": activity.status,
                "duration_ms": activity.duration_ms,
                "time": activity.created_at,
                "output": activity.output,
            }
            for activity in activities
        ],
    }


# --------------------------------------------------
# Human review: approve or reject
# --------------------------------------------------


@router.post("/investigations/{inv_id}/review")
def review_investigation(
    request: Request,
    inv_id: int,
    body: schemas.ReviewIn,
    user: models.User = Depends(require_analyst),
    db: Session = Depends(get_db)
):

    investigation = _inv_or_404(
        db,
        user.org_id,
        inv_id
    )

    # Only investigations awaiting review may be reviewed.
    if investigation.review_status != "pending":
        raise HTTPException(
            status_code=409,
            detail="This investigation is not awaiting review"
        )

    investigation.review_status = body.decision

    investigation.reviewed_by = user.id
    investigation.reviewed_at = datetime.utcnow()

    investigation.review_note = (
        (body.note or "")[:2000] or None
    )

    # Record the investigation review.
    audit.log(
        db=db,
        org_id=user.org_id,
        user_id=user.id,
        action="investigation_reviewed",
        resource="investigation",
        detail={
            "investigation_id": investigation.id,
            "previous_status": "pending",
            "decision": body.decision
        },
        ip=request.client.host if request.client else None
    )

    # Commit the review and audit record together.
    db.commit()

    return {
        "id": investigation.id,
        "review_status": investigation.review_status
    }
