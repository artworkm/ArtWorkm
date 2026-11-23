
from datetime import datetime, timedelta

from . import models


WINDOW = timedelta(minutes=30)

SEV_ORDER = {
    "none": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4
}


def attach_detection(
    db,
    det: models.DetectionResult,
    ev: models.SecurityEvent
) -> models.Incident:

    # Use the timestamp field from your existing SecurityEvent model.
    ts = ev.timestamp or datetime.utcnow()

    # Use the event's organization ID and the detection's predicted label.
    org_id = ev.org_id
    category = det.predicted_label
    source_ip = ev.source_ip or "unknown"

    # Find a matching incident that is still active.
    inc = (
        db.query(models.Incident)
        .filter(
            models.Incident.org_id == org_id,
            models.Incident.source_ip == source_ip,
            models.Incident.category == category,
            models.Incident.status.in_(["open", "investigating"]),
            models.Incident.last_seen >= ts - WINDOW
        )
        .order_by(models.Incident.id.desc())
        .first()
    )

    # No matching incident: create a new one.
    if inc is None:
        inc = models.Incident(
            org_id=org_id,
            title=f"{category} from {source_ip}",
            status="open",
            severity=det.severity or "low",
            category=category,
            source_ip=source_ip,
            first_seen=ts,
            last_seen=ts,
            detection_count=0
        )

        db.add(inc)
        db.flush()

    # Update the existing or newly created incident.
    inc.detection_count += 1
    inc.last_seen = max(inc.last_seen, ts)

    if (
        SEV_ORDER.get(det.severity or "none", 0)
        > SEV_ORDER.get(inc.severity or "none", 0)
    ):
        inc.severity = det.severity

    # Link this detection to the incident.
    db.add(
        models.IncidentDetection(
            incident_id=inc.id,
            detection_id=det.id
        )
    )

    return inc
