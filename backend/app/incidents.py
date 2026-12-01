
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
) -> tuple[models.Incident, bool]:

    # Use the existing SecurityEvent timestamp.
    ts = ev.timestamp or datetime.utcnow()

    org_id = ev.org_id
    category = det.predicted_label
    source_ip = ev.source_ip or "unknown"

    # Find a matching active incident.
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

    # Remember whether this is a newly created incident.
    is_new = inc is None

    if is_new:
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

    # Remember the previous severity before updating.
    previous_severity = inc.severity or "none"

    # Update incident information.
    inc.detection_count += 1
    inc.last_seen = max(inc.last_seen, ts)

    new_severity = det.severity or "none"

    if (
        SEV_ORDER.get(new_severity, 0)
        > SEV_ORDER.get(previous_severity, 0)
    ):
        inc.severity = new_severity

    # Link the detection to its incident.
    db.add(
        models.IncidentDetection(
            incident_id=inc.id,
            detection_id=det.id
        )
    )

    # Alert for a new high/critical incident,
    # or when an existing incident first reaches that level.
    alert = (
        inc.severity in ("high", "critical")
        and (
            is_new
            or previous_severity not in ("high", "critical")
        )
    )

    return inc, alert
