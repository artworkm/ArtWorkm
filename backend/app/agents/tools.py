from collections import Counter
from datetime import timedelta
from statistics import median

from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import models
from ..analyze import clean, KEY_FEATURES


def load_incident(
    db: Session,
    org_id: int,
    incident_id: int,
) -> models.Incident:
    """Load an incident while enforcing organization isolation."""

    inc = (
        db.query(models.Incident)
        .filter_by(id=incident_id, org_id=org_id)
        .first()
    )

    if not inc:
        raise LookupError("incident not found")

    return inc


def incident_facts(
    db: Session,
    org_id: int,
    incident_id: int,
) -> dict:
    """Collect detection and event facts for one organization's incident."""

    inc = load_incident(db, org_id, incident_id)

    linked = select(
        models.IncidentDetection.detection_id
    ).where(
        models.IncidentDetection.incident_id == inc.id
    )

    # DetectionResult has no org_id in your schema.
    # Enforce tenant isolation through its linked SecurityEvent.
    dets = (
        db.query(models.DetectionResult)
        .join(
            models.SecurityEvent,
            models.DetectionResult.event_id == models.SecurityEvent.id,
        )
        .filter(
            models.SecurityEvent.org_id == org_id,
            models.DetectionResult.id.in_(linked),
        )
        .order_by(models.DetectionResult.id.desc())
        .limit(500)
        .all()
    )[::-1]

    event_ids = [d.event_id for d in dets]

    events = {
        e.id: e
        for e in (
            db.query(models.SecurityEvent)
            .filter(
                models.SecurityEvent.org_id == org_id,
                models.SecurityEvent.id.in_(event_ids),
            )
            .all()
        )
    }

    paths = []
    flows = []
    types = Counter()

    for detection in dets:
        event = events.get(detection.event_id)

        if not event:
            continue

        types[event.event_type] += 1

        # Your model stores request_path directly on SecurityEvent.
        if event.event_type == "web_request" and event.request_path:
            path = clean(event.request_path)

            if path not in paths and len(paths) < 5:
                paths.append(path)

        # Your model stores network features directly in features.
        if event.event_type == "network_flow":
            flows.append(event.features or {})

    medians = {}

    for key in KEY_FEATURES:
        values = [
            flow[key]
            for flow in flows
            if key in flow and isinstance(flow[key], (int, float))
        ]

        if values:
            medians[key] = round(median(values), 2)

    confidences = [
        detection.confidence
        for detection in dets
        if detection.confidence is not None
    ]

    if not confidences:
        confidences = [0.0]

    return {
        "incident_id": inc.id,
        "title": inc.title,
        "category": inc.category,
        "severity": inc.severity,
        "status": inc.status,
        "source_ip": inc.source_ip,
        "first_seen": inc.first_seen.isoformat(),
        "last_seen": inc.last_seen.isoformat(),
        "duration_minutes": round(
            (inc.last_seen - inc.first_seen).total_seconds() / 60,
            2,
        ),
        "detection_count": inc.detection_count,
        "avg_confidence": round(
            sum(confidences) / len(confidences),
            3,
        ),
        "max_confidence": round(max(confidences), 3),
        "detectors": dict(
            Counter(d.model_name for d in dets if d.model_name)
        ),
        "event_types": dict(types),
        "sample_request_paths": paths,
        "flow_feature_medians": medians,
    }


def related_activity(
    db: Session,
    org_id: int,
    incident_id: int,
) -> dict:
    """Find related incidents and login activity from the same source IP."""

    inc = load_incident(db, org_id, incident_id)

    Incident = models.Incident

    others = (
        db.query(Incident)
        .filter(
            Incident.org_id == org_id,
            Incident.source_ip == inc.source_ip,
            Incident.id != inc.id,
            Incident.last_seen >= inc.first_seen - timedelta(hours=24),
        )
        .order_by(Incident.id.desc())
        .limit(20)
        .all()
    )

    categories = sorted(
        {inc.category} | {other.category for other in others}
    )

    Event = models.SecurityEvent

    # Your model uses timestamp and success directly,
    # rather than created_at and payload.
    auth_events = (
        db.query(Event)
        .filter(
            Event.org_id == org_id,
            Event.source_ip == inc.source_ip,
            Event.event_type.in_(["auth", "failed_login"]),
            Event.timestamp >= inc.first_seen - timedelta(hours=1),
            Event.timestamp <= inc.last_seen + timedelta(hours=1),
        )
        .order_by(Event.timestamp, Event.id)
        .limit(2000)
        .all()
    )

    failures = 0
    success_after = False

    for event in auth_events:
        if event.success is False:
            failures += 1

        elif event.success is True and failures >= 3:
            success_after = True

    return {
        "other_incidents": [
            {
                "id": other.id,
                "category": other.category,
                "severity": other.severity,
                "status": other.status,
                "first_seen": other.first_seen.isoformat(),
            }
            for other in others
        ],
        "categories": categories,
        "multi_stage": len(categories) >= 2,
        "failed_logins": failures,
        "login_success_after_failures": success_after,
    }
