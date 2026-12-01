import logging
import os

import requests

from .database import SessionLocal
from . import models


log = logging.getLogger("sentinel.notifications")


def emit(
    db,
    org_id: int,
    kind: str,
    severity: str,
    title: str,
    incident_id: int | None,
    payload: dict
) -> bool:
    """
    Send a notification to n8n and save the notification
    attempt in the database.
    """

    base_url = os.getenv("N8N_WEBHOOK_BASE")
    shared_secret = os.getenv("N8N_SHARED_SECRET")

    # Do nothing if webhook configuration is missing.
    if not base_url or not shared_secret:
        log.warning("n8n webhook is not configured")
        return False

    delivered = False

    try:
        response = requests.post(
            f"{base_url.rstrip('/')}/sentinel-events",
            json=payload,
            headers={
                "X-Sentinel-Secret": shared_secret
            },
            timeout=5
        )

        response.raise_for_status()
        delivered = True

    except requests.RequestException:
        log.exception("Failed to send notification to n8n")

    try:
        notification = models.Notification(
            org_id=org_id,
            kind=kind,
            severity=severity,
            title=title[:200],
            incident_id=incident_id,
            delivered=delivered
        )

        db.add(notification)
        db.commit()

    except Exception:
        db.rollback()
        log.exception("Failed to save notification")

    return delivered


def notify_incident_alert(incident_id: int):
    """
    Notify n8n about a high or critical incident.
    """

    with SessionLocal() as db:
        try:
            incident = db.get(models.Incident, incident_id)

            if not incident:
                log.warning(
                    "Incident %s not found",
                    incident_id
                )
                return

            # Retrieve the organization associated with this incident.
            organization = db.get(
                models.Organization,
                incident.org_id
            )

            if not organization:
                log.warning(
                    "Organization %s not found",
                    incident.org_id
                )
                return

            # Minimal notification payload for n8n.
            payload = {
                "event": "incident.alert",
                "incident_id": incident.id,
                "org_name": organization.name,
                "title": incident.title,
                "severity": incident.severity,
                "category": incident.category,
                "source_ip": incident.source_ip
            }

            emit(
                db=db,
                org_id=incident.org_id,
                kind="incident.alert",
                severity=incident.severity,
                title=incident.title,
                incident_id=incident.id,
                payload=payload
            )

        except Exception:
            log.exception(
                "Incident notification failed for incident %s",
                incident_id
            )


def notify_investigation_done(investigation_id: int):
    """
    Notify n8n when an investigation completes and either
    has high/critical risk or requires human review.
    """

    with SessionLocal() as db:
        try:
            investigation = db.get(
                models.Investigation,
                investigation_id
            )

            if not investigation:
                log.warning(
                    "Investigation %s not found",
                    investigation_id
                )
                return

            if investigation.status != "completed":
                return

            incident = db.get(
                models.Incident,
                investigation.incident_id
            )

            if not incident:
                log.warning(
                    "Incident for investigation %s not found",
                    investigation_id
                )
                return

            organization = db.get(
                models.Organization,
                investigation.org_id
            )

            if not organization:
                log.warning(
                    "Organization %s not found",
                    investigation.org_id
                )
                return

            risk = investigation.risk or {}

            risk_level = (
                risk.get("level")
                or risk.get("severity")
                or incident.severity
                or "unknown"
            )

            needs_review = (
                investigation.review_status == "pending"
            )

            if (
                risk_level.lower() not in ("high", "critical")
                and not needs_review
            ):
                return

            report = investigation.report or {}

            summary = (
                report.get("executive_summary")
                or report.get("summary")
                or report.get("conclusion")
                or ""
            )

            if not isinstance(summary, str):
                summary = str(summary)

            summary = summary[:300]

            recommended_actions = report.get(
                "recommended_actions",
                []
            )

            actions_needing_approval = sum(
                1
                for action in recommended_actions
                if isinstance(action, dict)
                and action.get("requires_approval") is True
            )

            title = (
                f"Investigation completed for incident "
                f"#{incident.id}"
            )

            payload = {
                "event": "investigation.completed",
                "investigation_id": investigation.id,
                "incident_id": incident.id,
                "org_name": organization.name,
                "risk_level": risk_level,
                "review_status": investigation.review_status,
                "summary": summary,
                "actions_needing_approval": actions_needing_approval
            }

            emit(
                db=db,
                org_id=investigation.org_id,
                kind="investigation.completed",
                severity=str(risk_level),
                title=title,
                incident_id=incident.id,
                payload=payload
            )

        except Exception:
            log.exception(
                "Investigation notification failed for investigation %s",
                investigation_id
            )
