
import logging
from datetime import datetime

from ..database import SessionLocal
from .. import models, notify
from .graph import get_graph


log = logging.getLogger("sentinel.agents")


def _save(
    inv_id: int,
    status: str,
    report=None,
    risk=None,
    error=None,
    review_status: str = "not_required",
):
    with SessionLocal() as db:
        inv = db.get(models.Investigation, inv_id)

        if inv is None:
            log.error("Investigation %s not found while saving", inv_id)
            return

        inv.status = status
        inv.report = report
        inv.risk = risk
        inv.error = error
        inv.review_status = review_status
        inv.finished_at = datetime.utcnow()

        if risk:
            inc = db.get(models.Incident, inv.incident_id)

            if inc:
                inc.risk_score = risk["score"]

        db.commit()


def run_investigation(investigation_id: int):
    with SessionLocal() as db:
        inv = db.get(models.Investigation, investigation_id)

        if inv is None:
            log.error("Investigation %s not found", investigation_id)
            return

        org_id = inv.org_id
        incident_id = inv.incident_id

    try:
        final = get_graph().invoke({
            "org_id": org_id,
            "incident_id": incident_id,
            "investigation_id": investigation_id,
            "errors": [],
        })

    except Exception as e:
        log.exception("Investigation %s crashed", investigation_id)

        _save(
            investigation_id,
            "failed",
            error=f"Investigation failed: {type(e).__name__}",
        )
        return

    report = final.get("report")
    risk = final.get("risk")
    errors = final.get("errors") or []

    needs_review = bool(
        (risk and risk["level"] in ("high", "critical"))
        or (
            report
            and any(
                action.get("requires_approval")
                for action in report.get("recommended_actions", [])
            )
        )
    )

    _save(
        investigation_id,
        "completed" if report else "failed",
        report=report,
        risk=risk,
        error="; ".join(errors) or None,
        review_status="pending" if needs_review else "not_required",
    )
    # Notify n8n after the investigation result is saved.
    try:
        notify.notify_investigation_done(investigation_id)

    except Exception:
        log.exception(
            "Notification failed for investigation %s",
            investigation_id
        )