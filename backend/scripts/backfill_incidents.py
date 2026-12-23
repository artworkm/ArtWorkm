from sqlalchemy import select

from app.database import AdminSessionLocal
from app import models, incidents


def main():
    attached = 0
    skipped = 0

    with AdminSessionLocal() as db:
        linked_detection_ids = select(
            models.IncidentDetection.detection_id
        )

        detections = (
            db.query(models.DetectionResult)
            .filter(
                ~models.DetectionResult.id.in_(linked_detection_ids)
            )
            .order_by(models.DetectionResult.id)
            .all()
        )

        for detection in detections:
            event = db.get(
                models.SecurityEvent,
                detection.event_id
            )

            if event is None:
                skipped += 1
                print(
                    f"Skipping detection {detection.id}: "
                    f"event {detection.event_id} not found."
                )
                continue

            incidents.attach_detection(db, detection, event)
            attached += 1

        db.commit()

    print(f"Backfill complete. Attached: {attached}, Skipped: {skipped}")


if __name__ == "__main__":
    main()
