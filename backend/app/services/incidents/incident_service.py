from datetime import datetime, timezone
from typing import List, Optional

from sqlalchemy.orm import Session

from app.models.entities import Incident, IncidentAudit, IncidentNote

VALID_INCIDENT_STATUSES = [
    "New",
    "Under Investigation",
    "Escalated",
    "Resolved",
    "False Positive",
]


def update_incident_status(
    db: Session,
    incident: Incident,
    *,
    new_status: str,
    actor: str = "analyst",
    reason: Optional[str] = None,
) -> Incident:
    if new_status not in VALID_INCIDENT_STATUSES:
        raise ValueError(f"Invalid status '{new_status}'. Allowed: {', '.join(VALID_INCIDENT_STATUSES)}")
    prev = incident.status
    if prev == new_status:
        return incident
    incident.status = new_status
    incident.updated_at = datetime.now(timezone.utc)
    db.add(
        IncidentAudit(
            incident_id=incident.id,
            actor=actor,
            action="status_changed",
            previous_value=prev,
            new_value=new_status,
            detail=reason or f"Analyst updated status from '{prev}' to '{new_status}'",
        )
    )
    db.commit()
    db.refresh(incident)
    return incident


def add_incident_note(
    db: Session,
    incident: Incident,
    *,
    content: str,
    author: str = "analyst",
) -> IncidentNote:
    cleaned = content.strip()
    if not cleaned:
        raise ValueError("Note content cannot be empty")
    note = IncidentNote(incident_id=incident.id, author=author, content=cleaned)
    db.add(note)
    incident.updated_at = datetime.now(timezone.utc)
    db.add(
        IncidentAudit(
            incident_id=incident.id,
            actor=author,
            action="note_added",
            previous_value=None,
            new_value=None,
            detail=cleaned[:240],
        )
    )
    db.commit()
    db.refresh(note)
    return note
