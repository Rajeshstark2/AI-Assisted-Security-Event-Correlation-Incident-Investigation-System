from datetime import timezone
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from app.models.entities import Detection, Incident, IncidentEvent, SecurityEvent


def _iso_utc(dt) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return dt.isoformat()


def build_incident_timeline(
    db: Session,
    incident: Incident,
    *,
    category: Optional[str] = None,
    severity: Optional[str] = None,
) -> List[Dict[str, Any]]:
    links = (
        db.query(IncidentEvent, SecurityEvent)
        .join(SecurityEvent, IncidentEvent.event_id == SecurityEvent.id)
        .filter(IncidentEvent.incident_id == incident.id)
        .order_by(SecurityEvent.event_timestamp.asc(), SecurityEvent.id.asc())
        .all()
    )

    detection_ids = {link.detection_id for link, _ in links if link.detection_id}
    detections_by_pk = {}
    if detection_ids:
        for det in db.query(Detection).filter(Detection.id.in_(detection_ids)).all():
            detections_by_pk[det.id] = det

    # Also match detections whose evidence_event_ids contain the event_id
    all_dets = db.query(Detection).all()
    det_by_event_id: Dict[str, List[Detection]] = {}
    for d in all_dets:
        for eid in d.evidence_event_ids or []:
            det_by_event_id.setdefault(eid, []).append(d)

    timeline: List[Dict[str, Any]] = []
    for link, ev in links:
        if category and ev.event_category != category:
            continue
        if severity and ev.severity != severity:
            continue

        matched_dets = det_by_event_id.get(ev.event_id, [])
        if link.detection_id and link.detection_id in detections_by_pk:
            primary_det = detections_by_pk[link.detection_id]
            if primary_det not in matched_dets:
                matched_dets = [primary_det] + matched_dets

        description = (
            f"{ev.event_action} ({ev.event_outcome})"
            + (f" — cmd: {ev.process_command[:140]}" if ev.process_command else "")
            + (f" — dst: {ev.destination_ip}:{ev.destination_port or ''}" if ev.destination_ip else "")
        )

        timeline.append(
            {
                "event_id": ev.event_id,
                "timestamp": _iso_utc(ev.event_timestamp),
                "event_category": ev.event_category,
                "event_action": ev.event_action,
                "event_outcome": ev.event_outcome,
                "username": ev.username,
                "hostname": ev.hostname,
                "source_ip": ev.source_ip,
                "destination_ip": ev.destination_ip,
                "destination_port": ev.destination_port,
                "process_name": ev.process_name,
                "process_command": ev.process_command,
                "severity": ev.severity,
                "role": link.role,
                "detections": [
                    {
                        "detection_id": d.detection_id,
                        "rule_id": d.rule_id,
                        "detection_name": d.detection_name,
                        "severity": d.severity,
                        "mitre_technique_id": d.mitre_technique_id,
                    }
                    for d in matched_dets
                ],
                "description": description,
                "evidence_ref": ev.event_id,
                "provenance": ev.provenance,
                "raw_event": ev.raw_event,
            }
        )
    return timeline
