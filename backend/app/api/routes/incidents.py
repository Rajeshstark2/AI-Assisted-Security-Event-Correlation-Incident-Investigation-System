from datetime import timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.models.entities import Correlation, Detection, IOC, Incident
from app.services.correlation.graph_builder import build_relationship_graph
from app.services.incidents.incident_service import (
    VALID_INCIDENT_STATUSES,
    add_incident_note,
    update_incident_status,
)
from app.services.mitre.mitre_service import get_incident_mitre_mappings
from app.services.timeline.timeline_service import build_incident_timeline

router = APIRouter(prefix="/api/incidents", tags=["incidents"])


class StatusUpdateBody(BaseModel):
    status: str
    actor: str = "analyst"
    reason: Optional[str] = None


class NoteCreateBody(BaseModel):
    content: str
    author: str = "analyst"


def _iso(dt) -> str:
    return (dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)).isoformat()


@router.get("")
def list_incidents(
    status: Optional[str] = None,
    severity: Optional[str] = None,
    provenance: Optional[str] = None,
    search: Optional[str] = None,
    sort_by: str = Query("last_observed", pattern="^(last_observed|first_observed|severity|created_at)$"),
    sort_dir: str = Query("desc", pattern="^(asc|desc)$"),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
):
    query = db.query(Incident)
    if status:
        query = query.filter(Incident.status == status)
    if severity:
        query = query.filter(Incident.severity == severity)
    if provenance:
        query = query.filter(Incident.provenance == provenance)
    if search:
        like = f"%{search.strip()}%"
        query = query.filter(
            or_(
                Incident.incident_id.ilike(like),
                Incident.title.ilike(like),
                Incident.description.ilike(like),
            )
        )

    sort_col = getattr(Incident, sort_by)
    query = query.order_by(sort_col.asc() if sort_dir == "asc" else sort_col.desc())

    total = query.count()
    items = query.offset(offset).limit(limit).all()

    return {
        "total": total,
        "valid_statuses": VALID_INCIDENT_STATUSES,
        "incidents": [
            {
                "incident_id": i.incident_id,
                "title": i.title,
                "description": i.description,
                "severity": i.severity,
                "status": i.status,
                "first_observed": _iso(i.first_observed),
                "last_observed": _iso(i.last_observed),
                "affected_users": i.affected_users,
                "affected_hosts": i.affected_hosts,
                "source_ips": i.source_ips,
                "destination_ips": i.destination_ips,
                "mitre_techniques": i.mitre_techniques,
                "event_count": len(i.event_links),
                "note_count": len(i.notes),
                "provenance": i.provenance,
            }
            for i in items
        ],
    }


@router.get("/{incident_id}")
def get_incident_detail(incident_id: str, db: Session = Depends(get_db)):
    inc = db.query(Incident).filter_by(incident_id=incident_id).first()
    if not inc:
        raise HTTPException(status_code=404, detail=f"Incident '{incident_id}' not found")

    timeline = build_incident_timeline(db, inc)
    event_ids = {item["event_id"] for item in timeline}
    all_dets = db.query(Detection).order_by(Detection.event_timestamp.asc()).all()
    related_dets = [d for d in all_dets if any(eid in event_ids for eid in (d.evidence_event_ids or []))]
    iocs = db.query(IOC).filter(IOC.incident_id == inc.id).all()
    mitre = get_incident_mitre_mappings(db, inc)
    corr = db.query(Correlation).filter_by(id=inc.correlation_id).first() if inc.correlation_id else None

    return {
        "incident": {
            "incident_id": inc.incident_id,
            "correlation_id": corr.correlation_id if corr else None,
            "title": inc.title,
            "description": inc.description,
            "severity": inc.severity,
            "status": inc.status,
            "first_observed": _iso(inc.first_observed),
            "last_observed": _iso(inc.last_observed),
            "affected_users": inc.affected_users,
            "affected_hosts": inc.affected_hosts,
            "source_ips": inc.source_ips,
            "destination_ips": inc.destination_ips,
            "mitre_techniques": inc.mitre_techniques,
            "correlation_explanation": inc.correlation_explanation,
            "recommended_actions": inc.recommended_actions,
            "provenance": inc.provenance,
            "created_at": _iso(inc.created_at),
            "updated_at": _iso(inc.updated_at),
        },
        "valid_statuses": VALID_INCIDENT_STATUSES,
        "timeline": timeline,
        "detections": [
            {
                "detection_id": d.detection_id,
                "rule_id": d.rule_id,
                "detection_name": d.detection_name,
                "category": d.category,
                "severity": d.severity,
                "confidence": d.confidence,
                "triggered_conditions": d.triggered_conditions,
                "evidence_event_ids": d.evidence_event_ids,
                "mitre_technique_id": d.mitre_technique_id,
                "explanation": d.explanation,
                "recommended_steps": d.recommended_steps,
            }
            for d in related_dets
        ],
        "iocs": [
            {
                "id": i.id,
                "ioc_type": i.ioc_type,
                "ioc_value": i.ioc_value,
                "context_classification": i.context_classification,
                "is_private_or_internal": i.is_private_or_internal,
                "extraction_method": i.extraction_method,
                "first_observed": _iso(i.first_observed),
                "last_observed": _iso(i.last_observed),
            }
            for i in iocs
        ],
        "mitre_mappings": mitre,
        "notes": [
            {
                "id": n.id,
                "author": n.author,
                "content": n.content,
                "created_at": _iso(n.created_at),
            }
            for n in sorted(inc.notes, key=lambda x: x.created_at, reverse=True)
        ],
        "audit_history": [
            {
                "id": a.id,
                "actor": a.actor,
                "action": a.action,
                "previous_value": a.previous_value,
                "new_value": a.new_value,
                "detail": a.detail,
                "created_at": _iso(a.created_at),
            }
            for a in sorted(inc.audit_logs, key=lambda x: x.created_at, reverse=True)
        ],
    }


@router.get("/{incident_id}/graph")
def get_incident_graph(incident_id: str, db: Session = Depends(get_db)):
    inc = db.query(Incident).filter_by(incident_id=incident_id).first()
    if not inc:
        raise HTTPException(status_code=404, detail=f"Incident '{incident_id}' not found")
    return {
        "incident_id": inc.incident_id,
        "graph": build_relationship_graph(db, incident=inc),
    }


@router.get("/{incident_id}/timeline")
def get_incident_timeline(
    incident_id: str,
    category: Optional[str] = None,
    severity: Optional[str] = None,
    db: Session = Depends(get_db),
):
    inc = db.query(Incident).filter_by(incident_id=incident_id).first()
    if not inc:
        raise HTTPException(status_code=404, detail=f"Incident '{incident_id}' not found")
    return {
        "incident_id": inc.incident_id,
        "timeline": build_incident_timeline(db, inc, category=category, severity=severity),
    }


@router.patch("/{incident_id}/status")
def patch_incident_status(incident_id: str, body: StatusUpdateBody, db: Session = Depends(get_db)):
    inc = db.query(Incident).filter_by(incident_id=incident_id).first()
    if not inc:
        raise HTTPException(status_code=404, detail=f"Incident '{incident_id}' not found")
    try:
        updated = update_incident_status(db, inc, new_status=body.status, actor=body.actor, reason=body.reason)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"incident_id": updated.incident_id, "status": updated.status}


@router.post("/{incident_id}/notes")
def post_incident_note(incident_id: str, body: NoteCreateBody, db: Session = Depends(get_db)):
    inc = db.query(Incident).filter_by(incident_id=incident_id).first()
    if not inc:
        raise HTTPException(status_code=404, detail=f"Incident '{incident_id}' not found")
    try:
        note = add_incident_note(db, inc, content=body.content, author=body.author)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {
        "id": note.id,
        "author": note.author,
        "content": note.content,
        "created_at": _iso(note.created_at),
    }
