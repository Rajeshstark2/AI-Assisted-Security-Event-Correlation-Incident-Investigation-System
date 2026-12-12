from datetime import timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.models.entities import SecurityEvent
from app.services.ml.ml_service import predict_for_security_event

router = APIRouter(prefix="/api/events", tags=["events"])


def _serialize_event(ev: SecurityEvent, include_raw: bool = False):
    ts = ev.event_timestamp.replace(tzinfo=timezone.utc) if ev.event_timestamp.tzinfo is None else ev.event_timestamp.astimezone(timezone.utc)
    ing_ts = ev.ingestion_timestamp.replace(tzinfo=timezone.utc) if ev.ingestion_timestamp.tzinfo is None else ev.ingestion_timestamp.astimezone(timezone.utc)
    data = {
        "event_id": ev.event_id,
        "source_id": ev.source_id,
        "import_id": ev.import_id,
        "source_type": ev.source_type,
        "event_timestamp": ts.isoformat(),
        "ingestion_timestamp": ing_ts.isoformat(),
        "hostname": ev.hostname,
        "username": ev.username,
        "source_ip": ev.source_ip,
        "destination_ip": ev.destination_ip,
        "source_port": ev.source_port,
        "destination_port": ev.destination_port,
        "process_name": ev.process_name,
        "process_command": ev.process_command,
        "event_category": ev.event_category,
        "event_action": ev.event_action,
        "event_outcome": ev.event_outcome,
        "severity": ev.severity,
        "dataset_name": ev.dataset_name,
        "provenance": ev.provenance,
        "parser_status": ev.parser_status,
        "ml_prediction": ev.ml_prediction,
    }
    if include_raw:
        data["raw_event"] = ev.raw_event
        data["normalized_event"] = ev.normalized_event
    return data


@router.get("")
def list_events(
    source_type: Optional[str] = None,
    category: Optional[str] = None,
    severity: Optional[str] = None,
    provenance: Optional[str] = None,
    search: Optional[str] = None,
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
):
    query = db.query(SecurityEvent)
    if source_type:
        query = query.filter(SecurityEvent.source_type == source_type)
    if category:
        query = query.filter(SecurityEvent.event_category == category)
    if severity:
        query = query.filter(SecurityEvent.severity == severity)
    if provenance:
        query = query.filter(SecurityEvent.provenance == provenance)
    if search:
        like = f"%{search.strip()}%"
        query = query.filter(
            or_(
                SecurityEvent.event_id.ilike(like),
                SecurityEvent.hostname.ilike(like),
                SecurityEvent.username.ilike(like),
                SecurityEvent.source_ip.ilike(like),
                SecurityEvent.destination_ip.ilike(like),
                SecurityEvent.process_name.ilike(like),
                SecurityEvent.process_command.ilike(like),
                SecurityEvent.event_action.ilike(like),
            )
        )

    total = query.count()
    items = (
        query.order_by(SecurityEvent.event_timestamp.desc(), SecurityEvent.id.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )
    return {
        "total": total,
        "limit": limit,
        "offset": offset,
        "events": [_serialize_event(e) for e in items],
    }


@router.get("/{event_id}")
def get_event_detail(event_id: str, db: Session = Depends(get_db)):
    ev = db.query(SecurityEvent).filter_by(event_id=event_id).first()
    if not ev:
        raise HTTPException(status_code=404, detail=f"Event '{event_id}' not found")
    return _serialize_event(ev, include_raw=True)


@router.post("/{event_id}/ml-predict")
def run_ml_prediction_on_event(event_id: str, db: Session = Depends(get_db)):
    ev = db.query(SecurityEvent).filter_by(event_id=event_id).first()
    if not ev:
        raise HTTPException(status_code=404, detail=f"Event '{event_id}' not found")
    return predict_for_security_event(db, ev)
