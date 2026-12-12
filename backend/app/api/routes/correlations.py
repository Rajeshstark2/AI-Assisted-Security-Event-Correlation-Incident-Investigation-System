from typing import Optional

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.models.entities import Correlation, Incident
from app.services.correlation.correlation_engine import run_correlation_engine
from app.services.correlation.graph_builder import build_relationship_graph
from app.services.ioc.ioc_extractor import extract_and_store_iocs

router = APIRouter(prefix="/api/correlations", tags=["correlations"])


@router.get("")
def list_correlations(provenance: Optional[str] = None, db: Session = Depends(get_db)):
    query = db.query(Correlation).order_by(Correlation.created_at.desc())
    if provenance:
        query = query.filter(Correlation.provenance == provenance)
    items = query.all()
    inc_by_corr = {
        inc.correlation_id: inc.incident_id
        for inc in db.query(Incident).filter(Incident.correlation_id.isnot(None)).all()
    }
    return {
        "correlations": [
            {
                "correlation_id": c.correlation_id,
                "incident_id": inc_by_corr.get(c.id),
                "title": c.title,
                "correlation_score": c.correlation_score,
                "confidence_label": c.confidence_label,
                "window_seconds": c.window_seconds,
                "contributing_factors": c.contributing_factors,
                "explanation": c.explanation,
                "shared_entities": c.shared_entities,
                "event_ids": c.event_ids,
                "detection_ids": c.detection_ids,
                "provenance": c.provenance,
                "relationship_count": len(c.relationships),
                "created_at": c.created_at.isoformat(),
            }
            for c in items
        ]
    }


@router.get("/{correlation_id}")
def get_correlation_graph(correlation_id: str, db: Session = Depends(get_db)):
    corr = db.query(Correlation).filter_by(correlation_id=correlation_id).first()
    if not corr:
        raise HTTPException(status_code=404, detail=f"Correlation '{correlation_id}' not found")

    inc = db.query(Incident).filter_by(correlation_id=corr.id).first()
    graph = build_relationship_graph(db, correlation=corr, incident=inc)

    return {
        "correlation": {
            "correlation_id": corr.correlation_id,
            "incident_id": inc.incident_id if inc else None,
            "title": corr.title,
            "correlation_score": corr.correlation_score,
            "confidence_label": corr.confidence_label,
            "window_seconds": corr.window_seconds,
            "contributing_factors": corr.contributing_factors,
            "explanation": corr.explanation,
            "shared_entities": corr.shared_entities,
            "provenance": corr.provenance,
        },
        "graph": graph,
    }


@router.post("/run")
def trigger_correlation_engine(provenance: Optional[str] = None, db: Session = Depends(get_db)):
    corr_res = run_correlation_engine(db, provenance=provenance)
    iocs_added = extract_and_store_iocs(db, provenance=provenance)
    return {**corr_res, "iocs_extracted": iocs_added}
