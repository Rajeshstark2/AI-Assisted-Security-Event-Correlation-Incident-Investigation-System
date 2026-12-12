from collections import Counter, defaultdict
from datetime import timezone
from typing import Dict, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.models.entities import Detection, DetectionRule, Incident
from app.services.detection.detection_engine import run_detection_engine
from app.services.reference_seed import ensure_reference_data

router = APIRouter(prefix="/api/detections", tags=["detections"])


class RuleTogglePayload(BaseModel):
    enabled: bool


@router.get("")
def list_detections(
    severity: Optional[str] = None,
    category: Optional[str] = None,
    rule_id: Optional[str] = None,
    provenance: Optional[str] = None,
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
):
    query = db.query(Detection)
    if severity:
        query = query.filter(Detection.severity == severity)
    if category:
        query = query.filter(Detection.category == category)
    if rule_id:
        query = query.filter(Detection.rule_id == rule_id)
    if provenance:
        query = query.filter(Detection.provenance == provenance)

    total = query.count()
    items = (
        query.order_by(Detection.event_timestamp.desc(), Detection.id.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )

    # Map event_id -> incident_id for traceability
    inc_by_event: Dict[str, str] = {}
    for inc in db.query(Incident).all():
        for link in inc.event_links:
            inc_by_event.setdefault(link.event.event_id, inc.incident_id)

    # Compute analytical summaries over all detections matching filter
    all_matching = query.order_by(Detection.event_timestamp.asc()).all()
    trend_buckets: Dict[str, int] = defaultdict(int)
    for d in all_matching:
        ts = d.event_timestamp.replace(tzinfo=timezone.utc) if d.event_timestamp.tzinfo is None else d.event_timestamp.astimezone(timezone.utc)
        trend_buckets[ts.strftime("%Y-%m-%d %H:%M")] += 1

    sev_counts = Counter(d.severity for d in all_matching)
    cat_counts = Counter(d.category for d in all_matching)
    rule_counts = Counter((d.rule_id, d.detection_name, d.severity) for d in all_matching)

    serialized = []
    for d in items:
        related_inc = None
        for eid in d.evidence_event_ids or []:
            if eid in inc_by_event:
                related_inc = inc_by_event[eid]
                break
        ts = d.event_timestamp.replace(tzinfo=timezone.utc) if d.event_timestamp.tzinfo is None else d.event_timestamp.astimezone(timezone.utc)
        serialized.append(
            {
                "detection_id": d.detection_id,
                "rule_id": d.rule_id,
                "detection_name": d.detection_name,
                "category": d.category,
                "severity": d.severity,
                "confidence": d.confidence,
                "rule_match_status": d.rule_match_status,
                "triggered_conditions": d.triggered_conditions,
                "evidence_event_ids": d.evidence_event_ids,
                "event_timestamp": ts.isoformat(),
                "mitre_technique_id": d.mitre_technique_id,
                "explanation": d.explanation,
                "recommended_steps": d.recommended_steps,
                "related_incident_id": related_inc,
                "provenance": d.provenance,
            }
        )

    return {
        "total": total,
        "analytics": {
            "trends_over_time": [{"bucket": k, "count": v} for k, v in sorted(trend_buckets.items())],
            "severity_distribution": [
                {"severity": s, "count": sev_counts.get(s, 0)}
                for s in ("critical", "high", "medium", "low", "info")
                if sev_counts.get(s, 0) > 0
            ],
            "category_distribution": [{"category": k, "count": v} for k, v in cat_counts.items()],
            "top_rules": [
                {"rule_id": k[0], "name": k[1], "severity": k[2], "count": v}
                for k, v in rule_counts.most_common(10)
            ],
        },
        "detections": serialized,
    }


@router.get("/rules")
def list_rules(db: Session = Depends(get_db)):
    ensure_reference_data(db)
    rules = db.query(DetectionRule).order_by(DetectionRule.rule_id.asc()).all()
    det_counts = Counter(d.rule_id for d in db.query(Detection).all())
    return {
        "rules": [
            {
                "rule_id": r.rule_id,
                "name": r.name,
                "description": r.description,
                "category": r.category,
                "severity": r.severity,
                "enabled": r.enabled,
                "mitre_technique_id": r.mitre_technique_id,
                "conditions_config": r.conditions_config,
                "recommended_steps": r.recommended_steps,
                "match_count": det_counts.get(r.rule_id, 0),
            }
            for r in rules
        ]
    }


@router.patch("/rules/{rule_id}")
def update_rule_status(rule_id: str, body: RuleTogglePayload, db: Session = Depends(get_db)):
    rule = db.query(DetectionRule).filter_by(rule_id=rule_id).first()
    if not rule:
        raise HTTPException(status_code=404, detail=f"Rule '{rule_id}' not found")
    rule.enabled = body.enabled
    db.commit()
    return {"rule_id": rule.rule_id, "enabled": rule.enabled}


@router.post("/run")
def trigger_detection_engine(provenance: Optional[str] = None, db: Session = Depends(get_db)):
    return run_detection_engine(db, provenance=provenance)
