from collections import Counter
from datetime import timezone
from typing import Any, Dict, List, Optional, Set

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.models.entities import Detection, IOC, Incident, SecurityEvent
from app.services.ioc.ioc_extractor import extract_and_store_iocs

router = APIRouter(prefix="/api/iocs", tags=["iocs"])


def _iso(dt) -> str:
    return (dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)).isoformat()


@router.get("")
def list_iocs(
    ioc_type: Optional[str] = None,
    is_private_or_internal: Optional[bool] = None,
    incident_id: Optional[str] = None,
    search: Optional[str] = None,
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
):
    query = db.query(IOC)
    if ioc_type:
        query = query.filter(IOC.ioc_type == ioc_type)
    if is_private_or_internal is not None:
        query = query.filter(IOC.is_private_or_internal == is_private_or_internal)
    if incident_id:
        inc = db.query(Incident).filter_by(incident_id=incident_id).first()
        if inc:
            query = query.filter(IOC.incident_id == inc.id)
        else:
            return {
                "total": 0,
                "analytics": {
                    "type_distribution": [],
                    "tier_summary": {"observed_internal": 0, "suspicious_rule_linked": 0, "observed_external": 0, "external_intel_validated": 0},
                    "top_indicators": [],
                },
                "graph": {"nodes": [], "edges": []},
                "iocs": [],
            }
    if search:
        query = query.filter(IOC.ioc_value.ilike(f"%{search.strip()}%"))

    all_matching = query.order_by(IOC.last_observed.desc(), IOC.id.desc()).all()
    total = len(all_matching)
    rows = all_matching[offset : offset + limit]

    event_map = {e.id: e.event_id for e in db.query(SecurityEvent).all()}
    inc_map = {i.id: i.incident_id for i in db.query(Incident).all()}
    detected_event_ids: Set[str] = {
        eid
        for d in db.query(Detection).all()
        for eid in (d.evidence_event_ids or [])
    }

    # Aggregate unique indicator stats across all matching rows
    type_counts = Counter(r.ioc_type for r in all_matching)
    agg_indicators: Dict[tuple, Dict[str, Any]] = {}
    tier_counts = {
        "observed_internal": 0,
        "suspicious_rule_linked": 0,
        "observed_external": 0,
        "external_intel_validated": 0,
    }

    for r in all_matching:
        src_ev = event_map.get(r.source_event_id)
        inc_code = inc_map.get(r.incident_id) if r.incident_id else None
        is_suspicious = bool(src_ev and src_ev in detected_event_ids and not r.is_private_or_internal)
        if r.is_private_or_internal:
            tier_counts["observed_internal"] += 1
        elif is_suspicious:
            tier_counts["suspicious_rule_linked"] += 1
        else:
            tier_counts["observed_external"] += 1

        key = (r.ioc_type, r.ioc_value)
        if key not in agg_indicators:
            agg_indicators[key] = {
                "ioc_type": r.ioc_type,
                "ioc_value": r.ioc_value,
                "context_classification": r.context_classification,
                "is_private_or_internal": r.is_private_or_internal,
                "trust_tier": (
                    "observed_internal"
                    if r.is_private_or_internal
                    else ("suspicious_rule_linked" if is_suspicious else "observed_external")
                ),
                "occurrence_count": 0,
                "event_ids": set(),
                "incident_ids": set(),
                "first_observed": _iso(r.first_observed),
                "last_observed": _iso(r.last_observed),
            }
        entry = agg_indicators[key]
        entry["occurrence_count"] += 1
        if src_ev:
            entry["event_ids"].add(src_ev)
        if inc_code:
            entry["incident_ids"].add(inc_code)
        if is_suspicious and not r.is_private_or_internal:
            entry["trust_tier"] = "suspicious_rule_linked"
        iso_first = _iso(r.first_observed)
        iso_last = _iso(r.last_observed)
        if iso_first < entry["first_observed"]:
            entry["first_observed"] = iso_first
        if iso_last > entry["last_observed"]:
            entry["last_observed"] = iso_last

    top_indicators = sorted(
        [
            {
                **v,
                "event_ids": sorted(v["event_ids"]),
                "incident_ids": sorted(v["incident_ids"]),
            }
            for v in agg_indicators.values()
        ],
        key=lambda x: (-x["occurrence_count"], x["ioc_type"], x["ioc_value"]),
    )[:20]

    # Build IOC relationship graph (top 12 indicators -> events -> incidents)
    g_nodes: List[Dict[str, Any]] = []
    g_edges: List[Dict[str, Any]] = []
    seen_g: Set[str] = set()
    seen_ge: Set[tuple] = set()

    for ind in top_indicators[:12]:
        ioc_nid = f"ioc:{ind['ioc_type']}:{ind['ioc_value']}"
        if ioc_nid not in seen_g:
            seen_g.add(ioc_nid)
            g_nodes.append(
                {
                    "id": ioc_nid,
                    "node_type": "domain" if ind["ioc_type"] in {"domain", "url"} else ("ip" if ind["ioc_type"] == "ipv4" else "account"),
                    "label": ind["ioc_value"],
                    "subtitle": f"{ind['ioc_type'].upper()} ({ind['occurrence_count']}x)",
                    "ref_id": ind["ioc_value"],
                    "meta": ind,
                }
            )
        for eid in ind["event_ids"][:6]:
            ev_nid = f"event:{eid}"
            if ev_nid not in seen_g:
                seen_g.add(ev_nid)
                g_nodes.append(
                    {
                        "id": ev_nid,
                        "node_type": "event",
                        "label": eid,
                        "subtitle": "Source Event",
                        "ref_id": eid,
                        "meta": {"event_id": eid},
                    }
                )
            ekey = (ioc_nid, ev_nid)
            if ekey not in seen_ge:
                seen_ge.add(ekey)
                g_edges.append(
                    {
                        "source": ioc_nid,
                        "target": ev_nid,
                        "relationship_type": "observed_in_event",
                        "reason": f"Indicator {ind['ioc_value']} extracted from event {eid}",
                        "weight": 0.7,
                    }
                )
            for inc_id in ind["incident_ids"]:
                inc_nid = f"incident:{inc_id}"
                if inc_nid not in seen_g:
                    seen_g.add(inc_nid)
                    g_nodes.append(
                        {
                            "id": inc_nid,
                            "node_type": "incident",
                            "label": inc_id,
                            "subtitle": "Correlated Incident",
                            "ref_id": inc_id,
                            "meta": {"incident_id": inc_id},
                        }
                    )
                ikey = (ev_nid, inc_nid)
                if ikey not in seen_ge:
                    seen_ge.add(ikey)
                    g_edges.append(
                        {
                            "source": ev_nid,
                            "target": inc_nid,
                            "relationship_type": "linked_to_incident",
                            "reason": f"Event {eid} belongs to incident {inc_id}",
                            "weight": 0.9,
                        }
                    )

    serialized = []
    for r in rows:
        src_ev = event_map.get(r.source_event_id)
        is_suspicious = bool(src_ev and src_ev in detected_event_ids and not r.is_private_or_internal)
        serialized.append(
            {
                "id": r.id,
                "ioc_type": r.ioc_type,
                "ioc_value": r.ioc_value,
                "context_classification": r.context_classification,
                "is_private_or_internal": r.is_private_or_internal,
                "trust_tier": (
                    "observed_internal"
                    if r.is_private_or_internal
                    else ("suspicious_rule_linked" if is_suspicious else "observed_external")
                ),
                "source_event_id": src_ev,
                "incident_id": inc_map.get(r.incident_id) if r.incident_id else None,
                "first_observed": _iso(r.first_observed),
                "last_observed": _iso(r.last_observed),
                "extraction_method": r.extraction_method,
                "provenance": r.provenance,
            }
        )

    return {
        "total": total,
        "analytics": {
            "type_distribution": [{"ioc_type": k, "count": v} for k, v in type_counts.most_common()],
            "tier_summary": tier_counts,
            "top_indicators": top_indicators,
        },
        "graph": {"nodes": g_nodes, "edges": g_edges},
        "iocs": serialized,
    }


@router.post("/extract")
def trigger_ioc_extraction(provenance: Optional[str] = None, db: Session = Depends(get_db)):
    added = extract_and_store_iocs(db, provenance=provenance)
    return {"iocs_extracted": added}
