from collections import Counter, defaultdict
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set

from dateutil import parser as date_parser
from sqlalchemy.orm import Session

from app.models.entities import (
    Correlation,
    DataSource,
    DatasetImport,
    Detection,
    IOC,
    Incident,
    ModelEvaluation,
    ModelVersion,
    SecurityEvent,
)
from app.services.analytics.geoip_service import build_geoip_threat_summary
from app.services.investigation.assistant_service import check_hf_availability


def _iso_utc(dt) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return dt.isoformat()


def _utc_dt(dt) -> datetime:
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def _parse_optional_utc(val: Optional[str]) -> Optional[datetime]:
    if not val or not val.strip():
        return None
    dt = date_parser.parse(val.strip())
    return _utc_dt(dt)


def get_overview_analytics(
    db: Session,
    *,
    source_type: Optional[str] = None,
    category: Optional[str] = None,
    interval: Optional[str] = None,
    start_utc: Optional[str] = None,
    end_utc: Optional[str] = None,
) -> Dict[str, Any]:
    start_dt = _parse_optional_utc(start_utc)
    end_dt = _parse_optional_utc(end_utc)

    ev_query = db.query(SecurityEvent)
    if source_type:
        ev_query = ev_query.filter(SecurityEvent.source_type == source_type)
    if category:
        ev_query = ev_query.filter(SecurityEvent.event_category == category)
    if start_dt:
        ev_query = ev_query.filter(SecurityEvent.event_timestamp >= start_dt)
    if end_dt:
        ev_query = ev_query.filter(SecurityEvent.event_timestamp <= end_dt)
    events = ev_query.order_by(SecurityEvent.event_timestamp.asc()).all()

    detections = db.query(Detection).order_by(Detection.event_timestamp.desc()).all()
    incidents = db.query(Incident).order_by(Incident.created_at.desc()).all()
    correlations = db.query(Correlation).all()
    imports = db.query(DatasetImport).order_by(DatasetImport.started_at.desc()).all()
    sources = db.query(DataSource).order_by(DataSource.created_at.desc()).all()
    ioc_count = db.query(IOC).count()

    # Filter detections/incidents by optional time range for consistent overview slicing
    if start_dt:
        detections = [d for d in detections if _utc_dt(d.event_timestamp) >= start_dt]
        incidents = [i for i in incidents if _utc_dt(i.last_observed) >= start_dt]
    if end_dt:
        detections = [d for d in detections if _utc_dt(d.event_timestamp) <= end_dt]
        incidents = [i for i in incidents if _utc_dt(i.first_observed) <= end_dt]

    open_statuses = {"New", "Under Investigation", "Escalated"}
    open_incidents = [i for i in incidents if i.status in open_statuses]
    crit_high_incidents = [i for i in open_incidents if i.severity in {"critical", "high"}]

    provenance_counts = Counter(e.provenance for e in events)
    has_demo_only = bool(events) and all(e.provenance in {"synthetic_lab", "demo_scenario"} for e in events)
    has_mixed_demo = any(e.provenance in {"synthetic_lab", "demo_scenario"} for e in events)

    # Identify which event_ids triggered detections or were classified benign by ML
    detected_event_ids: Set[str] = {
        eid
        for d in detections
        for eid in (d.evidence_event_ids or [])
    }

    # Determine bucket format
    chosen_interval = interval if interval in {"minute", "hour", "day"} else None
    if not chosen_interval:
        if len(events) >= 2:
            span_seconds = abs((_utc_dt(events[-1].event_timestamp) - _utc_dt(events[0].event_timestamp)).total_seconds())
            if span_seconds <= 7200:
                chosen_interval = "minute"
            elif span_seconds <= 172800:
                chosen_interval = "hour"
            else:
                chosen_interval = "day"
        else:
            chosen_interval = "minute"

    fmt_map = {"minute": "%Y-%m-%d %H:%M", "hour": "%Y-%m-%d %H:00", "day": "%Y-%m-%d"}
    fmt = fmt_map[chosen_interval]

    volume_buckets: Dict[str, Dict[str, int]] = defaultdict(
        lambda: {"total_events": 0, "detected_events": 0, "benign_events": 0, "unclassified_events": 0}
    )
    for ev in events:
        ts = _utc_dt(ev.event_timestamp)
        key = ts.strftime(fmt)
        volume_buckets[key]["total_events"] += 1
        is_detected = ev.event_id in detected_event_ids
        if is_detected:
            volume_buckets[key]["detected_events"] += 1
        elif isinstance(ev.ml_prediction, dict) and ev.ml_prediction.get("applicable"):
            lbl = str(ev.ml_prediction.get("predicted_label", "")).upper()
            if "BENIGN" in lbl:
                volume_buckets[key]["benign_events"] += 1
            else:
                volume_buckets[key]["detected_events"] += 1
        else:
            volume_buckets[key]["unclassified_events"] += 1

    event_volume_series = [
        {"bucket": k, "count": v["total_events"], **v}
        for k, v in sorted(volume_buckets.items())
    ]

    source_dist = [{"source_type": k, "count": v} for k, v in Counter(e.source_type for e in events).items()]
    category_dist = [{"category": k, "count": v} for k, v in Counter(e.event_category for e in events).items()]

    det_by_category = [{"category": k, "count": v} for k, v in Counter(d.category for d in detections).items()]
    det_by_severity = [{"severity": k, "count": v} for k, v in Counter(d.severity for d in detections).items()]

    # Ranked top detected threats
    rule_groups: Dict[tuple, int] = Counter(
        (d.rule_id, d.detection_name, d.category, d.severity, d.mitre_technique_id or "")
        for d in detections
    )
    top_detected_threats = [
        {
            "rule_id": key[0],
            "detection_name": key[1],
            "category": key[2],
            "severity": key[3],
            "mitre_technique_id": key[4] or None,
            "count": cnt,
        }
        for key, cnt in rule_groups.most_common(10)
    ]

    inc_by_status = [{"status": k, "count": v} for k, v in Counter(i.status for i in incidents).items()]
    sev_order = ["critical", "high", "medium", "low"]
    inc_sev_counts = Counter(i.severity for i in incidents)
    inc_by_severity = [{"severity": s, "count": inc_sev_counts.get(s, 0)} for s in sev_order]

    inc_timeline_buckets: Dict[str, Dict[str, int]] = defaultdict(lambda: {"open": 0, "resolved": 0})
    for inc in incidents:
        ts = _utc_dt(inc.first_observed)
        key = ts.strftime("%Y-%m-%d")
        if inc.status in open_statuses:
            inc_timeline_buckets[key]["open"] += 1
        else:
            inc_timeline_buckets[key]["resolved"] += 1
    incident_trend_series = [{"date": k, **v} for k, v in sorted(inc_timeline_buckets.items())]

    # Data source health with per-source sparkline buckets
    events_by_source: Dict[int, List[SecurityEvent]] = defaultdict(list)
    for ev in events:
        events_by_source[ev.source_id].append(ev)
    imports_by_source: Dict[int, List[DatasetImport]] = defaultdict(list)
    for imp in imports:
        imports_by_source[imp.data_source_id].append(imp)

    data_source_health = []
    for src in sources:
        src_imps = imports_by_source.get(src.id, [])
        src_evs = events_by_source.get(src.id, [])
        failed_imps = sum(1 for imp in src_imps if imp.rejected_records > 0 or imp.status != "completed")
        last_imp = src_imps[0] if src_imps else None
        spark_buckets: Dict[str, int] = defaultdict(int)
        for ev in src_evs:
            spark_buckets[_utc_dt(ev.event_timestamp).strftime(fmt)] += 1
        data_source_health.append(
            {
                "source_id": src.id,
                "name": src.name,
                "source_type": src.source_type,
                "provenance": src.provenance,
                "events_received": len(src_evs),
                "last_ingestion_time": _iso_utc(last_imp.started_at) if last_imp else _iso_utc(src.created_at),
                "ingestion_status": last_imp.status if last_imp else "idle",
                "failed_imports": failed_imps,
                "rejected_records": sum(imp.rejected_records for imp in src_imps),
                "activity_series": [{"bucket": k, "count": v} for k, v in sorted(spark_buckets.items())[-12:]],
            }
        )

    active_model = db.query(ModelVersion).filter_by(is_active=True).order_by(ModelVersion.created_at.desc()).first()
    latest_eval = None
    if active_model:
        latest_eval = (
            db.query(ModelEvaluation)
            .filter_by(model_version_id=active_model.id)
            .order_by(ModelEvaluation.evaluated_at.desc())
            .first()
        )

    ai_info = check_hf_availability(db)
    geoip_summary = build_geoip_threat_summary(db, events=events)

    return {
        "kpis": {
            "total_ingested_events": len(events),
            "events_processed": sum(1 for e in events if e.parser_status == "parsed"),
            "active_detections": len(detections),
            "total_correlations": len(correlations),
            "total_incidents": len(incidents),
            "open_incidents": len(open_incidents),
            "critical_high_incidents": len(crit_high_incidents),
            "extracted_iocs": ioc_count,
            "data_sources": len(sources),
        },
        "interval_used": chosen_interval,
        "provenance_summary": {
            "counts": dict(provenance_counts),
            "contains_demonstration_data": has_mixed_demo,
            "demonstration_only": has_demo_only,
        },
        "charts": {
            "event_volume": event_volume_series,
            "source_distribution": source_dist,
            "category_distribution": category_dist,
            "detections_by_category": det_by_category,
            "detections_by_severity": det_by_severity,
            "incidents_by_status": inc_by_status,
            "incidents_by_severity": inc_by_severity,
            "incident_trends": incident_trend_series,
        },
        "top_detected_threats": top_detected_threats,
        "data_source_health": data_source_health,
        "geoip": geoip_summary,
        "recent_incidents": [
            {
                "incident_id": i.incident_id,
                "title": i.title,
                "severity": i.severity,
                "status": i.status,
                "first_observed": _iso_utc(i.first_observed),
                "last_observed": _iso_utc(i.last_observed),
                "event_count": len(i.event_links),
                "affected_hosts": i.affected_hosts,
                "affected_users": i.affected_users,
                "provenance": i.provenance,
            }
            for i in incidents[:8]
        ],
        "recent_detections": [
            {
                "detection_id": d.detection_id,
                "rule_id": d.rule_id,
                "detection_name": d.detection_name,
                "severity": d.severity,
                "event_timestamp": _iso_utc(d.event_timestamp),
                "mitre_technique_id": d.mitre_technique_id,
                "provenance": d.provenance,
            }
            for d in detections[:5]
        ],
        "latest_imports": [
            {
                "id": imp.id,
                "filename": imp.filename,
                "source_type": imp.source_type,
                "dataset_name": imp.dataset_name,
                "provenance": imp.provenance,
                "total_records": imp.total_records,
                "successful_records": imp.successful_records,
                "rejected_records": imp.rejected_records,
                "duplicate_records": imp.duplicate_records,
                "status": imp.status,
                "started_at": _iso_utc(imp.started_at),
            }
            for imp in imports[:5]
        ],
        "model_status": {
            "available": active_model is not None,
            "version_id": active_model.version_id if active_model else None,
            "algorithm": active_model.algorithm if active_model else None,
            "dataset_name": active_model.dataset_name if active_model else None,
            "f1_macro": latest_eval.f1_macro if latest_eval else None,
        },
        "local_ai": {
            "enabled": ai_info["available"],
            "status": ai_info["status"],
            "model": ai_info["model"],
            "provider": ai_info["runtime"],
        },
    }
