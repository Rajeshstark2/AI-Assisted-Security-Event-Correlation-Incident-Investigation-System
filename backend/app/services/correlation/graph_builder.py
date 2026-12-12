from typing import Any, Dict, List, Set

from sqlalchemy.orm import Session

from app.models.entities import Correlation, Detection, IOC, Incident, SecurityEvent


def build_relationship_graph(
    db: Session,
    *,
    correlation: Correlation | None = None,
    incident: Incident | None = None,
) -> Dict[str, Any]:
    """
    Build a unified, strictly evidence-grounded entity relationship graph containing:
    ip, account, host, process, domain, event, detection, and incident nodes.
    Every edge carries an explainable reason derived from database records.
    """
    nodes: List[Dict[str, Any]] = []
    edges: List[Dict[str, Any]] = []
    seen_nodes: Set[str] = set()
    seen_edges: Set[tuple] = set()

    def add_node(node: Dict[str, Any]) -> None:
        if node["id"] not in seen_nodes:
            seen_nodes.add(node["id"])
            nodes.append(node)

    def add_edge(src: str, dst: str, rtype: str, reason: str, weight: float = 0.6) -> None:
        key = (src, dst, rtype)
        if key not in seen_edges:
            seen_edges.add(key)
            edges.append(
                {
                    "source": src,
                    "target": dst,
                    "relationship_type": rtype,
                    "reason": reason,
                    "weight": weight,
                }
            )

    if incident and not correlation and incident.correlation_id:
        correlation = db.query(Correlation).filter_by(id=incident.correlation_id).first()

    if incident and not correlation:
        event_pks = [link.event_id for link in incident.event_links]
        events = db.query(SecurityEvent).filter(SecurityEvent.id.in_(event_pks)).all() if event_pks else []
        event_ids = {e.event_id for e in events}
        dets = [
            d
            for d in db.query(Detection).all()
            if any(eid in event_ids for eid in (d.evidence_event_ids or []))
        ]
        relationships = []
    elif correlation:
        events = db.query(SecurityEvent).filter(SecurityEvent.event_id.in_(correlation.event_ids or [])).all()
        dets = db.query(Detection).filter(Detection.detection_id.in_(correlation.detection_ids or [])).all()
        relationships = list(correlation.relationships or [])
        if not incident:
            incident = db.query(Incident).filter_by(correlation_id=correlation.id).first()
    else:
        return {"nodes": [], "edges": []}

    event_pk_to_id = {ev.id: ev.event_id for ev in events}
    iocs = (
        db.query(IOC).filter(IOC.source_event_id.in_(list(event_pk_to_id.keys()))).all()
        if event_pk_to_id
        else []
    )

    # Event nodes and direct entity nodes (ip, account, host, process)
    for ev in events:
        ev_nid = f"event:{ev.event_id}"
        add_node(
            {
                "id": ev_nid,
                "node_type": "event",
                "label": f"{ev.event_action}",
                "subtitle": ev.event_id,
                "severity": ev.severity,
                "ref_id": ev.event_id,
                "meta": {
                    "event_id": ev.event_id,
                    "timestamp": ev.event_timestamp.isoformat(),
                    "category": ev.event_category,
                    "action": ev.event_action,
                    "outcome": ev.event_outcome,
                    "username": ev.username,
                    "hostname": ev.hostname,
                    "source_ip": ev.source_ip,
                    "destination_ip": ev.destination_ip,
                    "destination_port": ev.destination_port,
                    "process_name": ev.process_name,
                    "process_command": ev.process_command,
                },
            }
        )

        entity_specs = [
            ("ip", ev.source_ip, "from_source_ip", f"Source IP {ev.source_ip}"),
            ("ip", ev.destination_ip, "to_destination_ip", f"Destination IP {ev.destination_ip}"),
            ("account", ev.username, "involves_account", f"Account '{ev.username}'"),
            ("host", ev.hostname, "occurred_on_host", f"Host '{ev.hostname}'"),
            ("process", ev.process_name, "executed_process", f"Process '{ev.process_name}'"),
        ]
        for etype, val, rtype, desc in entity_specs:
            if not val:
                continue
            ent_nid = f"{etype}:{val}"
            add_node(
                {
                    "id": ent_nid,
                    "node_type": etype,
                    "label": val,
                    "subtitle": etype.upper(),
                    "ref_id": val,
                    "meta": {"entity_type": etype, "value": val},
                }
            )
            add_edge(
                ev_nid,
                ent_nid,
                rtype,
                f"Event {ev.event_id} ({ev.event_action}) involves {desc}",
                0.55,
            )

    # Domain IOC nodes linked to source events
    for ioc in iocs:
        if ioc.ioc_type == "domain":
            src_ev_id = event_pk_to_id.get(ioc.source_event_id)
            if not src_ev_id:
                continue
            dom_nid = f"domain:{ioc.ioc_value}"
            add_node(
                {
                    "id": dom_nid,
                    "node_type": "domain",
                    "label": ioc.ioc_value,
                    "subtitle": "DOMAIN",
                    "ref_id": ioc.ioc_value,
                    "meta": {
                        "ioc_type": ioc.ioc_type,
                        "classification": ioc.context_classification,
                        "is_private_or_internal": ioc.is_private_or_internal,
                    },
                }
            )
            add_edge(
                f"event:{src_ev_id}",
                dom_nid,
                "references_domain",
                f"Event {src_ev_id} referenced domain {ioc.ioc_value}",
                0.65,
            )

    # Correlation event-to-event relationships
    for rel in relationships:
        add_edge(
            f"event:{rel.source_event_id}",
            f"event:{rel.target_event_id}",
            rel.relationship_type,
            rel.reason,
            rel.weight,
        )

    # Detection rule nodes
    for d in dets:
        det_nid = f"detection:{d.detection_id}"
        add_node(
            {
                "id": det_nid,
                "node_type": "detection",
                "label": d.rule_id,
                "subtitle": d.detection_name,
                "severity": d.severity,
                "ref_id": d.detection_id,
                "meta": {
                    "detection_id": d.detection_id,
                    "rule_id": d.rule_id,
                    "name": d.detection_name,
                    "mitre": d.mitre_technique_id,
                    "confidence": d.confidence,
                    "explanation": d.explanation,
                    "evidence_event_ids": d.evidence_event_ids,
                },
            }
        )
        for eid in d.evidence_event_ids or []:
            if f"event:{eid}" in seen_nodes:
                add_edge(
                    det_nid,
                    f"event:{eid}",
                    "triggered_by_event",
                    f"{d.rule_id} matched evidence event {eid}",
                    0.9,
                )

    # Incident node connecting detections / key events
    if incident:
        inc_nid = f"incident:{incident.incident_id}"
        add_node(
            {
                "id": inc_nid,
                "node_type": "incident",
                "label": incident.incident_id,
                "subtitle": incident.title,
                "severity": incident.severity,
                "ref_id": incident.incident_id,
                "meta": {
                    "incident_id": incident.incident_id,
                    "status": incident.status,
                    "severity": incident.severity,
                    "mitre_techniques": incident.mitre_techniques,
                    "correlation_explanation": incident.correlation_explanation,
                },
            }
        )
        for d in dets:
            add_edge(
                inc_nid,
                f"detection:{d.detection_id}",
                "groups_detection",
                f"Incident {incident.incident_id} groups detection {d.rule_id}",
                0.95,
            )

    return {"nodes": nodes, "edges": edges}
