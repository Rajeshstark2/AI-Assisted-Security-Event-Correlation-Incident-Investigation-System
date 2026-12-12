from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
import uuid

from sqlalchemy.orm import Session

from app.models.entities import (
    Correlation,
    Detection,
    IOC,
    Incident,
    InvestigationMessage,
    InvestigationSession,
    ModelVersion,
    SecurityEvent,
)
from app.services.correlation.graph_builder import build_relationship_graph
from app.services.mitre.mitre_service import get_incident_mitre_mappings
from app.services.timeline.timeline_service import build_incident_timeline


class InferenceConfigError(ValueError):
    pass


def get_engine_status(db: Session) -> Dict[str, Any]:
    active_model = (
        db.query(ModelVersion)
        .filter(ModelVersion.is_active.is_(True))
        .order_by(ModelVersion.created_at.desc())
        .first()
    )
    return {
        "available": True,
        "status": "local_ready",
        "engine": "local_analytical_ml_engine",
        "runtime": "local_python_scikit_learn",
        "model": active_model.version_id if active_model else "rule_correlation_engine_v2",
        "ml_model_algorithm": active_model.algorithm if active_model else None,
        "ml_dataset": active_model.dataset_name if active_model else None,
        "external_api_used": False,
    }


# Keep backwards-compatible alias for any callers
check_hf_availability = get_engine_status


def build_incident_evidence_context(db: Session, incident: Incident) -> Dict[str, Any]:
    timeline = build_incident_timeline(db, incident)
    event_ids = [item["event_id"] for item in timeline]
    all_dets = db.query(Detection).order_by(Detection.event_timestamp.asc()).all()
    related_dets = [d for d in all_dets if any(eid in event_ids for eid in (d.evidence_event_ids or []))]
    iocs = db.query(IOC).filter(IOC.incident_id == incident.id).all()
    mitre = get_incident_mitre_mappings(db, incident)
    graph = build_relationship_graph(db, incident=incident)
    corr = db.query(Correlation).filter_by(id=incident.correlation_id).first() if incident.correlation_id else None

    # Gather ML predictions if present on linked SecurityEvent rows
    ev_rows = (
        db.query(SecurityEvent).filter(SecurityEvent.event_id.in_(event_ids)).all()
        if event_ids
        else []
    )
    ml_predictions = []
    for ev in ev_rows:
        if isinstance(ev.ml_prediction, dict) and ev.ml_prediction.get("applicable"):
            ml_predictions.append(
                {
                    "event_id": ev.event_id,
                    "predicted_label": ev.ml_prediction.get("predicted_label"),
                    "confidence": ev.ml_prediction.get("confidence"),
                    "model_version": ev.ml_prediction.get("model_version"),
                }
            )

    return {
        "incident": {
            "incident_id": incident.incident_id,
            "title": incident.title,
            "description": incident.description,
            "severity": incident.severity,
            "status": incident.status,
            "provenance": incident.provenance,
            "first_observed_utc": incident.first_observed.astimezone(timezone.utc).isoformat()
            if incident.first_observed.tzinfo
            else incident.first_observed.replace(tzinfo=timezone.utc).isoformat(),
            "last_observed_utc": incident.last_observed.astimezone(timezone.utc).isoformat()
            if incident.last_observed.tzinfo
            else incident.last_observed.replace(tzinfo=timezone.utc).isoformat(),
            "affected_users": incident.affected_users or [],
            "affected_hosts": incident.affected_hosts or [],
            "source_ips": incident.source_ips or [],
            "destination_ips": incident.destination_ips or [],
            "correlation_explanation": incident.correlation_explanation,
            "correlation_score": corr.correlation_score if corr else None,
            "contributing_factors": corr.contributing_factors if corr else [],
            "recommended_actions": incident.recommended_actions or [],
        },
        "detections": [
            {
                "detection_id": d.detection_id,
                "rule_id": d.rule_id,
                "name": d.detection_name,
                "category": d.category,
                "severity": d.severity,
                "confidence": d.confidence,
                "mitre_technique_id": d.mitre_technique_id,
                "triggered_conditions": d.triggered_conditions,
                "evidence_event_ids": d.evidence_event_ids,
                "explanation": d.explanation,
            }
            for d in related_dets
        ],
        "timeline_events": timeline[:60],
        "iocs": [
            {
                "type": i.ioc_type,
                "value": i.ioc_value,
                "is_private_or_internal": i.is_private_or_internal,
                "classification": i.context_classification,
                "extraction_method": i.extraction_method,
            }
            for i in iocs[:60]
        ],
        "mitre_mappings": mitre,
        "ml_predictions": ml_predictions,
        "graph": graph,
    }


def _derive_threat_classification(
    dets: List[Dict[str, Any]],
    ml_predictions: List[Dict[str, Any]],
) -> Dict[str, Any]:
    rule_ids = {d["rule_id"] for d in dets}
    categories = sorted({d["category"] for d in dets})
    ml_attack_labels = sorted(
        {p["predicted_label"] for p in ml_predictions if str(p.get("predicted_label", "")).upper() != "BENIGN"}
    )

    if {"RULE-AUTH-001", "RULE-AUTH-002"}.issubset(rule_ids) and (
        "RULE-PROC-001" in rule_ids or "RULE-CMD-001" in rule_ids or "RULE-NET-001" in rule_ids
    ):
        primary_class = "Multi-Stage Credential Compromise & Post-Authentication Activity"
    elif "RULE-AUTH-002" in rule_ids:
        primary_class = "Suspicious Authentication Success Following Failures"
    elif "RULE-AUTH-001" in rule_ids:
        primary_class = "Credential Brute-Force Attempt"
    elif "RULE-PROC-001" in rule_ids or "RULE-CMD-001" in rule_ids:
        primary_class = "Suspicious Host Execution / Credential Access"
    elif "RULE-NET-001" in rule_ids:
        primary_class = "Anomalous External Outbound Communication"
    elif ml_attack_labels:
        primary_class = f"ML Network-Flow Threat: {', '.join(ml_attack_labels)}"
    else:
        primary_class = "Correlated Security Activity (Rule-Derived)"

    return {
        "primary_classification": primary_class,
        "detection_categories": categories,
        "rule_ids": sorted(rule_ids),
        "ml_flow_classifications": ml_attack_labels,
        "ml_applicability_note": (
            f"{len(ml_predictions)} network-flow event(s) classified by trained CIC-IDS2017 model."
            if ml_predictions
            else "Network-flow ML classifier not applicable to host/authentication log schemas; classification relies on explainable rules and correlation."
        ),
    }


def _build_analytical_hypotheses(
    inc: Dict[str, Any],
    dets: List[Dict[str, Any]],
    iocs: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    rule_ids = {d["rule_id"] for d in dets}
    det_by_rule = {d["rule_id"]: d for d in dets}
    hypotheses: List[Dict[str, Any]] = []

    if "RULE-AUTH-001" in rule_ids and "RULE-AUTH-002" in rule_ids:
        ev_ids = sorted(
            set(det_by_rule["RULE-AUTH-001"]["evidence_event_ids"])
            | set(det_by_rule["RULE-AUTH-002"]["evidence_event_ids"])
        )
        hypotheses.append(
            {
                "hypothesis": "Potential Account Compromise via Repeated Credential Guessing",
                "confidence": "high",
                "rationale": (
                    "Repeated failed logins were followed by a successful authentication from the same source IP and account "
                    "within the correlation window, consistent with credential guessing or password reuse."
                ),
                "supporting_event_ids": ev_ids,
            }
        )
    if "RULE-PROC-001" in rule_ids or "RULE-CMD-001" in rule_ids:
        ev_ids = sorted(
            set(det_by_rule.get("RULE-PROC-001", {}).get("evidence_event_ids", []))
            | set(det_by_rule.get("RULE-CMD-001", {}).get("evidence_event_ids", []))
        )
        hypotheses.append(
            {
                "hypothesis": "Post-Access Interpreter Execution or Credential Enumeration",
                "confidence": "high" if "RULE-AUTH-002" in rule_ids else "medium",
                "rationale": (
                    "Suspicious shell/interpreter flags or sensitive credential targets (/etc/shadow, SAM/LSASS) were observed "
                    "on the correlated host."
                ),
                "supporting_event_ids": ev_ids,
            }
        )
    if "RULE-NET-001" in rule_ids:
        ext_ips = [i["value"] for i in iocs if i["type"] == "ipv4" and not i["is_private_or_internal"]]
        hypotheses.append(
            {
                "hypothesis": "Potential Outbound Staging, Reverse Shell, or C2 Egress",
                "confidence": "medium" if not ext_ips else "high",
                "rationale": (
                    f"Outbound connection met suspicious port/interpreter criteria targeting external IP(s): "
                    f"{', '.join(ext_ips) or 'external destination'}."
                ),
                "supporting_event_ids": det_by_rule["RULE-NET-001"]["evidence_event_ids"],
            }
        )
    if not hypotheses and dets:
        hypotheses.append(
            {
                "hypothesis": f"Correlated Rule Activity ({dets[0]['rule_id']})",
                "confidence": "medium",
                "rationale": inc["correlation_explanation"],
                "supporting_event_ids": dets[0]["evidence_event_ids"],
            }
        )
    return hypotheses


def _build_local_investigation_report(
    db: Session,
    context: Dict[str, Any],
    *,
    focus_question: Optional[str] = None,
) -> Dict[str, Any]:
    inc = context["incident"]
    dets = context["detections"]
    events = context["timeline_events"]
    iocs = context["iocs"]
    mitre = context["mitre_mappings"]
    ml_preds = context["ml_predictions"]
    graph = context["graph"]
    engine_info = get_engine_status(db)

    all_event_ids = [e["event_id"] for e in events]
    external_iocs = [i for i in iocs if not i["is_private_or_internal"]]
    internal_iocs = [i for i in iocs if i["is_private_or_internal"]]

    threat_cls = _derive_threat_classification(dets, ml_preds)
    hypotheses = _build_analytical_hypotheses(inc, dets, iocs)

    # Confirmed DB observations with exact event_id citations
    confirmed_obs: List[Dict[str, Any]] = [
        {
            "label": "Observed Time Span & Scope",
            "detail": (
                f"{inc['incident_id']} ({inc['severity']} severity, status={inc['status']}) spans "
                f"{len(events)} persisted event(s) from {inc['first_observed_utc']} to {inc['last_observed_utc']}."
            ),
            "event_ids": all_event_ids[:5],
        },
        {
            "label": "Affected Identities, Hosts & Network Endpoints",
            "detail": (
                f"Users: {', '.join(inc['affected_users']) or 'None'} | "
                f"Hosts: {', '.join(inc['affected_hosts']) or 'None'} | "
                f"Source IPs: {', '.join(inc['source_ips']) or 'None'} | "
                f"Destination IPs: {', '.join(inc['destination_ips']) or 'None'}."
            ),
            "event_ids": [],
        },
    ]
    for d in dets:
        confirmed_obs.append(
            {
                "label": f"Rule {d['rule_id']} ({d['severity']})",
                "detail": d["explanation"],
                "event_ids": list(d["evidence_event_ids"] or []),
            }
        )

    # Evidence-linked findings per detection
    findings = [
        {
            "title": f"{d['rule_id']}: {d['name']}",
            "severity": d["severity"],
            "confidence": d["confidence"],
            "analysis": d["explanation"],
            "conditions": d["triggered_conditions"],
            "event_ids": list(d["evidence_event_ids"] or []),
        }
        for d in dets
    ]

    # Severity reasoning
    severity_reasoning = (
        f"Assigned '{inc['severity'].upper()}' severity based on the highest-severity correlated detection among "
        f"{len(dets)} matched rule(s) ({', '.join(threat_cls['rule_ids']) or 'none'}) and correlation score "
        f"{inc['correlation_score'] if inc['correlation_score'] is not None else 'N/A'}."
    )

    # Suspicious activity narrative derived strictly from observed rules & timeline
    suspicious_parts = [inc["correlation_explanation"]]
    if focus_question:
        suspicious_parts.append(f"Analyst focus noted: '{focus_question}'.")
    if external_iocs:
        suspicious_parts.append(
            "Observed external indicators requiring analyst validation: "
            + ", ".join(f"{i['type']}={i['value']}" for i in external_iocs[:8])
            + "."
        )
    suspicious_analysis = " ".join(suspicious_parts)

    # Recommendations
    recommendations = list(inc.get("recommended_actions") or [])
    if external_iocs:
        recommendations.append(
            "Validate external indicators against authorized business partners or external threat intelligence: "
            + ", ".join(f"{i['type']}={i['value']}" for i in external_iocs[:6])
        )
    if not recommendations:
        recommendations.append("Review raw event logs on the Investigation Timeline and verify account activity with the owner.")

    # Evidence gaps & limitations
    gaps = [
        "Engine is deterministic and rule/correlation-driven (not a generative language model); hypotheses are derived from matched conditions and require analyst confirmation.",
        "Dataset contains normalized log records only; host volatile memory images, full packet captures, and live EDR process trees are absent.",
    ]
    if not ml_preds:
        gaps.append(
            "Trained CIC-IDS2017 network-flow classifier was not applied because linked events do not contain full network-flow statistics."
        )
    if not external_iocs:
        gaps.append("No external public IOCs were extracted; all indicators are internal/RFC1918 or account/host identifiers.")

    corr_score = inc["correlation_score"] if inc["correlation_score"] is not None else 0.5
    overall_conf = "high" if corr_score >= 0.75 and len(dets) >= 2 else ("medium" if dets else "low")

    exec_summary = (
        f"{inc['incident_id']} classified as '{threat_cls['primary_classification']}' ({inc['severity'].upper()} severity). "
        f"{len(dets)} explainable detection rule(s) matched across {len(events)} chronological event(s) affecting "
        f"{', '.join(inc['affected_hosts']) or 'unknown host'} (users: {', '.join(inc['affected_users']) or 'unknown'})."
    )

    return {
        "report_type": "local_evidence_investigation",
        "incident": {
            "incident_id": inc["incident_id"],
            "title": inc["title"],
            "severity": inc["severity"],
            "status": inc["status"],
            "provenance": inc["provenance"],
            "first_observed_utc": inc["first_observed_utc"],
            "last_observed_utc": inc["last_observed_utc"],
            "affected_users": inc["affected_users"],
            "affected_hosts": inc["affected_hosts"],
            "source_ips": inc["source_ips"],
            "destination_ips": inc["destination_ips"],
            "correlation_explanation": inc["correlation_explanation"],
            "correlation_score": inc["correlation_score"],
            "contributing_factors": inc["contributing_factors"],
        },
        "executive_summary": exec_summary,
        "threat_classification": threat_cls,
        "severity_reasoning": severity_reasoning,
        "attack_sequence": [
            {
                "event_id": ev["event_id"],
                "timestamp": ev["timestamp"],
                "category": ev["event_category"],
                "action": ev["event_action"],
                "outcome": ev["event_outcome"],
                "severity": ev["severity"],
                "hostname": ev["hostname"],
                "username": ev["username"],
                "source_ip": ev["source_ip"],
                "destination_ip": ev["destination_ip"],
                "destination_port": ev["destination_port"],
                "description": ev["description"],
                "detections": ev["detections"],
            }
            for ev in events
        ],
        "confirmed_observations": confirmed_obs,
        "suspicious_activity_analysis": suspicious_analysis,
        "evidence_linked_findings": findings,
        "possible_attack_hypotheses": hypotheses,
        "mitre_techniques": mitre,
        "ioc_summary": iocs,
        "ioc_counts": {
            "total": len(iocs),
            "external": len(external_iocs),
            "internal_or_context": len(internal_iocs),
        },
        "recommended_actions": recommendations,
        "evidence_gaps_and_limitations": gaps,
        "confidence_assessment": {
            "level": overall_conf,
            "correlation_score": inc["correlation_score"],
            "matched_rule_count": len(dets),
            "verified_event_count": len(events),
        },
        "graph": graph,
        "graph_summary": {
            "node_count": len(graph["nodes"]),
            "edge_count": len(graph["edges"]),
        },
        "metadata": {
            "engine": engine_info["engine"],
            "model_id": engine_info["model"],
            "provider": "local_python_rule_and_ml_engine",
            "external_api_used": False,
            "generated_at_utc": datetime.now(timezone.utc).isoformat(),
            "verified_event_count": len(all_event_ids),
        },
    }


def _report_to_summary_text(report: Dict[str, Any]) -> str:
    lines = [
        f"Local Evidence-Driven Investigation Report ({report['metadata']['engine']})",
        f"Classification: {report['threat_classification']['primary_classification']}",
        f"Executive Summary: {report['executive_summary']}",
        f"Severity Reasoning: {report['severity_reasoning']}",
    ]
    if report["possible_attack_hypotheses"]:
        lines.append("\nAnalytical Hypotheses (Requires Analyst Verification):")
        for h in report["possible_attack_hypotheses"]:
            lines.append(f"- [{h['confidence']}] {h['hypothesis']}: {h['rationale']}")
    if report["recommended_actions"]:
        lines.append("\nRecommended Actions:")
        for idx, act in enumerate(report["recommended_actions"], start=1):
            lines.append(f"{idx}. {act}")
    return "\n".join(lines).strip()


def run_investigation_assistant(
    db: Session,
    incident: Incident,
    *,
    focus_question: Optional[str] = None,
) -> Dict[str, Any]:
    context = build_incident_evidence_context(db, incident)
    if not context["timeline_events"]:
        raise InferenceConfigError(
            f"Incident {incident.incident_id} has no linked security events in the database to investigate."
        )

    report_payload = _build_local_investigation_report(db, context, focus_question=focus_question)
    all_cited = [e["event_id"] for e in context["timeline_events"]]

    session = InvestigationSession(
        session_id=f"inv-{uuid.uuid4().hex[:12]}",
        incident_id=incident.id,
        provider=report_payload["metadata"]["provider"],
        model_name=report_payload["metadata"]["model_id"],
    )
    db.add(session)
    db.flush()

    db.add(
        InvestigationMessage(
            session_id=session.id,
            role="assistant",
            content=_report_to_summary_text(report_payload),
            evidence_refs=all_cited,
            structured_payload=report_payload,
            is_suggestion=True,
            is_llm_generated=False,
        )
    )
    db.commit()
    db.refresh(session)

    return {
        "session_id": session.session_id,
        "incident_id": incident.incident_id,
        "provider": session.provider,
        "model_name": session.model_name,
        "is_llm_generated": False,
        "evidence_refs": all_cited,
        "report": report_payload,
    }


def get_latest_investigations_for_incident(db: Session, incident: Incident) -> List[Dict[str, Any]]:
    sessions = (
        db.query(InvestigationSession)
        .filter_by(incident_id=incident.id)
        .order_by(InvestigationSession.created_at.desc())
        .all()
    )
    results: List[Dict[str, Any]] = []
    for s in sessions:
        msg = (
            db.query(InvestigationMessage)
            .filter_by(session_id=s.id, role="assistant")
            .order_by(InvestigationMessage.created_at.desc())
            .first()
        )
        if msg and msg.structured_payload and msg.structured_payload.get("report_type") in {
            "local_evidence_investigation",
            "huggingface_ai_investigation",
        }:
            results.append(
                {
                    "session_id": s.session_id,
                    "provider": s.provider,
                    "model_name": s.model_name,
                    "created_at": s.created_at.isoformat(),
                    "evidence_refs": msg.evidence_refs,
                    "report": msg.structured_payload,
                }
            )
    return results
