from collections import Counter
from datetime import timezone
import json
from pathlib import Path
from typing import Any, Dict, List
import uuid
from datetime import datetime

from reportlab.graphics.charts.barcharts import HorizontalBarChart
from reportlab.graphics.shapes import Circle, Drawing, Line, Rect, String
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.entities import (
    Detection,
    IOC,
    Incident,
    InvestigationMessage,
    InvestigationSession,
    Report,
)
from app.services.correlation.graph_builder import build_relationship_graph
from app.services.mitre.mitre_service import get_incident_mitre_mappings
from app.services.timeline.timeline_service import build_incident_timeline


def _iso(dt) -> str:
    if dt is None:
        return ""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return dt.isoformat()


def build_incident_report_payload(db: Session, incident: Incident) -> Dict[str, Any]:
    timeline = build_incident_timeline(db, incident)
    event_ids = {item["event_id"] for item in timeline}

    all_dets = db.query(Detection).order_by(Detection.event_timestamp.asc()).all()
    related_dets = [
        d for d in all_dets if any(eid in event_ids for eid in (d.evidence_event_ids or []))
    ]

    iocs = db.query(IOC).filter(IOC.incident_id == incident.id).all()
    mitre_mappings = get_incident_mitre_mappings(db, incident)
    graph = build_relationship_graph(db, incident=incident)

    cat_counts = Counter(item["event_category"] for item in timeline)
    sev_counts = Counter(item["severity"] for item in timeline)

    latest_session = (
        db.query(InvestigationSession)
        .filter(InvestigationSession.incident_id == incident.id)
        .order_by(InvestigationSession.created_at.desc())
        .first()
    )
    ai_summary = None
    if latest_session:
        latest_msg = (
            db.query(InvestigationMessage)
            .filter(
                InvestigationMessage.session_id == latest_session.id,
                InvestigationMessage.role == "assistant",
            )
            .order_by(InvestigationMessage.created_at.desc())
            .first()
        )
        if latest_msg:
            ai_summary = {
                "provider": latest_session.provider,
                "model_name": latest_session.model_name,
                "is_llm_generated": latest_msg.is_llm_generated,
                "is_suggestion": latest_msg.is_suggestion,
                "content": latest_msg.content,
                "structured_payload": latest_msg.structured_payload,
                "evidence_refs": latest_msg.evidence_refs,
            }

    return {
        "report_metadata": {
            "generated_at_utc": datetime.now(timezone.utc).isoformat(),
            "system": "AI-Assisted Security Event Correlation & Incident Investigation System",
            "provenance": incident.provenance,
        },
        "1_incident_identification": {
            "incident_id": incident.incident_id,
            "title": incident.title,
            "provenance": incident.provenance,
        },
        "2_incident_summary": incident.description,
        "3_severity_and_status": {
            "severity": incident.severity,
            "status": incident.status,
        },
        "4_observed_window_utc": {
            "first_observed": _iso(incident.first_observed),
            "last_observed": _iso(incident.last_observed),
        },
        "5_affected_accounts_and_systems": {
            "affected_users": incident.affected_users or [],
            "affected_hosts": incident.affected_hosts or [],
            "source_ips": incident.source_ips or [],
            "destination_ips": incident.destination_ips or [],
        },
        "6_evidence_overview": {
            "total_linked_events": len(timeline),
            "total_related_detections": len(related_dets),
            "total_extracted_iocs": len(iocs),
            "events_by_category": dict(cat_counts),
            "events_by_severity": dict(sev_counts),
            "relationship_graph_summary": {
                "node_count": len(graph["nodes"]),
                "edge_count": len(graph["edges"]),
            },
        },
        "7_chronological_timeline": [
            {
                "timestamp": item["timestamp"],
                "event_id": item["event_id"],
                "category": item["event_category"],
                "action": item["event_action"],
                "outcome": item["event_outcome"],
                "hostname": item["hostname"],
                "username": item["username"],
                "source_ip": item["source_ip"],
                "severity": item["severity"],
                "description": item["description"],
            }
            for item in timeline
        ],
        "8_related_detections": [
            {
                "detection_id": d.detection_id,
                "rule_id": d.rule_id,
                "detection_name": d.detection_name,
                "severity": d.severity,
                "confidence": d.confidence,
                "triggered_conditions": d.triggered_conditions,
                "evidence_event_ids": d.evidence_event_ids,
                "explanation": d.explanation,
            }
            for d in related_dets
        ],
        "9_correlation_explanation": incident.correlation_explanation,
        "10_ioc_list": [
            {
                "ioc_type": i.ioc_type,
                "ioc_value": i.ioc_value,
                "context_classification": i.context_classification,
                "is_private_or_internal": i.is_private_or_internal,
                "extraction_method": i.extraction_method,
            }
            for i in iocs
        ],
        "11_mitre_attack_mapping": mitre_mappings,
        "12_ai_assisted_investigation_summary": ai_summary
        or {
            "status": "not_generated",
            "note": "No investigation assistant summary has been generated for this incident yet.",
        },
        "13_recommended_investigation_steps": incident.recommended_actions or [],
        "14_analyst_notes": [
            {
                "author": n.author,
                "created_at": _iso(n.created_at),
                "content": n.content,
            }
            for n in incident.notes
        ],
        "15_evidence_references": sorted(event_ids),
    }


def _build_category_chart_drawing(cat_counts: Dict[str, int]) -> Drawing:
    drawing = Drawing(480, 125)
    drawing.add(Rect(0, 0, 480, 125, fillColor=colors.HexColor("#F8FAFC"), strokeColor=colors.HexColor("#CBD5E1"), strokeWidth=0.5))
    drawing.add(String(12, 108, "Event Category Breakdown", fontSize=9, fillColor=colors.HexColor("#0F1E36"), fontName="Helvetica-Bold"))
    if not cat_counts:
        drawing.add(String(12, 60, "No events recorded.", fontSize=8, fillColor=colors.HexColor("#64748B")))
        return drawing

    labels = list(cat_counts.keys())[:6]
    values = [cat_counts[k] for k in labels]
    chart = HorizontalBarChart()
    chart.x = 110
    chart.y = 14
    chart.width = 340
    chart.height = 84
    chart.data = [values]
    chart.categoryAxis.categoryNames = labels
    chart.categoryAxis.labels.fontSize = 7.5
    chart.valueAxis.valueMin = 0
    chart.valueAxis.labels.fontSize = 7.5
    chart.bars[0].fillColor = colors.HexColor("#25578A")
    drawing.add(chart)
    return drawing


def _build_timeline_track_drawing(timeline: List[Dict[str, Any]]) -> Drawing:
    drawing = Drawing(480, 90)
    drawing.add(Rect(0, 0, 480, 90, fillColor=colors.HexColor("#F8FAFC"), strokeColor=colors.HexColor("#CBD5E1"), strokeWidth=0.5))
    drawing.add(String(12, 74, "Chronological Incident Progression (Sequence Markers)", fontSize=9, fillColor=colors.HexColor("#0F1E36"), fontName="Helvetica-Bold"))
    if not timeline:
        drawing.add(String(12, 40, "No timeline events recorded.", fontSize=8, fillColor=colors.HexColor("#64748B")))
        return drawing

    drawing.add(Line(24, 42, 456, 42, strokeColor=colors.HexColor("#94A3B8"), strokeWidth=1.5))
    sample = timeline[:10]
    count = len(sample)
    sev_colors = {
        "critical": colors.HexColor("#B91C1C"),
        "high": colors.HexColor("#C2410C"),
        "medium": colors.HexColor("#B45309"),
        "low": colors.HexColor("#0369A1"),
        "info": colors.HexColor("#475569"),
    }
    for idx, item in enumerate(sample):
        x = 34 if count == 1 else 34 + (412 * idx) / (count - 1)
        col = sev_colors.get(str(item.get("severity", "info")).lower(), colors.HexColor("#475569"))
        drawing.add(Circle(x, 42, 4.5, fillColor=col, strokeColor=colors.white, strokeWidth=1))
        short_act = str(item.get("action", ""))[:10]
        drawing.add(String(x - 16, 22 if idx % 2 == 0 else 54, short_act, fontSize=6.5, fillColor=colors.HexColor("#1E293B")))
    return drawing


def _render_pdf(payload: Dict[str, Any], output_path: Path) -> None:
    doc = SimpleDocTemplate(str(output_path), pagesize=letter, leftMargin=42, rightMargin=42, topMargin=42, bottomMargin=42)
    styles = getSampleStyleSheet()
    h1 = ParagraphStyle("H1", parent=styles["Heading1"], fontSize=16, textColor=colors.HexColor("#0F1E36"), spaceAfter=4)
    h2 = ParagraphStyle("H2", parent=styles["Heading2"], fontSize=11, textColor=colors.HexColor("#172B4D"), spaceBefore=12, spaceAfter=4)
    body = ParagraphStyle("Body", parent=styles["BodyText"], fontSize=9, leading=13, textColor=colors.HexColor("#1E293B"))
    mono = ParagraphStyle("Mono", parent=styles["Code"], fontSize=8, leading=11)

    def esc(val: Any) -> str:
        return str(val or "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

    story: List[Any] = []
    ident = payload["1_incident_identification"]
    sev_status = payload["3_severity_and_status"]
    window = payload["4_observed_window_utc"]
    affected = payload["5_affected_accounts_and_systems"]
    ev_overview = payload["6_evidence_overview"]

    story.append(Paragraph("Security Incident Investigation Report", h1))
    story.append(
        Paragraph(
            f"<b>{esc(ident['incident_id'])}</b> — {esc(ident['title'])}",
            body,
        )
    )
    story.append(
        Paragraph(
            f"Data Provenance: <b>{esc(ident['provenance']).upper()}</b> | "
            f"Generated (UTC): {esc(payload['report_metadata']['generated_at_utc'])}",
            body,
        )
    )
    story.append(Spacer(1, 8))

    summary_table = Table(
        [
            ["Severity", esc(sev_status["severity"]).upper(), "Status", esc(sev_status["status"])],
            ["First Observed (UTC)", esc(window["first_observed"]), "Last Observed (UTC)", esc(window["last_observed"])],
            ["Affected Users", esc(", ".join(affected["affected_users"]) or "None"), "Affected Hosts", esc(", ".join(affected["affected_hosts"]) or "None")],
            ["Source IPs", esc(", ".join(affected["source_ips"]) or "None"), "Destination IPs", esc(", ".join(affected["destination_ips"]) or "None")],
            ["Linked Events / Alerts", f"{ev_overview['total_linked_events']} events / {ev_overview['total_related_detections']} alerts", "Relationship Graph", f"{ev_overview['relationship_graph_summary']['node_count']} nodes / {ev_overview['relationship_graph_summary']['edge_count']} edges"],
        ],
        colWidths=[115, 145, 115, 145],
    )
    summary_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#F1F5F9")),
                ("BACKGROUND", (2, 0), (2, -1), colors.HexColor("#F1F5F9")),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]
        )
    )
    story.append(summary_table)
    story.append(Spacer(1, 8))

    # Visual charts in PDF
    story.append(_build_category_chart_drawing(ev_overview.get("events_by_category", {})))
    story.append(Spacer(1, 6))
    story.append(_build_timeline_track_drawing(payload.get("7_chronological_timeline", [])))

    story.append(Paragraph("Incident Summary &amp; Correlation Basis", h2))
    story.append(Paragraph(esc(payload["2_incident_summary"]), body))
    story.append(Paragraph(f"<b>Correlation Rationale:</b> {esc(payload['9_correlation_explanation'])}", body))

    story.append(Paragraph("Chronological Evidence Timeline", h2))
    tl_rows = [["UTC Timestamp", "Event ID", "Category / Action", "User / Host", "Severity"]]
    for item in payload["7_chronological_timeline"][:40]:
        tl_rows.append(
            [
                esc(item["timestamp"]),
                esc(item["event_id"]),
                esc(f"{item['category']}: {item['action']}"),
                esc(f"{item['username'] or '-'} @ {item['hostname'] or '-'}"),
                esc(item["severity"]),
            ]
        )
    if len(tl_rows) > 1:
        tl_table = Table(tl_rows, colWidths=[125, 85, 130, 120, 60])
        tl_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F1E36")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
                    ("FONTSIZE", (0, 0), (-1, -1), 7.5),
                ]
            )
        )
        story.append(tl_table)

    story.append(Paragraph("Detection Evidence &amp; MITRE ATT&amp;CK Mapping", h2))
    for d in payload["8_related_detections"]:
        story.append(
            Paragraph(
                f"<b>{esc(d['detection_id'])}</b> [{esc(d['rule_id'])}] {esc(d['detection_name'])} "
                f"(Severity: {esc(d['severity'])}, Confidence: {d['confidence']}) — {esc(d['explanation'])}",
                body,
            )
        )
    for m in payload["11_mitre_attack_mapping"]:
        story.append(
            Paragraph(
                f"MITRE <b>{esc(m['technique_id'])} ({esc(m['name'])})</b> [{esc(m['tactic'])}]: "
                f"{esc(m['mapping_explanation'])}",
                body,
            )
        )

    story.append(Paragraph("IOC Summary", h2))
    for ioc in payload["10_ioc_list"][:40]:
        priv = "Observed Internal/Context" if ioc["is_private_or_internal"] else "External Observed Indicator"
        story.append(
            Paragraph(
                f"[{esc(ioc['ioc_type'])}] <font face='Courier'>{esc(ioc['ioc_value'])}</font> "
                f"({esc(ioc['context_classification'])}, {priv})",
                body,
            )
        )

    ai = payload["12_ai_assisted_investigation_summary"]
    story.append(Paragraph("AI-Assisted Investigation Findings (Advisory — Requires Analyst Verification)", h2))
    sp = ai.get("structured_payload") if isinstance(ai.get("structured_payload"), dict) else None
    if sp and sp.get("report_type") in {"local_evidence_investigation", "huggingface_ai_investigation"}:
        story.append(
            Paragraph(
                f"<i>Model: {esc(ai.get('model_name'))} | Provider: {esc(ai.get('provider'))}</i>",
                body,
            )
        )
        if sp.get("executive_summary"):
            story.append(Paragraph(f"<b>Executive Summary:</b> {esc(sp['executive_summary'])}", body))
        if sp.get("suspicious_activity_analysis"):
            story.append(Paragraph(f"<b>Suspicious Activity Analysis:</b> {esc(sp['suspicious_activity_analysis'])}", body))
        for fnd in sp.get("evidence_linked_findings") or []:
            story.append(
                Paragraph(
                    f"<b>Finding [{esc(fnd.get('severity'))}]: {esc(fnd.get('title'))}</b> — "
                    f"{esc(fnd.get('analysis'))} (Evidence: {esc(', '.join(fnd.get('event_ids') or []))})",
                    body,
                )
            )
        for hyp in sp.get("possible_attack_hypotheses") or []:
            story.append(
                Paragraph(
                    f"<b>AI Hypothesis [{esc(hyp.get('confidence'))}]:</b> {esc(hyp.get('hypothesis'))} — "
                    f"{esc(hyp.get('rationale'))} (Support: {esc(', '.join(hyp.get('supporting_event_ids') or []))})",
                    body,
                )
            )
        for gap in sp.get("evidence_gaps_and_limitations") or []:
            story.append(Paragraph(f"• <i>Gap/Limitation:</i> {esc(gap)}", body))
    elif ai.get("content"):
        story.append(
            Paragraph(
                f"<i>Model: {esc(ai.get('model_name'))} | Provider: {esc(ai.get('provider'))}</i><br/>"
                + esc(ai["content"]).replace("\n", "<br/>"),
                body,
            )
        )
    else:
        story.append(Paragraph(esc(ai.get("note", "Not generated.")), body))

    story.append(Paragraph("Analyst Conclusions &amp; Recommended Actions", h2))
    for note in payload["14_analyst_notes"]:
        story.append(Paragraph(f"[{esc(note['created_at'])}] <b>{esc(note['author'])}</b>: {esc(note['content'])}", body))
    if not payload["14_analyst_notes"]:
        story.append(Paragraph("No analyst conclusions/notes recorded yet.", body))
    for step in payload["13_recommended_investigation_steps"]:
        story.append(Paragraph(f"- {esc(step)}", body))

    story.append(Paragraph("Evidence References", h2))
    story.append(Paragraph(esc(", ".join(payload["15_evidence_references"]) or "None"), mono))

    doc.build(story)


def generate_incident_report(
    db: Session,
    incident: Incident,
    *,
    report_format: str = "json",
    generated_by: str = "analyst",
) -> Report:
    fmt = report_format.lower().strip()
    if fmt not in {"json", "pdf"}:
        raise ValueError("report_format must be 'json' or 'pdf'")

    settings = get_settings()
    reports_dir = settings.resolve_path(settings.reports_dir)
    reports_dir.mkdir(parents=True, exist_ok=True)

    payload = build_incident_report_payload(db, incident)
    report_id = f"rep-{uuid.uuid4().hex[:12]}"
    file_path = (reports_dir / f"{incident.incident_id}_{report_id}.{fmt}").resolve()

    if fmt == "json":
        file_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    else:
        _render_pdf(payload, file_path)

    report = Report(
        report_id=report_id,
        incident_id=incident.id,
        report_format=fmt,
        file_path=str(file_path),
        generated_by=generated_by,
        summary_snapshot={
            "incident_id": incident.incident_id,
            "severity": incident.severity,
            "status": incident.status,
            "event_count": payload["6_evidence_overview"]["total_linked_events"],
            "detection_count": payload["6_evidence_overview"]["total_related_detections"],
        },
    )
    db.add(report)
    db.commit()
    db.refresh(report)
    return report
