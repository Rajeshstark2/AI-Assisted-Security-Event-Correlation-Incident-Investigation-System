from collections import Counter
from typing import Any, Dict, List

from sqlalchemy.orm import Session

from app.models.entities import Detection, DetectionRule, Incident, MitreTechnique
from app.services.reference_seed import ensure_reference_data

ENTERPRISE_TACTICS_ORDER = [
    "Initial Access",
    "Execution",
    "Persistence",
    "Privilege Escalation",
    "Credential Access",
    "Command and Control",
    "Exfiltration",
]

# Documented mapping of techniques to canonical Enterprise Tactics for matrix columns
TECHNIQUE_PRIMARY_TACTIC = {
    "T1078": "Initial Access",
    "T1059": "Execution",
    "T1059.001": "Execution",
    "T1059.004": "Execution",
    "T1548": "Privilege Escalation",
    "T1110": "Credential Access",
    "T1003": "Credential Access",
    "T1071": "Command and Control",
    "T1105": "Command and Control",
    "T1041": "Exfiltration",
}


def get_mitre_overview(db: Session) -> Dict[str, Any]:
    ensure_reference_data(db)
    techniques = db.query(MitreTechnique).order_by(MitreTechnique.technique_id.asc()).all()
    rules = db.query(DetectionRule).all()
    detections = db.query(Detection).all()
    incidents = db.query(Incident).all()

    rules_by_tech: Dict[str, List[DetectionRule]] = {}
    for r in rules:
        if r.mitre_technique_id:
            rules_by_tech.setdefault(r.mitre_technique_id, []).append(r)

    dets_by_tech: Dict[str, List[Detection]] = {}
    for d in detections:
        if d.mitre_technique_id:
            dets_by_tech.setdefault(d.mitre_technique_id, []).append(d)

    # Map event_id -> list of incidents containing that event
    incidents_by_event: Dict[str, List[Incident]] = {}
    for inc in incidents:
        for link in inc.event_links:
            incidents_by_event.setdefault(link.event.event_id, []).append(inc)

    output: List[Dict[str, Any]] = []
    matrix_columns: Dict[str, List[Dict[str, Any]]] = {tactic: [] for tactic in ENTERPRISE_TACTICS_ORDER}

    for tech in techniques:
        mapped_dets = dets_by_tech.get(tech.technique_id, [])
        mapped_rules = rules_by_tech.get(tech.technique_id, [])
        evidence_ids: List[str] = []
        assoc_incidents_map: Dict[str, Dict[str, Any]] = {}
        sev_counts = Counter()

        for d in mapped_dets:
            sev_counts[d.severity] += 1
            for eid in d.evidence_event_ids or []:
                if eid not in evidence_ids:
                    evidence_ids.append(eid)
                for inc in incidents_by_event.get(eid, []):
                    assoc_incidents_map[inc.incident_id] = {
                        "incident_id": inc.incident_id,
                        "title": inc.title,
                        "severity": inc.severity,
                        "status": inc.status,
                    }

        primary_tactic = TECHNIQUE_PRIMARY_TACTIC.get(
            tech.technique_id, tech.tactic.split("/")[0].strip()
        )
        if primary_tactic not in matrix_columns:
            matrix_columns[primary_tactic] = []

        rule_ids = [r.rule_id for r in mapped_rules]
        tech_entry = {
            "technique_id": tech.technique_id,
            "name": tech.name,
            "tactic": tech.tactic,
            "primary_tactic": primary_tactic,
            "is_subtechnique": "." in tech.technique_id,
            "description": tech.description,
            "url": tech.url,
            "data_source": tech.data_source,
            "mapped_rules": [
                {"rule_id": r.rule_id, "name": r.name, "category": r.category, "enabled": r.enabled}
                for r in mapped_rules
            ],
            "detection_count": len(mapped_dets),
            "severity_distribution": dict(sev_counts),
            "associated_incidents": list(assoc_incidents_map.values()),
            "mapping_explanation": (
                f"Backed by rule(s) {', '.join(rule_ids)}."
                if rule_ids
                else "Reference technique in MITRE ATT&CK Enterprise catalog; no active rule currently mapped."
            ),
            "detections": [
                {
                    "detection_id": d.detection_id,
                    "rule_id": d.rule_id,
                    "detection_name": d.detection_name,
                    "severity": d.severity,
                    "evidence_event_ids": d.evidence_event_ids,
                    "mapping_note": (
                        "Candidate technique relationship derived from rule metadata; "
                        "requires analyst verification against raw evidence."
                    ),
                }
                for d in mapped_dets
            ],
            "supporting_evidence_ids": evidence_ids,
        }
        output.append(tech_entry)
        matrix_columns[primary_tactic].append(tech_entry)

    return {
        "knowledge_base": {
            "name": "MITRE ATT&CK Enterprise",
            "version": "v16 Reference Subset",
            "source_url": "https://attack.mitre.org/",
            "rule_backed_techniques": sum(1 for t in output if len(t["mapped_rules"]) > 0),
            "detected_techniques": sum(1 for t in output if t["detection_count"] > 0),
        },
        "tactics_order": list(matrix_columns.keys()),
        "matrix": [
            {"tactic": tactic, "techniques": matrix_columns[tactic]}
            for tactic in matrix_columns
        ],
        "techniques": output,
    }


def get_incident_mitre_mappings(db: Session, incident: Incident) -> List[Dict[str, Any]]:
    ensure_reference_data(db)
    tech_ids = incident.mitre_techniques or []
    if not tech_ids:
        return []

    techniques = {
        t.technique_id: t
        for t in db.query(MitreTechnique).filter(MitreTechnique.technique_id.in_(tech_ids)).all()
    }
    all_dets = db.query(Detection).all()
    incident_event_ids = {link.event.event_id for link in incident.event_links}

    mappings: List[Dict[str, Any]] = []
    for tid in tech_ids:
        tech = techniques.get(tid)
        if not tech:
            continue
        matching_dets = [
            d
            for d in all_dets
            if d.mitre_technique_id == tid
            and any(eid in incident_event_ids for eid in (d.evidence_event_ids or []))
        ]
        evidence_ids = sorted(
            {eid for d in matching_dets for eid in (d.evidence_event_ids or []) if eid in incident_event_ids}
        )
        mappings.append(
            {
                "technique_id": tech.technique_id,
                "name": tech.name,
                "tactic": tech.tactic,
                "url": tech.url,
                "detection_rules": sorted({d.rule_id for d in matching_dets}),
                "supporting_evidence": evidence_ids,
                "mapping_explanation": (
                    f"Mapped via rule(s) {', '.join(sorted({d.rule_id for d in matching_dets})) or 'N/A'} "
                    f"based on {len(evidence_ids)} evidence event(s). Rule match indicates candidate behavior, "
                    f"not confirmed adversarial intent without analyst validation."
                ),
            }
        )
    return mappings
