from collections import defaultdict
from datetime import timedelta, timezone
import hashlib
import json
from typing import Any, Dict, List, Optional, Set, Tuple

from sqlalchemy.orm import Session

from app.models.entities import (
    AppSetting,
    Correlation,
    Detection,
    EventRelationship,
    Incident,
    IncidentAudit,
    IncidentEvent,
    SecurityEvent,
)

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def _utc(dt):
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def _confidence_label(score: float) -> str:
    if score >= 0.8:
        return "high"
    if score >= 0.55:
        return "medium"
    return "low"


def _max_severity(severities: List[str]) -> str:
    if not severities:
        return "medium"
    return max(severities, key=lambda s: SEVERITY_ORDER.get(s, 0))


def _events_connection_factors(a: SecurityEvent, b: SecurityEvent, window_seconds: int) -> List[Tuple[str, float, str, str]]:
    """
    Return list of (relationship_type, weight, shared_key, reason) between two events within window.
    """
    dt_diff = abs((_utc(a.event_timestamp) - _utc(b.event_timestamp)).total_seconds())
    if dt_diff > window_seconds:
        return []

    factors: List[Tuple[str, float, str, str]] = []
    if a.username and b.username and a.username == b.username:
        factors.append(
            ("shared_username", 0.30, f"user:{a.username}", f"Same account '{a.username}' within {int(dt_diff)}s")
        )
    if a.hostname and b.hostname and a.hostname == b.hostname:
        factors.append(
            ("shared_hostname", 0.25, f"host:{a.hostname}", f"Same host '{a.hostname}' within {int(dt_diff)}s")
        )
    if a.source_ip and b.source_ip and a.source_ip == b.source_ip:
        factors.append(
            ("shared_source_ip", 0.20, f"src_ip:{a.source_ip}", f"Same source IP {a.source_ip} within {int(dt_diff)}s")
        )
    if a.destination_ip and b.destination_ip and a.destination_ip == b.destination_ip:
        factors.append(
            ("shared_destination_ip", 0.15, f"dst_ip:{a.destination_ip}", f"Same destination IP {a.destination_ip} within {int(dt_diff)}s")
        )
    if (
        a.event_category == "authentication"
        and b.event_category in {"process", "command", "network"}
        and a.hostname
        and a.hostname == b.hostname
        and _utc(b.event_timestamp) >= _utc(a.event_timestamp)
    ):
        factors.append(
            (
                "post_auth_activity",
                0.25,
                f"progression:{a.hostname}",
                f"{b.event_category.title()} activity occurred {int(dt_diff)}s after authentication event on '{a.hostname}'",
            )
        )
    return factors


def run_correlation_engine(db: Session, *, provenance: Optional[str] = None) -> Dict[str, Any]:
    corr_row = db.query(AppSetting).filter_by(key="correlation").first()
    corr_cfg = corr_row.value if corr_row else {}
    window_seconds = int(corr_cfg.get("window_seconds", 1800))
    min_score = float(corr_cfg.get("min_score_for_incident", 0.45))

    det_query = db.query(Detection).order_by(Detection.event_timestamp.asc())
    if provenance:
        det_query = det_query.filter(Detection.provenance == provenance)
    detections = det_query.all()

    if not detections:
        return {"correlations_created": 0, "incidents_created": 0, "correlation_ids": [], "incident_ids": []}

    ev_query = db.query(SecurityEvent)
    if provenance:
        ev_query = ev_query.filter(SecurityEvent.provenance == provenance)
    all_events = ev_query.all()
    events_by_id: Dict[str, SecurityEvent] = {e.event_id: e for e in all_events}

    # Build detection adjacency using Union-Find so related detections within window + shared anchors merge
    n = len(detections)
    parent = list(range(n))

    def find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: int, b: int) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[rb] = ra

    def det_entities(det: Detection) -> Tuple[Set[str], Set[str], Set[str], Set[str]]:
        users, hosts, src_ips, dst_ips = set(), set(), set(), set()
        for eid in det.evidence_event_ids:
            ev = events_by_id.get(eid)
            if not ev:
                continue
            if ev.username:
                users.add(ev.username)
            if ev.hostname:
                hosts.add(ev.hostname)
            if ev.source_ip:
                src_ips.add(ev.source_ip)
            if ev.destination_ip:
                dst_ips.add(ev.destination_ip)
        return users, hosts, src_ips, dst_ips

    det_meta = [det_entities(d) for d in detections]

    for i in range(n):
        u1, h1, s1, d1 = det_meta[i]
        t1 = _utc(detections[i].event_timestamp)
        for j in range(i + 1, n):
            t2 = _utc(detections[j].event_timestamp)
            if abs((t2 - t1).total_seconds()) > window_seconds:
                continue
            u2, h2, s2, d2 = det_meta[j]
            shared_users = u1 & u2
            shared_hosts = h1 & h2
            shared_src = s1 & s2
            shared_dst = d1 & d2

            # Require either (host + user), or (host + src_ip), or (user + src_ip), or (shared host/user across different categories)
            # Never group purely on a single IP across unrelated hosts/users.
            strong_link = bool(
                (shared_hosts and shared_users)
                or (shared_hosts and shared_src)
                or (shared_users and shared_src)
                or (shared_hosts and detections[i].category != detections[j].category)
                or (shared_dst and shared_hosts)
            )
            if strong_link:
                union(i, j)

    clusters: Dict[int, List[Detection]] = defaultdict(list)
    for idx, det in enumerate(detections):
        clusters[find(idx)].append(det)

    created_correlations: List[Correlation] = []
    created_incidents: List[Incident] = []

    for cluster_dets in clusters.values():
        cluster_event_ids: List[str] = []
        seen_eids: Set[str] = set()
        for d in cluster_dets:
            for eid in d.evidence_event_ids:
                if eid not in seen_eids and eid in events_by_id:
                    seen_eids.add(eid)
                    cluster_event_ids.append(eid)

        cluster_events = [events_by_id[eid] for eid in cluster_event_ids]
        if not cluster_events:
            continue
        cluster_events.sort(key=lambda e: _utc(e.event_timestamp))

        # Pull contextual events on the same (host, user) within window (e.g. related benign or context records)
        cluster_hosts = {e.hostname for e in cluster_events if e.hostname}
        cluster_users = {e.username for e in cluster_events if e.username}
        first_ts = _utc(cluster_events[0].event_timestamp)
        last_ts = _utc(cluster_events[-1].event_timestamp)

        for ev in all_events:
            if ev.event_id in seen_eids:
                continue
            ev_ts = _utc(ev.event_timestamp)
            if ev_ts < first_ts - timedelta(seconds=300) or ev_ts > last_ts + timedelta(seconds=300):
                continue
            if ev.hostname in cluster_hosts and ev.username in cluster_users:
                seen_eids.add(ev.event_id)
                cluster_events.append(ev)

        cluster_events.sort(key=lambda e: _utc(e.event_timestamp))
        cluster_event_ids = [e.event_id for e in cluster_events]
        det_ids = sorted(d.detection_id for d in cluster_dets)

        fp = hashlib.sha256(
            json.dumps({"dets": det_ids, "events": sorted(cluster_event_ids)}, sort_keys=True).encode("utf-8")
        ).hexdigest()
        if db.query(Correlation).filter_by(fingerprint=fp).first():
            continue

        # Compute pairwise EventRelationships and aggregate contributing factors
        relationships: List[EventRelationship] = []
        factor_totals: Dict[str, Dict[str, Any]] = {}
        pair_score_sum = 0.0

        for i in range(len(cluster_events)):
            for j in range(i + 1, len(cluster_events)):
                factors = _events_connection_factors(cluster_events[i], cluster_events[j], window_seconds)
                if not factors:
                    continue
                # Pick highest-weight primary relationship per pair, and record contributing factors
                best_rel = max(factors, key=lambda item: item[1])
                pair_weight = min(1.0, sum(f[1] for f in factors))
                pair_score_sum += pair_weight
                relationships.append(
                    EventRelationship(
                        source_event_id=cluster_events[i].event_id,
                        target_event_id=cluster_events[j].event_id,
                        relationship_type=best_rel[0],
                        reason="; ".join(f[3] for f in factors),
                        weight=round(pair_weight, 2),
                        shared_key=best_rel[2],
                    )
                )
                for rtype, weight, skey, reason in factors:
                    if rtype not in factor_totals:
                        factor_totals[rtype] = {"factor": rtype, "weight": weight, "detail": reason, "shared_key": skey}

        distinct_categories = {d.category for d in cluster_dets}
        multi_stage_bonus = 0.15 * max(0, len(distinct_categories) - 1)
        detection_bonus = min(0.35, 0.12 * len(cluster_dets))
        raw_score = min(0.99, round(sum(f["weight"] for f in factor_totals.values()) * 0.55 + multi_stage_bonus + detection_bonus, 2))
        if raw_score < min_score and len(cluster_dets) == 1:
            raw_score = max(raw_score, 0.48)

        contributing_factors = list(factor_totals.values())
        if len(distinct_categories) > 1:
            contributing_factors.append(
                {
                    "factor": "multi_stage_progression",
                    "weight": round(multi_stage_bonus, 2),
                    "detail": f"Correlated detections span multiple stages: {', '.join(sorted(distinct_categories))}",
                }
            )

        hosts = sorted({e.hostname for e in cluster_events if e.hostname})
        users = sorted({e.username for e in cluster_events if e.username})
        src_ips = sorted({e.source_ip for e in cluster_events if e.source_ip})
        dst_ips = sorted({e.destination_ip for e in cluster_events if e.destination_ip})
        mitres = sorted({d.mitre_technique_id for d in cluster_dets if d.mitre_technique_id})

        factor_summary = "; ".join(f["detail"] for f in contributing_factors) or "Grouped from detection evidence."
        explanation = (
            f"Correlated {len(cluster_dets)} detection(s) and {len(cluster_events)} event(s) "
            f"(score {raw_score:.2f}, confidence {_confidence_label(raw_score)}). "
            f"Connecting evidence: {factor_summary}."
        )
        title = (
            f"Correlated {' / '.join(sorted(distinct_categories))} activity"
            f"{f' on {hosts[0]}' if hosts else ''}"
            f"{f' (user: {users[0]})' if users else ''}"
        )

        provenances = {e.provenance for e in cluster_events}
        prov = "real_import" if "real_import" in provenances else next(iter(provenances), "real_import")

        correlation = Correlation(
            correlation_id=f"corr-{fp[:12]}",
            title=title[:250],
            correlation_score=raw_score,
            confidence_label=_confidence_label(raw_score),
            window_seconds=window_seconds,
            contributing_factors=contributing_factors,
            explanation=explanation,
            shared_entities={"hosts": hosts, "users": users, "source_ips": src_ips, "destination_ips": dst_ips},
            event_ids=cluster_event_ids,
            detection_ids=det_ids,
            fingerprint=fp,
            provenance=prov,
        )
        db.add(correlation)
        db.flush()

        for rel in relationships:
            rel.correlation_id = correlation.id
            db.add(rel)

        created_correlations.append(correlation)

        if raw_score >= min_score:
            existing_count = db.query(Incident).count()
            inc_code = f"INC-{existing_count + 1:04d}"
            while db.query(Incident).filter_by(incident_id=inc_code).first():
                existing_count += 1
                inc_code = f"INC-{existing_count + 1:04d}"

            rec_actions: List[str] = []
            for d in cluster_dets:
                for step in d.recommended_steps or []:
                    if step not in rec_actions:
                        rec_actions.append(step)

            incident = Incident(
                incident_id=inc_code,
                correlation_id=correlation.id,
                title=title[:250],
                description=(
                    f"Investigation case generated from {len(cluster_dets)} correlated detection(s) "
                    f"across {len(cluster_events)} event(s) involving hosts={hosts or ['unknown']}, "
                    f"users={users or ['unknown']}."
                ),
                severity=_max_severity([d.severity for d in cluster_dets]),
                status="New",
                first_observed=_utc(cluster_events[0].event_timestamp),
                last_observed=_utc(cluster_events[-1].event_timestamp),
                affected_users=users,
                affected_hosts=hosts,
                source_ips=src_ips,
                destination_ips=dst_ips,
                mitre_techniques=mitres,
                correlation_explanation=explanation,
                recommended_actions=rec_actions,
                provenance=prov,
            )
            db.add(incident)
            db.flush()

            det_by_event: Dict[str, int] = {}
            for d in cluster_dets:
                for eid in d.evidence_event_ids:
                    det_by_event.setdefault(eid, d.id)

            for ev in cluster_events:
                db.add(
                    IncidentEvent(
                        incident_id=incident.id,
                        event_id=ev.id,
                        detection_id=det_by_event.get(ev.event_id),
                        role="trigger" if ev.event_id in det_by_event else "context",
                    )
                )

            db.add(
                IncidentAudit(
                    incident_id=incident.id,
                    actor="correlation_engine",
                    action="incident_created",
                    previous_value=None,
                    new_value="New",
                    detail=f"Auto-grouped from correlation {correlation.correlation_id} (score={raw_score:.2f})",
                )
            )
            created_incidents.append(incident)

    db.commit()
    return {
        "correlations_created": len(created_correlations),
        "incidents_created": len(created_incidents),
        "correlation_ids": [c.correlation_id for c in created_correlations],
        "incident_ids": [i.incident_id for i in created_incidents],
    }
