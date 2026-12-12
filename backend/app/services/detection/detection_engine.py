from collections import defaultdict
from datetime import timedelta, timezone
import hashlib
import ipaddress
import json
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy.orm import Session

from app.models.entities import AppSetting, Detection, DetectionRule, SecurityEvent
from app.services.reference_seed import ensure_reference_data


RFC1918_OR_LOCAL_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("0.0.0.0/8"),
)


def _is_external_ip(ip_str: Optional[str]) -> bool:
    if not ip_str:
        return False
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip())
        if ip_obj.version == 4:
            if any(ip_obj in net for net in RFC1918_OR_LOCAL_NETS):
                return False
            return not ip_obj.is_multicast
        return not (ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_multicast)
    except ValueError:
        return False


def _ensure_utc(dt):
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _fingerprint(rule_id: str, event_ids: List[str]) -> str:
    payload = json.dumps({"rule_id": rule_id, "events": sorted(event_ids)}, sort_keys=True).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _create_detection_if_new(
    db: Session,
    *,
    rule: DetectionRule,
    evidence_events: List[SecurityEvent],
    triggered_conditions: List[str],
    explanation: str,
    confidence: float,
    severity_override: Optional[str] = None,
) -> Optional[Detection]:
    event_ids = [ev.event_id for ev in evidence_events]
    fp = _fingerprint(rule.rule_id, event_ids)
    if db.query(Detection).filter_by(fingerprint=fp).first():
        return None

    latest_ts = max(_ensure_utc(ev.event_timestamp) for ev in evidence_events)
    provenances = {ev.provenance for ev in evidence_events}
    provenance = "real_import" if "real_import" in provenances else next(iter(provenances), "real_import")

    det = Detection(
        detection_id=f"det-{fp[:12]}",
        rule_id=rule.rule_id,
        detection_name=rule.name,
        category=rule.category,
        severity=severity_override or rule.severity,
        confidence=round(confidence, 2),
        rule_match_status="matched",
        triggered_conditions=triggered_conditions,
        evidence_event_ids=event_ids,
        event_timestamp=latest_ts,
        mitre_technique_id=rule.mitre_technique_id,
        explanation=explanation,
        recommended_steps=list(rule.recommended_steps or []),
        fingerprint=fp,
        provenance=provenance,
    )
    db.add(det)
    db.flush()
    return det


def run_detection_engine(db: Session, *, provenance: Optional[str] = None) -> Dict[str, Any]:
    ensure_reference_data(db)

    rules = {r.rule_id: r for r in db.query(DetectionRule).filter_by(enabled=True).all()}
    det_settings_row = db.query(AppSetting).filter_by(key="detection").first()
    det_settings = det_settings_row.value if det_settings_row else {}

    query = db.query(SecurityEvent).order_by(SecurityEvent.event_timestamp.asc())
    if provenance:
        query = query.filter(SecurityEvent.provenance == provenance)
    events = query.all()

    created: List[Detection] = []
    if not events:
        return {"events_evaluated": 0, "detections_created": 0, "detections": []}

    # A. Brute-force authentication (RULE-AUTH-001)
    if "RULE-AUTH-001" in rules:
        rule = rules["RULE-AUTH-001"]
        cfg = rule.conditions_config or {}
        threshold = int(det_settings.get("brute_force_threshold", cfg.get("threshold", 5)))
        window_sec = int(det_settings.get("brute_force_window_seconds", cfg.get("window_seconds", 300)))

        auth_failures = [
            ev
            for ev in events
            if ev.event_category == "authentication" and ev.event_outcome == "failure"
        ]
        grouped: Dict[Tuple[str, str, str], List[SecurityEvent]] = defaultdict(list)
        for ev in auth_failures:
            key = (ev.hostname or "unknown-host", ev.username or "unknown-user", ev.source_ip or "unknown-ip")
            grouped[key].append(ev)

        for (host, user, src_ip), group_events in grouped.items():
            group_events.sort(key=lambda e: _ensure_utc(e.event_timestamp))
            left = 0
            window_matches: List[SecurityEvent] = []
            for right in range(len(group_events)):
                while (
                    _ensure_utc(group_events[right].event_timestamp)
                    - _ensure_utc(group_events[left].event_timestamp)
                ) > timedelta(seconds=window_sec):
                    left += 1
                span_events = group_events[left : right + 1]
                if len(span_events) >= threshold:
                    window_matches = span_events

            if window_matches:
                det = _create_detection_if_new(
                    db,
                    rule=rule,
                    evidence_events=window_matches,
                    triggered_conditions=[
                        f"failed_auth_count={len(window_matches)} >= threshold={threshold}",
                        f"window_seconds={window_sec}",
                        f"grouped_by=(host={host}, user={user}, source_ip={src_ip})",
                    ],
                    explanation=(
                        f"Observed {len(window_matches)} failed authentication attempts for account '{user}' "
                        f"on host '{host}' from source IP {src_ip} within {window_sec} seconds."
                    ),
                    confidence=min(0.96, 0.70 + 0.04 * len(window_matches)),
                )
                if det:
                    created.append(det)

    # B. Successful authentication following repeated failures (RULE-AUTH-002)
    if "RULE-AUTH-002" in rules:
        rule = rules["RULE-AUTH-002"]
        cfg = rule.conditions_config or {}
        prior_req = int(det_settings.get("prior_failures_threshold", cfg.get("prior_failures_threshold", 3)))
        window_sec = int(cfg.get("window_seconds", 600))

        by_user_ip: Dict[Tuple[str, str], List[SecurityEvent]] = defaultdict(list)
        for ev in events:
            if ev.event_category == "authentication":
                by_user_ip[(ev.username or "unknown-user", ev.source_ip or "unknown-ip")].append(ev)

        for (user, src_ip), pair_events in by_user_ip.items():
            pair_events.sort(key=lambda e: _ensure_utc(e.event_timestamp))
            for idx, ev in enumerate(pair_events):
                if ev.event_outcome != "success":
                    continue
                ev_ts = _ensure_utc(ev.event_timestamp)
                prior_failures = [
                    prev
                    for prev in pair_events[:idx]
                    if prev.event_outcome == "failure"
                    and (ev_ts - _ensure_utc(prev.event_timestamp)) <= timedelta(seconds=window_sec)
                ]
                if len(prior_failures) >= prior_req:
                    evidence = prior_failures + [ev]
                    det = _create_detection_if_new(
                        db,
                        rule=rule,
                        evidence_events=evidence,
                        triggered_conditions=[
                            f"prior_failures={len(prior_failures)} >= {prior_req}",
                            f"followed_by_success_event={ev.event_id}",
                            f"window_seconds={window_sec}",
                        ],
                        explanation=(
                            f"Account '{user}' authenticated successfully from {src_ip} on host '{ev.hostname or 'unknown'}' "
                            f"after {len(prior_failures)} failed attempts within {window_sec} seconds."
                        ),
                        confidence=0.92,
                    )
                    if det:
                        created.append(det)

    # C. Suspicious process execution (RULE-PROC-001)
    if "RULE-PROC-001" in rules:
        rule = rules["RULE-PROC-001"]
        cfg = rule.conditions_config or {}
        patterns = [p.lower() for p in cfg.get("suspicious_patterns", [])]
        for ev in events:
            cmd = (ev.process_command or "").lower()
            proc = (ev.process_name or "").lower()
            if not cmd and not proc:
                continue
            matched = [pat for pat in patterns if pat in cmd]
            if matched:
                det = _create_detection_if_new(
                    db,
                    rule=rule,
                    evidence_events=[ev],
                    triggered_conditions=[f"matched_command_pattern='{pat}'" for pat in matched],
                    explanation=(
                        f"Process '{ev.process_name or 'unknown'}' on host '{ev.hostname or 'unknown'}' "
                        f"executed command matching suspicious pattern(s): {', '.join(matched)}."
                    ),
                    confidence=0.88,
                )
                if det:
                    created.append(det)

    # D. Suspicious command activity (RULE-CMD-001)
    if "RULE-CMD-001" in rules:
        rule = rules["RULE-CMD-001"]
        cfg = rule.conditions_config or {}
        patterns = [p.lower() for p in cfg.get("patterns", [])]
        for ev in events:
            cmd = (ev.process_command or "").lower()
            if not cmd:
                continue
            matched = [pat for pat in patterns if pat in cmd]
            if matched:
                det = _create_detection_if_new(
                    db,
                    rule=rule,
                    evidence_events=[ev],
                    triggered_conditions=[f"matched_sensitive_target='{pat}'" for pat in matched],
                    explanation=(
                        f"Command executed by '{ev.username or 'unknown'}' on '{ev.hostname or 'unknown'}' "
                        f"referenced sensitive credential/elevation target(s): {', '.join(matched)}."
                    ),
                    confidence=0.89,
                )
                if det:
                    created.append(det)

    # E. Unusual outbound connections (RULE-NET-001)
    if "RULE-NET-001" in rules:
        rule = rules["RULE-NET-001"]
        cfg = rule.conditions_config or {}
        flagged_ports = {int(p) for p in cfg.get("flagged_ports", [4444, 5555, 6666, 1337, 31337, 9001, 8443, 8081])}
        bytes_threshold = int(cfg.get("high_bytes_threshold", 10_485_760))
        suspicious_net_procs = {"python", "python3", "bash", "sh", "powershell.exe", "pwsh", "nc", "ncat", "curl"}

        for ev in events:
            if not ev.destination_ip:
                continue
            if not _is_external_ip(ev.destination_ip):
                continue

            conditions: List[str] = [f"external_destination_ip={ev.destination_ip}"]
            extra = (ev.normalized_event or {}).get("extra", {})
            bytes_out = 0
            try:
                bytes_out = int(extra.get("bytes_out") or extra.get("BytesSent") or 0)
            except (TypeError, ValueError):
                bytes_out = 0

            proc_lower = (ev.process_name or "").lower()
            if ev.destination_port and ev.destination_port in flagged_ports:
                conditions.append(f"flagged_destination_port={ev.destination_port}")
            if bytes_out >= bytes_threshold:
                conditions.append(f"high_outbound_bytes={bytes_out} >= {bytes_threshold}")
            if proc_lower in suspicious_net_procs:
                conditions.append(f"interpreter_or_shell_process={ev.process_name}")

            # Require at least one concrete suspicious condition beyond mere external destination IP
            if len(conditions) >= 2:
                det = _create_detection_if_new(
                    db,
                    rule=rule,
                    evidence_events=[ev],
                    triggered_conditions=conditions,
                    explanation=(
                        f"Outbound connection from '{ev.hostname or 'unknown'}' to external IP "
                        f"{ev.destination_ip}:{ev.destination_port or '?'} triggered rule conditions: "
                        f"{', '.join(conditions[1:])}."
                    ),
                    confidence=0.82 if len(conditions) == 2 else 0.90,
                    severity_override="high" if len(conditions) >= 3 else rule.severity,
                )
                if det:
                    created.append(det)

    db.commit()
    return {
        "events_evaluated": len(events),
        "detections_created": len(created),
        "detections": [d.detection_id for d in created],
    }
