import ipaddress
import os
from pathlib import Path
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from app.models.entities import Detection, IncidentEvent, SecurityEvent

PRIVATE_OR_LOCAL_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("0.0.0.0/8"),
)

DOCUMENTATION_TEST_NETS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)


def classify_ip_scope(ip_str: str) -> str:
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return "invalid"
    if ip_obj.version == 4:
        if any(ip_obj in net for net in PRIVATE_OR_LOCAL_NETS):
            return "private_or_local"
        if any(ip_obj in net for net in DOCUMENTATION_TEST_NETS):
            return "documentation_test_net"
        if ip_obj.is_multicast or ip_obj.is_reserved:
            return "reserved"
        return "public_routable"
    if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_multicast:
        return "private_or_local"
    return "public_routable"


def build_geoip_threat_summary(
    db: Session,
    *,
    events: Optional[List[SecurityEvent]] = None,
) -> Dict[str, Any]:
    """
    Build geographic threat distribution strictly from validated GeoIP lookups.
    Never infers or fabricates coordinates for private, reserved, or RFC 5737 test-net IPs.
    """
    if events is None:
        events = db.query(SecurityEvent).all()

    mmdb_path = os.environ.get("GEOIP_MMDB_PATH", "").strip()
    mmdb_exists = bool(mmdb_path and Path(mmdb_path).exists())

    # Map event_id -> incident_ids for context
    inc_by_event_pk: Dict[int, List[str]] = {}
    for link in db.query(IncidentEvent).all():
        if link.incident:
            inc_by_event_pk.setdefault(link.event_id, []).append(link.incident.incident_id)

    # Identify events linked to detections for suspicious weighting
    detected_event_ids = {
        eid
        for d in db.query(Detection).all()
        for eid in (d.evidence_event_ids or [])
    }

    ip_stats: Dict[str, Dict[str, Any]] = {}
    for ev in events:
        if not ev.source_ip:
            continue
        ip = ev.source_ip.strip()
        scope = classify_ip_scope(ip)
        entry = ip_stats.setdefault(
            ip,
            {
                "ip": ip,
                "scope": scope,
                "event_count": 0,
                "detected_event_count": 0,
                "incident_ids": set(),
            },
        )
        entry["event_count"] += 1
        if ev.event_id in detected_event_ids:
            entry["detected_event_count"] += 1
        for iid in inc_by_event_pk.get(ev.id, []):
            entry["incident_ids"].add(iid)

    private_count = sum(1 for v in ip_stats.values() if v["scope"] == "private_or_local")
    doc_count = sum(1 for v in ip_stats.values() if v["scope"] == "documentation_test_net")
    public_entries = [v for v in ip_stats.values() if v["scope"] == "public_routable"]

    locations: List[Dict[str, Any]] = []
    unresolved_public = len(public_entries)

    if mmdb_exists and public_entries:
        try:
            import geoip2.database  # type: ignore

            with geoip2.database.Reader(mmdb_path) as reader:
                unresolved_public = 0
                for entry in public_entries:
                    try:
                        resp = reader.city(entry["ip"])
                        if resp.location.latitude is not None and resp.location.longitude is not None:
                            locations.append(
                                {
                                    "ip": entry["ip"],
                                    "country": resp.country.name or "Unknown",
                                    "country_code": resp.country.iso_code or "",
                                    "region": resp.subdivisions.most_specific.name or "",
                                    "lat": float(resp.location.latitude),
                                    "lon": float(resp.location.longitude),
                                    "event_count": entry["event_count"],
                                    "detected_event_count": entry["detected_event_count"],
                                    "incident_ids": sorted(entry["incident_ids"]),
                                    "approximate": True,
                                }
                            )
                        else:
                            unresolved_public += 1
                    except Exception:
                        unresolved_public += 1
        except ImportError:
            pass

    if not events:
        status_msg = "No security events ingested yet; geographic distribution is empty."
    elif len(locations) > 0:
        status_msg = f"Resolved {len(locations)} approximate public IP location(s) via GeoLite2."
    elif private_count + doc_count > 0 and not public_entries:
        status_msg = (
            f"No mappable public source IPs: {private_count} private/RFC1918 and "
            f"{doc_count} RFC 5737 documentation/lab IP(s) excluded to prevent fabricated geolocation."
        )
    elif not mmdb_exists:
        status_msg = (
            f"{len(public_entries)} public IP(s) observed, but no local GeoLite2 MMDB database "
            f"is configured (set GEOIP_MMDB_PATH to resolve approximate coordinates)."
        )
    else:
        status_msg = "No public IP coordinates could be resolved from the configured GeoIP database."

    return {
        "geoip_configured": mmdb_exists,
        "geoip_source": "maxmind_geolite2" if mmdb_exists else "none_configured",
        "status_message": status_msg,
        "ip_summary": {
            "total_unique_source_ips": len(ip_stats),
            "private_or_local": private_count,
            "documentation_test_net": doc_count,
            "public_routable": len(public_entries),
            "unresolved_public": unresolved_public,
            "resolved_locations": len(locations),
        },
        "locations": locations,
    }
