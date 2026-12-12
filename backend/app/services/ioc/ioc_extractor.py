from datetime import timezone
import ipaddress
import re
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

from sqlalchemy.orm import Session

from app.models.entities import IOC, IncidentEvent, SecurityEvent

IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
URL_RE = re.compile(r"\bhttps?://[^\s'\"<>]+", re.IGNORECASE)
DOMAIN_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,24})\b", re.IGNORECASE)
SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
SHA1_RE = re.compile(r"\b[a-fA-F0-9]{40}\b")
MD5_RE = re.compile(r"\b[a-fA-F0-9]{32}\b")

BENIGN_INTERNAL_TLDS = {"local", "localhost", "internal", "corp", "lan", "home", "arpa"}


def _utc(dt):
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


RFC1918_OR_LOCAL_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("0.0.0.0/8"),
)


def _classify_ipv4(ip_str: str) -> Optional[Tuple[str, bool]]:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return None
    if ip_obj.version != 4:
        return None
    if any(ip_obj in net for net in RFC1918_OR_LOCAL_NETS):
        return ("private_rfc1918_or_local", True)
    return ("external_public", False)


def _is_valid_domain(domain: str) -> bool:
    lower = domain.lower().strip(".")
    if len(lower) > 253 or "." not in lower:
        return False
    # Ignore common file extensions mistaken for domains
    last_label = lower.rsplit(".", 1)[-1]
    if last_label in {"exe", "sh", "py", "ps1", "log", "json", "csv", "txt", "dll", "conf"}:
        return False
    return True


def extract_iocs_from_event(
    ev: SecurityEvent,
    incident_id: Optional[int] = None,
) -> List[Dict[str, object]]:
    """
    Extract validated IOC records from normalized fields and command/raw text.
    Never automatically labels private IPs or internal hostnames as malicious.
    """
    candidates: List[Tuple[str, str, str, bool, str]] = []
    # (ioc_type, ioc_value, context_classification, is_private_or_internal, method)

    for field_name, ip_val in [("source_ip", ev.source_ip), ("destination_ip", ev.destination_ip)]:
        if ip_val:
            classified = _classify_ipv4(ip_val.strip())
            if classified:
                ctx, is_priv = classified
                candidates.append(("ipv4", ip_val.strip(), ctx, is_priv, f"field:{field_name}"))

    if ev.username:
        candidates.append(("username", ev.username.strip(), "account_identifier", True, "field:username"))

    if ev.hostname:
        h = ev.hostname.strip()
        is_internal = "." not in h or h.rsplit(".", 1)[-1].lower() in BENIGN_INTERNAL_TLDS
        candidates.append(
            ("hostname", h, "internal_hostname" if is_internal else "fqdn_hostname", is_internal, "field:hostname")
        )

    if ev.process_name:
        candidates.append(("process_name", ev.process_name.strip(), "process_binary", True, "field:process_name"))

    # Inspect text fields (process_command + raw_event string values)
    text_blobs: List[str] = []
    if ev.process_command:
        text_blobs.append(ev.process_command)
    if isinstance(ev.raw_event, dict):
        for v in ev.raw_event.values():
            if isinstance(v, str):
                text_blobs.append(v)

    combined_text = "\n".join(text_blobs)
    if combined_text:
        for ip_match in set(IPV4_RE.findall(combined_text)):
            classified = _classify_ipv4(ip_match)
            if classified:
                ctx, is_priv = classified
                candidates.append(("ipv4", ip_match, ctx, is_priv, "regex:ipv4_text"))

        for url_match in set(URL_RE.findall(combined_text)):
            parsed = urlparse(url_match)
            if parsed.scheme in {"http", "https"} and parsed.netloc:
                candidates.append(("url", url_match, "network_url", False, "regex:url_text"))
                host_part = parsed.hostname
                if host_part and _is_valid_domain(host_part) and not IPV4_RE.fullmatch(host_part):
                    is_priv_dom = host_part.rsplit(".", 1)[-1].lower() in BENIGN_INTERNAL_TLDS
                    candidates.append(
                        ("domain", host_part.lower(), "internal_domain" if is_priv_dom else "external_domain", is_priv_dom, "parsed:url_host")
                    )

        for dom in set(DOMAIN_RE.findall(combined_text)):
            if _is_valid_domain(dom):
                is_priv_dom = dom.rsplit(".", 1)[-1].lower() in BENIGN_INTERNAL_TLDS
                candidates.append(
                    ("domain", dom.lower(), "internal_domain" if is_priv_dom else "external_domain", is_priv_dom, "regex:domain_text")
                )

        for h256 in set(SHA256_RE.findall(combined_text)):
            candidates.append(("sha256", h256.lower(), "file_hash", False, "regex:sha256"))
        for h1 in set(SHA1_RE.findall(combined_text)):
            candidates.append(("sha1", h1.lower(), "file_hash", False, "regex:sha1"))
        for hm5 in set(MD5_RE.findall(combined_text)):
            candidates.append(("md5", hm5.lower(), "file_hash", False, "regex:md5"))

    deduped: Dict[Tuple[str, str], Dict[str, object]] = {}
    ts = _utc(ev.event_timestamp)
    for ioc_type, ioc_value, ctx, is_priv, method in candidates:
        key = (ioc_type, ioc_value)
        if key not in deduped:
            deduped[key] = {
                "ioc_type": ioc_type,
                "ioc_value": ioc_value,
                "context_classification": ctx,
                "is_private_or_internal": is_priv,
                "source_event_id": ev.id,
                "incident_id": incident_id,
                "first_observed": ts,
                "last_observed": ts,
                "extraction_method": method,
                "provenance": ev.provenance,
            }
    return list(deduped.values())


def extract_and_store_iocs(db: Session, *, provenance: Optional[str] = None) -> int:
    # Map event DB pk -> incident DB pk if linked
    incident_by_event_pk: Dict[int, int] = {}
    for link in db.query(IncidentEvent).all():
        incident_by_event_pk.setdefault(link.event_id, link.incident_id)

    ev_query = db.query(SecurityEvent)
    if provenance:
        ev_query = ev_query.filter(SecurityEvent.provenance == provenance)
    events = ev_query.all()

    existing_keys = {
        (row.ioc_type, row.ioc_value, row.source_event_id): row
        for row in db.query(IOC).all()
    }

    created_count = 0
    for ev in events:
        inc_id = incident_by_event_pk.get(ev.id)
        extracted = extract_iocs_from_event(ev, incident_id=inc_id)
        for item in extracted:
            key = (str(item["ioc_type"]), str(item["ioc_value"]), ev.id)
            if key in existing_keys:
                existing_row = existing_keys[key]
                if existing_row.incident_id is None and inc_id is not None:
                    existing_row.incident_id = inc_id
                continue
            row = IOC(**item)
            db.add(row)
            existing_keys[key] = row
            created_count += 1

    db.commit()
    return created_count
