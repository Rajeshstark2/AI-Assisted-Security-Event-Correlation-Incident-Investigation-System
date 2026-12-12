from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import json
from typing import Any, Dict, List, Optional
import uuid

from dateutil import parser as date_parser


ALLOWED_SEVERITIES = {"critical", "high", "medium", "low", "info"}


def parse_utc_timestamp(value: Any, default_year: Optional[int] = None) -> datetime:
    if isinstance(value, datetime):
        dt = value
    elif isinstance(value, (int, float)):
        dt = datetime.fromtimestamp(value, tz=timezone.utc)
    elif isinstance(value, str) and value.strip():
        text = value.strip()
        dt = date_parser.parse(text)
        # Syslog timestamps like "Dec 10 14:22:01" parse with current year by default
        if default_year is not None and dt.year == datetime.now().year and str(dt.year) not in text:
            dt = dt.replace(year=default_year)
    else:
        raise ValueError("Missing or empty timestamp")

    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return dt


def normalize_severity(raw_severity: Any) -> str:
    if raw_severity is None:
        return "info"
    s = str(raw_severity).strip().lower()
    mapping = {
        "crit": "critical",
        "critical": "critical",
        "emerg": "critical",
        "alert": "critical",
        "err": "high",
        "error": "high",
        "high": "high",
        "warn": "medium",
        "warning": "medium",
        "medium": "medium",
        "med": "medium",
        "notice": "low",
        "low": "low",
        "info": "info",
        "informational": "info",
        "debug": "info",
    }
    if s in mapping:
        return mapping[s]
    try:
        num = int(s)
        if num >= 4:
            return "critical"
        if num == 3:
            return "high"
        if num == 2:
            return "medium"
        if num == 1:
            return "low"
    except ValueError:
        pass
    return "info"


def safe_int(value: Any) -> Optional[int]:
    if value is None or value == "":
        return None
    try:
        n = int(value)
        return n if 0 <= n <= 65535 else None
    except (TypeError, ValueError):
        return None


def safe_str(value: Any, max_len: int = 1024) -> Optional[str]:
    if value is None:
        return None
    s = str(value).strip()
    if not s or s.lower() in {"none", "null", "n/a", "-"}:
        return None
    return s[:max_len]


def compute_dedup_hash(normalized: Dict[str, Any]) -> str:
    key_fields = {
        "source_type": normalized.get("source_type"),
        "event_timestamp": normalized.get("event_timestamp").isoformat()
        if isinstance(normalized.get("event_timestamp"), datetime)
        else str(normalized.get("event_timestamp")),
        "hostname": normalized.get("hostname"),
        "username": normalized.get("username"),
        "source_ip": normalized.get("source_ip"),
        "destination_ip": normalized.get("destination_ip"),
        "destination_port": normalized.get("destination_port"),
        "process_name": normalized.get("process_name"),
        "process_command": normalized.get("process_command"),
        "event_category": normalized.get("event_category"),
        "event_action": normalized.get("event_action"),
        "event_outcome": normalized.get("event_outcome"),
        "dataset_name": normalized.get("dataset_name"),
        "provenance": normalized.get("provenance"),
    }
    encoded = json.dumps(key_fields, sort_keys=True, default=str).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def normalize_event_record(
    raw_fields: Dict[str, Any],
    *,
    source_type: str,
    dataset_name: str,
    provenance: str,
    raw_event: Dict[str, Any],
    parser_status: str = "parsed",
) -> Dict[str, Any]:
    ts = parse_utc_timestamp(
        raw_fields.get("event_timestamp")
        or raw_fields.get("timestamp")
        or raw_fields.get("time")
        or raw_fields.get("@timestamp")
        or raw_fields.get("TimeCreated")
    )

    event_category = (safe_str(raw_fields.get("event_category") or raw_fields.get("category"), 64) or "system").lower()
    event_action = (safe_str(raw_fields.get("event_action") or raw_fields.get("action") or raw_fields.get("event_type"), 128) or "observed").lower()
    event_outcome = (safe_str(raw_fields.get("event_outcome") or raw_fields.get("outcome") or raw_fields.get("status"), 32) or "unknown").lower()
    severity = normalize_severity(raw_fields.get("severity") or raw_fields.get("level"))

    normalized_dict = {
        "event_id": safe_str(raw_fields.get("event_id"), 64) or f"evt-{uuid.uuid4().hex[:16]}",
        "source_type": source_type,
        "event_timestamp": ts,
        "hostname": safe_str(raw_fields.get("hostname") or raw_fields.get("host") or raw_fields.get("computer"), 255),
        "username": safe_str(raw_fields.get("username") or raw_fields.get("user") or raw_fields.get("account"), 255),
        "source_ip": safe_str(raw_fields.get("source_ip") or raw_fields.get("src_ip") or raw_fields.get("ip"), 64),
        "destination_ip": safe_str(raw_fields.get("destination_ip") or raw_fields.get("dst_ip") or raw_fields.get("dest_ip"), 64),
        "source_port": safe_int(raw_fields.get("source_port") or raw_fields.get("src_port")),
        "destination_port": safe_int(raw_fields.get("destination_port") or raw_fields.get("dst_port") or raw_fields.get("dest_port")),
        "process_name": safe_str(raw_fields.get("process_name") or raw_fields.get("process"), 255),
        "process_command": safe_str(raw_fields.get("process_command") or raw_fields.get("command") or raw_fields.get("cmdline"), 4096),
        "event_category": event_category,
        "event_action": event_action,
        "event_outcome": event_outcome,
        "severity": severity,
        "dataset_name": dataset_name,
        "provenance": provenance,
        "parser_status": parser_status,
    }

    normalized_json = {
        **normalized_dict,
        "event_timestamp": ts.isoformat(),
        "extra": {
            k: v
            for k, v in raw_fields.items()
            if k
            not in {
                "event_id",
                "event_timestamp",
                "timestamp",
                "time",
                "@timestamp",
                "TimeCreated",
                "hostname",
                "host",
                "computer",
                "username",
                "user",
                "account",
                "source_ip",
                "src_ip",
                "ip",
                "destination_ip",
                "dst_ip",
                "dest_ip",
                "source_port",
                "src_port",
                "destination_port",
                "dst_port",
                "dest_port",
                "process_name",
                "process",
                "process_command",
                "command",
                "cmdline",
                "event_category",
                "category",
                "event_action",
                "action",
                "event_type",
                "event_outcome",
                "outcome",
                "status",
                "severity",
                "level",
            }
            and v is not None
            and v != ""
        },
    }

    return {
        **normalized_dict,
        "raw_event": raw_event,
        "normalized_event": normalized_json,
        "dedup_hash": compute_dedup_hash(normalized_dict),
    }


@dataclass
class ParseResult:
    records: List[Dict[str, Any]] = field(default_factory=list)
    errors: List[Dict[str, Any]] = field(default_factory=list)
    total_records: int = 0
